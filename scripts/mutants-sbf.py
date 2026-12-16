#!/usr/bin/env python3
"""Tool-generated mutation testing of the on-chain programs (second review, item 14).

cargo-mutants generates every mutant of a program crate (`--list --json
--diff`), but it can only run `cargo test`, and the programs' behavior is
tested by LiteSVM suites that load the SBF ELF. This runner therefore takes
cargo-mutants' mutants and, for each one, in one of several parallel lanes
(copies of the repository, each with its own target directory):

1. applies the mutant at its span and checks that the resulting change equals
   the diff cargo-mutants printed (otherwise NOT-APPLIED);
2. rebuilds the SBF ELF; a failed build is UNVIABLE, and an ELF identical to
   the baseline is NOT-IN-ELF (host-only or feature-gated code that the
   deployed build does not contain);
3. runs the host unit/property tests and the LiteSVM suites; a failure names
   the failing tests and is KILLED, otherwise SURVIVED (TIMEOUT after the
   limit).

Usage (Linux/WSL, after scripts/build-program.sh and the fixture scripts;
RESUME=1 continues an interrupted run from OUT_DIR/<package>.jsonl):
  python3 scripts/mutants-sbf.py pq-wallet 3 OUT_DIR
  python3 scripts/mutants-sbf.py pq-wallet-lms 3 OUT_DIR
Writes OUT_DIR/<package>.jsonl and OUT_DIR/<package>-summary.txt.
"""
import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLCHAIN = os.environ.get("RUST_TEST_TOOLCHAIN", "1.97.1")
TIMEOUT = int(os.environ.get("MUTANT_TIMEOUT_SECS", "900"))

CONFIG = {
    "pq-wallet": {
        "manifest": "programs/pq-wallet/Cargo.toml",
        "elf": "target/deploy/pq_wallet.so",
        "tests": [
            ["cargo", f"+{TOOLCHAIN}", "test", "-p", "pq-wallet", "--features", "no-entrypoint", "--release"],
            ["cargo", f"+{TOOLCHAIN}", "test", "-p", "pq-wallet-tests", "--release",
             "--test", "protocol_v3", "--test", "transfer_hook", "--test", "vault", "--test", "hybrid_governance",
             "--test", "bitmask_model", "--test", "escape_model", "--test", "upgrade_rehearsal", "--test", "squads"],
        ],
    },
    "pq-wallet-lms": {
        "manifest": "programs/pq-wallet-lms/Cargo.toml",
        "elf": "target/deploy/pq_wallet_lms.so",
        "tests": [
            ["cargo", f"+{TOOLCHAIN}", "test", "-p", "pq-wallet-lms", "--features", "no-entrypoint", "--release"],
            ["cargo", f"+{TOOLCHAIN}", "test", "-p", "pq-wallet-tests", "--release", "--test", "lms_wallet"],
        ],
    },
}

COPY_DIRS = ["programs", "crates", "tests", "scripts", "docs", "fuzz"]
COPY_FILES = ["Cargo.toml", "Cargo.lock"]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def offset(text, line, col):
    lines = text.split("\n")
    return sum(len(l) + 1 for l in lines[: line - 1]) + col - 1


def changed_lines(diff_text):
    """+/- lines of a unified diff, without headers, with lines that are both
    removed and added cancelled (difflib re-adds a file's last lines)."""
    minus, plus = [], []
    for l in diff_text.split("\n"):
        if l.startswith("+++") or l.startswith("---"):
            continue
        if l.startswith("-"):
            minus.append(l[1:])
        elif l.startswith("+"):
            plus.append(l[1:])
    for l in list(minus):
        if l in plus:
            minus.remove(l)
            plus.remove(l)
    return ["-" + l for l in minus] + ["+" + l for l in plus]


def apply(lane, m):
    path = os.path.join(lane, m["file"])
    with open(path) as f:
        orig = f.read()
    sp = m["span"]
    a = offset(orig, sp["start"]["line"], sp["start"]["column"])
    b = offset(orig, sp["end"]["line"], sp["end"]["column"])
    # cargo-mutants marks every replacement with this comment; adding it makes
    # the change byte-identical to the diff it printed.
    new = orig[:a] + m["replacement"] + " /* ~ changed by cargo-mutants ~ */" + orig[b:]
    mine = changed_lines("\n".join(difflib.unified_diff(orig.split("\n"), new.split("\n"), lineterm="", n=0)))
    theirs = changed_lines(m.get("diff", ""))
    if sorted(mine) != sorted(theirs):
        return None, orig
    with open(path, "w") as f:
        f.write(new)
    return path, orig


def run(cmd, cwd, env, log):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=TIMEOUT, text=True)
        with open(log, "a") as f:
            f.write(p.stdout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return None, ""


def build(lane, cfg, env):
    elf = os.path.join(lane, cfg["elf"])
    if os.path.exists(elf):
        os.remove(elf)
    p = subprocess.run(
        ["cargo", "build-sbf", "--manifest-path", cfg["manifest"], "--tools-version", "v1.58", "--arch", "v3", "--sbf-out-dir", "target/deploy"],
        cwd=lane, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    return elf if p.returncode == 0 and os.path.exists(elf) else None


def prepare_lane(root, k):
    lane = os.path.join(root, f"lane{k}")
    if os.path.exists(lane):
        shutil.rmtree(lane)
    os.makedirs(lane)
    for d in COPY_DIRS:
        shutil.copytree(os.path.join(REPO, d), os.path.join(lane, d), ignore=shutil.ignore_patterns("target", "node_modules", "corpus", "artifacts"))
    for f in COPY_FILES:
        shutil.copy(os.path.join(REPO, f), lane)
    shutil.copytree(os.path.join(REPO, "target", "deploy"), os.path.join(lane, "target", "deploy"))
    if os.path.isdir(os.path.join(REPO, "target", "fixtures")):
        shutil.copytree(os.path.join(REPO, "target", "fixtures"), os.path.join(lane, "target", "fixtures"))
    return lane


def worker(k, lane, cfg, mutants, base, out, lock, env):
    log = os.path.join(os.path.dirname(out), f"lane{k}.log")
    for m in mutants:
        t0 = time.time()
        path, orig = apply(lane, m)
        if path is None:
            res = {"status": "NOT-APPLIED"}
        else:
            elf = build(lane, cfg, env)
            if elf is None:
                res = {"status": "UNVIABLE"}
            elif sha(elf) == base:
                res = {"status": "NOT-IN-ELF"}
            else:
                res = {"status": "SURVIVED"}
                for cmd in cfg["tests"]:
                    code, output = run(cmd, lane, env, log)
                    if code is None:
                        res = {"status": "TIMEOUT"}
                        break
                    if code != 0:
                        failed = [l[5:].replace(" ... FAILED", "") for l in output.split("\n") if l.startswith("test ") and l.endswith(" FAILED")]
                        res = {"status": "KILLED" if failed else "TEST-BUILD-FAILED", "by": failed[:3]}
                        break
            with open(path, "w") as f:
                f.write(orig)
        res.update({"name": m["name"], "file": m["file"], "secs": round(time.time() - t0, 1)})
        with lock:
            with open(out, "a") as f:
                f.write(json.dumps(res) + "\n")
    # Leave the lane's ELF at the baseline.
    build(lane, cfg, env)


def main():
    pkg, lanes, out_dir = sys.argv[1], int(sys.argv[2]), os.path.abspath(sys.argv[3])
    cfg = CONFIG[pkg]
    os.makedirs(out_dir, exist_ok=True)
    listing = subprocess.run(["cargo", "mutants", "-p", pkg, "--list", "--json", "--diff"], cwd=REPO, stdout=subprocess.PIPE, check=True, text=True)
    mutants = json.loads(listing.stdout)
    root = os.path.join(out_dir, f"lanes-{pkg}")
    lane_dirs = [prepare_lane(root, k) for k in range(lanes)]
    env0 = dict(os.environ)
    base_env = dict(env0, CARGO_TARGET_DIR=os.path.join(root, "target-0"))
    base_elf = build(lane_dirs[0], cfg, base_env)
    base = sha(base_elf)
    out = os.path.join(out_dir, f"{pkg}.jsonl")
    # RESUME=1 keeps the results of an interrupted run and tests only the rest.
    done = set()
    if os.environ.get("RESUME") == "1" and os.path.exists(out):
        done = {json.loads(l)["name"] for l in open(out) if l.strip()}
        print(f"resuming: {len(done)} of {len(mutants)} already tested")
    else:
        open(out, "w").close()
    todo = [m for m in mutants if m["name"] not in done]
    lock = threading.Lock()
    threads = []
    for k, lane in enumerate(lane_dirs):
        env = dict(env0, CARGO_TARGET_DIR=os.path.join(root, f"target-{k}"))
        part = todo[k::lanes]
        t = threading.Thread(target=worker, args=(k, lane, cfg, part, base, out, lock, env))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    results = [json.loads(l) for l in open(out)]
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    with open(os.path.join(out_dir, f"{pkg}-summary.txt"), "w") as f:
        f.write(f"{pkg}: {len(mutants)} mutants from cargo-mutants, baseline ELF {base}\n")
        for k in sorted(counts):
            f.write(f"  {k:18} {counts[k]}\n")
        caught = counts.get("KILLED", 0)
        testable = caught + counts.get("SURVIVED", 0) + counts.get("TIMEOUT", 0)
        f.write(f"  kill rate of mutants that change the ELF and build: {caught}/{testable}\n")
        for r in results:
            if r["status"] in ("SURVIVED", "TIMEOUT", "NOT-APPLIED", "TEST-BUILD-FAILED"):
                f.write(f"  {r['status']}: {r['name']}\n")
    print(open(os.path.join(out_dir, f"{pkg}-summary.txt")).read())


if __name__ == "__main__":
    main()
