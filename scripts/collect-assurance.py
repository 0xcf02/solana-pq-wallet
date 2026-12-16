#!/usr/bin/env python3
"""Turn the raw output of the long assurance campaigns into the committed
artifacts the whitepaper reads (second review, item 14).

  python3 scripts/collect-assurance.py FUZZ_DIR MUTANTS_SBF_DIR MUTANTS_CRATES_DIR

FUZZ_DIR is the output of a long fuzz run (`<target>/logs/fuzz-N.log`, one per
libFuzzer worker, and `summary.txt`); MUTANTS_SBF_DIR the output of
scripts/mutants-sbf.py (`<package>.jsonl`); MUTANTS_CRATES_DIR the `-o` output
of cargo-mutants per crate (`<crate>/mutants.out/outcomes.json`).

Writes docs/assurance/fuzz.txt, fuzz-long.json, mutants-sbf.json and
mutants-crates.json. Survivors are listed by name; their analysis is in
docs/assurance/mutation-survivors.md.
"""
import datetime
import glob
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "docs", "assurance")


def fuzz(d):
    summary = open(os.path.join(d, "summary.txt")).read()
    start = re.search(r"start (\S+)", summary).group(1)
    end = re.search(r"end (\S+)", summary)
    commit = summary.split("\n")[1].strip()
    targets = {}
    secs = None
    stopped_early = False
    last_write = 0.0
    workers = None
    for t in ("parse_instruction", "verify"):
        logs = sorted(glob.glob(os.path.join(d, t, "logs", "fuzz-*.log")))
        execs, crashes, cov = 0, 0, 0
        for log in logs:
            text = open(log, errors="replace").read()
            done = re.findall(r"Done (\d+) runs in (\d+) second", text)
            if done:
                execs += int(done[-1][0])
                secs = int(done[-1][1])
            stat = re.findall(r"stat::number_of_executed_units:\s+(\d+)", text)
            pulses = re.findall(r"^#(\d+)\s", text, re.M)
            if not done and stat:
                execs += int(stat[-1])
            elif not done and pulses:
                # A worker stopped before its final report: its last progress
                # line is a lower bound on what it ran.
                execs += int(pulses[-1])
                stopped_early = True
            last_write = max(last_write, os.path.getmtime(log))
            covs = re.findall(r"cov: (\d+)", text)
            if covs:
                cov = max(cov, int(covs[-1]))
            if re.search(r"deadly signal|panicked|ERROR: libFuzzer|SUMMARY: .*Sanitizer", text):
                crashes += 1
        artifacts = glob.glob(os.path.join(d, t, "logs", "crash-*")) + glob.glob(os.path.join(ROOT, "fuzz", "artifacts", t, "crash-*"))
        targets[t] = {"workers": len(logs), "executions": execs, "maxCoverage": cov, "crashes": crashes, "crashArtifacts": len(artifacts)}
        workers = len(logs)
    if secs is None and last_write:
        t0 = datetime.datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
        secs = int(last_write - t0)
    doc = {
        "generator": "scripts/collect-assurance.py (raw: a long cargo-fuzz run, 4 libFuzzer workers per target)",
        "stoppedEarly": stopped_early,
        "note": "planned 7,200 s per target; stopped by host memory pressure, durations from the last log write and executions from each worker's last progress line (lower bounds)" if stopped_early else "completed",
        "commit": commit,
        "start": start,
        "end": end.group(1) if end else datetime.datetime.fromtimestamp(last_write, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "secondsPerTarget": secs,
        "workersPerTarget": workers,
        "targets": targets,
        "finding": "none" if all(v["crashes"] == 0 and v["crashArtifacts"] == 0 for v in targets.values()) else "see crashes",
    }
    json.dump(doc, open(os.path.join(OUT, "fuzz-long.json"), "w"), indent=2)
    with open(os.path.join(OUT, "fuzz.txt"), "w") as f:
        f.write(f"Long fuzz campaign, {start} to {doc['end']}, commit {commit}.\n")
        f.write("cargo-fuzz 0.13, rustc nightly, libFuzzer, overflow checks on; WSL2 Ubuntu, 12 cores shared with other jobs.\n\n")
        for t, v in targets.items():
            f.write(f"== {t}: {v['workers']} workers x {secs} s, at least {v['executions']:,} executions, max coverage {v['maxCoverage']}, crashes {v['crashes']}\n")
        f.write(f"\nFinding: {doc['finding']}. CI runs both targets for 60 s each on every push.\n")
    return doc


def sbf(d):
    doc = {"generator": "scripts/mutants-sbf.py (mutants from cargo-mutants 27.1.0, run through SBF + LiteSVM)"}
    for pkg in ("pq-wallet", "pq-wallet-lms"):
        path = os.path.join(d, f"{pkg}.jsonl")
        rows = [json.loads(l) for l in open(path)] if os.path.exists(path) else []
        counts = {}
        for r in rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        doc[pkg] = {"total": len(rows), **counts,
                    "survivors": sorted(r["name"] for r in rows if r["status"] in ("SURVIVED", "TIMEOUT")),
                    "notApplied": sorted(r["name"] for r in rows if r["status"] in ("NOT-APPLIED", "TEST-BUILD-FAILED"))}
    commit = os.path.join(d, "commit.txt")
    if os.path.exists(commit):
        doc["commit"] = open(commit).read().strip()
    json.dump(doc, open(os.path.join(OUT, "mutants-sbf.json"), "w"), indent=2)
    return doc


def crates(d):
    """Merge a full cargo-mutants run (mutants.out.old) with a later --iterate
    run (mutants.out): each mutant keeps its most recent outcome."""
    doc = {"generator": "cargo-mutants 27.1.0, each crate with its own tests (--features signer, release); full run, then --iterate after new tests"}
    kinds = {"CaughtMutant": "caught", "MissedMutant": "missed", "Unviable": "unviable", "Timeout": "timeout"}
    for c in ("pq-xmss", "lms-verify"):
        status = {}
        total = None
        for run in ("mutants.out.old", "mutants.out"):
            path = os.path.join(d, c, run, "outcomes.json")
            if not os.path.exists(path):
                continue
            o = json.load(open(path))
            if run == "mutants.out.old" or total is None:
                total = o.get("total_mutants") if total is None else total
            for oc in o["outcomes"]:
                scen = oc.get("scenario")
                if not isinstance(scen, dict) or "Mutant" not in scen:
                    continue
                m = scen["Mutant"]
                key = kinds.get(oc.get("summary", ""))
                if key:
                    status[m.get("name") or json.dumps(m, sort_keys=True)] = key
        count = {k: sum(1 for v in status.values() if v == k) for k in kinds.values()}
        doc[c] = {"total": total, **count,
                  "missedList": sorted(k for k, v in status.items() if v == "missed"),
                  "timeoutList": sorted(k for k, v in status.items() if v == "timeout")}
    for name in ("commit.txt", "commit-iterate.txt"):
        p = os.path.join(d, name)
        if os.path.exists(p):
            doc[name.replace(".txt", "").replace("-", "_")] = open(p).read().strip()
    json.dump(doc, open(os.path.join(OUT, "mutants-crates.json"), "w"), indent=2)
    return doc


if __name__ == "__main__":
    f, s, c = sys.argv[1:4]
    for name, fn, arg in (("fuzz", fuzz, f), ("sbf", sbf, s), ("crates", crates, c)):
        if arg != "-":
            print(name, json.dumps(fn(arg))[:400])
