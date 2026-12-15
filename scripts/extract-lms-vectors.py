#!/usr/bin/env python3
"""Extract HSS/LMS test vectors from the RFC 8554 and RFC 9858 plain-text files.

Usage: python3 scripts/extract-lms-vectors.py rfc8554.txt rfc9858.txt > crates/lms-verify/tests/vectors.json

Fetch the inputs from https://www.rfc-editor.org/rfc/rfc8554.txt and
https://www.rfc-editor.org/rfc/rfc9858.txt. Only the hex columns are read (RFC
9858 erratum 8896 reports wrong ASCII annotations; the hex is correct).
RFC 9858 A.2 and A.3 are SHAKE256 vectors (erratum 8749) and are skipped.
"""
import hashlib, json, re, sys

HEX = re.compile(r"^[0-9a-f]+$")


def hex_tokens(line):
    line = line.split("#", 1)[0]
    if "|" in line:
        line = line.split("|", 1)[0]
    return [t for t in line.split() if HEX.match(t) and len(t) % 2 == 0]


def extract(lines, start, end):
    """Public key, message and signature of one test case (line range)."""
    part, out = None, {"pub": "", "msg": "", "sig": ""}
    for raw in lines[start:end]:
        s = raw.strip()
        if not s or s.startswith(("-", "RFC ", "McGrew", "Fluhrer", "Figure")):
            continue
        if s.startswith("HSS public key"):
            part = "pub"
            continue
        if s.startswith("Message"):
            part = "msg"
        if s.startswith("HSS signature"):
            part = "sig"
            continue
        if s.startswith(("SEED", "I ")) and part is None:
            continue
        if part:
            out[part] += "".join(hex_tokens(s))
    return out


def find(lines, title, after=0):
    for i in range(after, len(lines)):
        if lines[i].strip().startswith(title):
            return i
    raise SystemExit(f"not found: {title}")


def main():
    r8554, r9858 = sys.argv[1], sys.argv[2]
    a = open(r8554, encoding="utf-8").read().splitlines()
    b = open(r9858, encoding="utf-8").read().splitlines()
    fa = find(a, "Appendix F.  Test Cases", 200)
    tc2 = find(a, "Test Case 2 Private Key", fa)
    end_a = find(a, "Acknowledgements", tc2) if any(l.strip().startswith("Acknowledgements") for l in a[tc2:]) else len(a)
    ab = find(b, "Appendix A.  Test Cases", 200)
    a1, a2, a4 = find(b, "A.1.  Test Case 1", ab), find(b, "A.2.  Test Vector", ab), find(b, "A.4.  Test Vector", ab)
    end_b = find(b, "Acknowledgements", a4) if any(l.strip().startswith("Acknowledgements") for l in b[a4:]) else len(b)
    cases = [
        ("rfc8554-tc1", "RFC 8554 Appendix F, Test Case 1 (HSS L=2, LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8)", extract(a, fa, tc2)),
        ("rfc8554-tc2", "RFC 8554 Appendix F, Test Case 2 (HSS L=2, LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4, top)", extract(a, tc2, end_a)),
        ("rfc9858-a1", "RFC 9858 Appendix A.1 (HSS L=1, LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W8)", extract(b, a1, a2)),
        ("rfc9858-a4", "RFC 9858 Appendix A.4 (HSS L=1, LMS_SHA256_M24_H20 / LMOTS_SHA256_N24_W4)", extract(b, a4, end_b)),
    ]
    doc = {
        "sources": {
            "rfc8554.txt": hashlib.sha256(open(r8554, "rb").read()).hexdigest(),
            "rfc9858.txt": hashlib.sha256(open(r9858, "rb").read()).hexdigest(),
        },
        "vectors": [{"name": n, "source": s, "publicKey": v["pub"], "message": v["msg"], "signature": v["sig"]} for n, s, v in cases],
    }
    json.dump(doc, sys.stdout, indent=2)
    sys.stdout.write("\n")


main()
