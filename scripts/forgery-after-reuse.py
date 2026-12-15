#!/usr/bin/env python3
"""Classical forgery cost after one WOTS+ leaf signs two different digests.

Parameters of the wallet (n = 16, w = 16): 32 message digits and 3 checksum
digits, checksum c = sum(15 - m_i) written in base 16, most significant first.

After signatures on digests d and d', the forger knows chain i from
a_i = min(d_i, d'_i) upward, for every one of the 35 chains (checksum chains
included), so it can sign any digest m whose 35 digits satisfy m_i >= a_i.
The verifier accepts any randomizer R, so the forger grinds R: each try costs
one digest hash, and succeeds with probability P(d, d'), computed exactly by
dynamic programming over the checksum value. The expected work is 1 / P.

Usage: python3 scripts/forgery-after-reuse.py [PAIRS] [SEED]
Output: docs/assurance/forgery-after-reuse.json
"""
import json, math, random, sys
from fractions import Fraction

L1, MAXC = 32, 32 * 15


def digits(msg):
    c = sum(15 - x for x in msg)
    return msg + [(c >> 8) & 15, (c >> 4) & 15, c & 15]


def success_probability(a):
    # dist[c] = probability that the first k message digits are admissible
    # (m_i >= a_i) and contribute checksum c.
    dist = [0.0] * (MAXC + 1)
    dist[0] = 1.0
    for i in range(L1):
        nxt = [0.0] * (MAXC + 1)
        for c, p in enumerate(dist):
            if p == 0.0:
                continue
            for m in range(a[i], 16):
                nxt[c + 15 - m] += p / 16.0
        dist = nxt
    tail = a[L1:]
    ok = 0.0
    for c, p in enumerate(dist):
        cd = [(c >> 8) & 15, (c >> 4) & 15, c & 15]
        if all(cd[j] >= tail[j] for j in range(3)):
            ok += p
    return ok


def main():
    pairs = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 20261215)
    bits = []
    for _ in range(pairs):
        d = digits([rng.randrange(16) for _ in range(L1)])
        e = digits([rng.randrange(16) for _ in range(L1)])
        a = [min(x, y) for x, y in zip(d, e)]
        p = success_probability(a)
        bits.append(math.log2(1 / p) if p > 0 else float("inf"))
    finite = sorted(b for b in bits if math.isfinite(b))
    q = lambda f: finite[min(len(finite) - 1, int(f * len(finite)))]
    out = {
        "generator": "scripts/forgery-after-reuse.py",
        "model": "two signatures on one leaf (n = 16, w = 16, 35 chains); forger grinds R, one digest hash per try",
        "pairs": pairs,
        "seed": int(sys.argv[2]) if len(sys.argv) > 2 else 20261215,
        "impossible": len(bits) - len(finite),
        "log2WorkPercentiles": {"p1": round(q(0.01), 2), "p5": round(q(0.05), 2), "p25": round(q(0.25), 2), "median": round(q(0.5), 2), "p75": round(q(0.75), 2), "p95": round(q(0.95), 2), "p99": round(q(0.99), 2)},
        "log2WorkMin": round(finite[0], 2),
        "log2WorkMax": round(finite[-1], 2),
        "log2WorkMean": round(sum(finite) / len(finite), 2),
    }
    print(json.dumps(out, indent=2))


main()
