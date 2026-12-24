#!/usr/bin/env python3
"""Fetch and trim NIST ACVP-Server sample vectors for crypto-core tests.

Reads `gen-val/json-files/<dir>/internalProjection.json` (prompt and
expected answers in one file) from usnistgov/ACVP-Server at a pinned commit,
keeps the test groups OpenTLS can run (byte-aligned lengths, active
algorithms, no multi-gigabyte LDT groups), caps their size, and writes
compact JSON to `crates/crypto-core/tests/data/acvp/<dir>.json`, read by
`crates/crypto-core/tests/acvp.rs`.

Usage: scripts/acvp-vectors.py [--commit SHA] [--from DIR] [--only DIR]...
  --from DIR  read <DIR>/<dir>.json instead of downloading.
  --only DIR  process only this vector set (repeatable).

Standard library only. The trimming is deterministic: rerunning on the same
commit gives the same files.
"""

import argparse
import json
import os
import sys
import urllib.request

COMMIT = "3adf0837732eab0f801b387692b2db2166687208"
URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{d}/internalProjection.json"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "crypto-core", "tests", "data", "acvp")

# Cap per AFT/VOT group (evenly spaced picks keep short and long inputs).
CAP = 48
# Monte Carlo results kept (each depends on the previous one).
MCT_RESULTS = 25

HASHES = ["SHA2-256-1.0", "SHA2-384-1.0", "SHA2-512-1.0", "SHA3-256-2.0", "SHA3-384-2.0", "SHA3-512-2.0"]
XOFS = ["SHAKE-128-1.0", "SHAKE-256-1.0"]
HMACS = ["HMAC-SHA2-256-2.0", "HMAC-SHA2-384-2.0", "HMAC-SHA2-512-2.0",
         "HMAC-SHA3-256-2.0", "HMAC-SHA3-384-2.0", "HMAC-SHA3-512-2.0"]
AEADS = ["ACVP-AES-GCM-1.0", "ACVP-AES-GCM-SIV-1.0"]
KDA = ["KDA-HKDF-Sp800-56Cr2"]
# LMS signature verification (RFC 8554 and SP 800-208 parameter sets), kept
# whole: both files are small (decisions.md §1.35, verification only).
LMS = ["LMS-sigVer-1.0", "LMS-sigVer-SP800-208"]
# HKDF digests of the OpenTLS base (SHA-224, SHA-512/t, SHA3-224 refused).
KDA_DIGESTS = {"SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-384", "SHA3-512"}


def spaced(tests, cap):
    if len(tests) <= cap:
        return tests
    step = len(tests) / cap
    return [tests[int(i * step)] for i in range(cap)]


def trim(d, doc):
    groups = []
    for g in doc["testGroups"]:
        tt = g.get("testType")
        tests = g["tests"]
        if d in HASHES or d in XOFS:
            if tt == "LDT":
                continue
            if tt == "MCT":
                for t in tests:
                    t["resultsArray"] = t["resultsArray"][:MCT_RESULTS]
            else:
                tests = [t for t in tests if t["len"] % 8 == 0 and t.get("outLen", 0) % 8 == 0]
                tests = spaced(tests, CAP)
        elif d in KDA:
            cfg = g.get("kdfConfiguration")
            if (tt != "AFT" or cfg is None or g.get("multiExpansion")
                    or cfg.get("hmacAlg") not in KDA_DIGESTS
                    or cfg.get("fixedInfoEncoding") != "concatenation"
                    or cfg.get("l", 1) % 8 != 0
                    or g.get("zLength", 0) + g.get("auxSharedSecretLen", 0) > 8192):
                continue
            tests = tests[:2]
        g["tests"] = tests
        if tests:
            groups.append(g)
    doc["testGroups"] = groups
    doc["source"] = "usnistgov/ACVP-Server@%s gen-val/json-files/%s/internalProjection.json (trimmed by scripts/acvp-vectors.py)" % (COMMIT, d)
    return doc


def main():
    global COMMIT
    p = argparse.ArgumentParser()
    p.add_argument("--commit", default=COMMIT)
    p.add_argument("--from", dest="src")
    p.add_argument("--only", action="append")
    a = p.parse_args()
    COMMIT = a.commit
    os.makedirs(OUT, exist_ok=True)
    for d in HASHES + XOFS + HMACS + AEADS + KDA + LMS:
        if a.only and d not in a.only:
            continue
        if a.src:
            with open(os.path.join(a.src, d + ".json"), encoding="utf-8") as f:
                doc = json.load(f)
        else:
            with urllib.request.urlopen(URL.format(commit=COMMIT, d=d), timeout=120) as r:
                doc = json.load(r)
        doc = trim(d, doc)
        path = os.path.join(OUT, d + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.write("\n")
        n = sum(len(g["tests"]) for g in doc["testGroups"])
        print("%s: %d groups, %d tests, %d bytes" % (d, len(doc["testGroups"]), n, os.path.getsize(path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
