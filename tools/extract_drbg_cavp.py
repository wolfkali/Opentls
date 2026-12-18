"""Extracts a compact subset of the SP 800-90A CAVP vectors.

Usage: python3 -I tools/extract_drbg_cavp.py <unzipped dir> crates/crypto-core/tests/data/drbg_cavp.txt
Source: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip
"""
import sys, os
root, out_path = sys.argv[1], sys.argv[2]
KEEP_COUNTS = {"0"}
seen = set()
lines_out = []
for mode in ("no_reseed", "pr_false", "pr_true"):
    for mech in ("HMAC_DRBG", "Hash_DRBG", "CTR_DRBG"):
        alg = None; params = {}; vec = None
        def flush():
            global vec
            if vec is not None and vec["count"] in KEEP_COUNTS and "TDEA" not in alg:
                d = dict(vec["items"])
                combo = (mode, mech, alg, d.get("p") == "-", d.get("a") == "-")
                if combo in seen:
                    vec = None
                    return
                seen.add(combo)
                fields = [mode, mech, alg.replace(" ", "_")]
                for k, v in vec["items"]:
                    fields.append(f"{k}={v}")
                lines_out.append(" ".join(fields))
            vec = None
        with open(os.path.join(root, mode, mech + ".rsp")) as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("["):
                    flush()
                    body = line[1:-1]
                    if "=" not in body:
                        alg = body
                    continue
                k, _, v = line.partition("=")
                k, v = k.strip(), v.strip()
                if k == "COUNT":
                    flush()
                    vec = {"count": v, "items": []}
                elif vec is not None:
                    short = {"EntropyInput": "e", "Nonce": "n", "PersonalizationString": "p",
                             "EntropyInputReseed": "er", "AdditionalInputReseed": "ar",
                             "AdditionalInput": "a", "EntropyInputPR": "epr",
                             "ReturnedBits": "out"}[k]
                    vec["items"].append((short, v or "-"))
            flush()
with open(out_path, "w") as f:
    f.write("# Subset of the NIST CAVP 14.3 SP 800-90A vectors (drbgtestvectors.zip,\n")
    f.write("# .rsp files; COUNT 0, one group per combination of empty or non-empty personalisation/additional input, TDEA excluded). Public data.\n")
    f.write("# Format: mode mechanism algorithm, then key=hex fields in order of use\n")
    f.write("# (e entropy, n nonce, p personalisation, er/ar reseed, a additional input,\n")
    f.write("# epr prediction-resistance entropy, out output); "-" = empty.\n")
    f.write("\n".join(lines_out) + "\n")
print(len(lines_out))
