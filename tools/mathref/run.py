"""Independent mathematical reference for OpenTLS crypto-core (pure Python 3,
standard library only, written from the standards). Normally run by
`scripts/verify-mathref.sh`; method and coverage: `docs/specs/mathref.md`.

Steps:
1. KAT: the Python reference is first validated against published vectors
   (NIST ACVP samples, Wycheproof, RFC 7748 / 8032) found in
   `crates/crypto-core/tests/data/`; a failure there means the reference is
   wrong.
2. Parameters: primality, curve equations, group orders and cofactors,
   roots of unity, irreducibility of the binary fields, and the constant
   tables of OpenTLS compared with their values recomputed from the
   definition (Rust literals parsed from the source, computed tables taken
   from the `mathref_dump` test, `--dump`).
3. Cross-checks: OpenTLS (`--oracle`, `examples/mathref_oracle`) against the
   reference on pseudo-random inputs (`--n-fast` cases per fast family,
   `--n-pqc` for ML-KEM / ML-DSA, reproducible with `--seed`).

Exit status: 0 if every check passed, 1 otherwise.
"""

import argparse
import multiprocessing
import os
import sys
import time

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cross  # noqa: E402
import envelope  # noqa: E402
import kats  # noqa: E402
import params  # noqa: E402
from util import Oracle, Report, load_dump  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--oracle", help="path of the mathref_oracle example binary")
    ap.add_argument("--dump", help="output of the mathref_dump test (MATHREF lines)")
    ap.add_argument("--n-fast", type=int, default=200, help="cases per fast family (default 200)")
    ap.add_argument("--n-pqc", type=int, default=21, help="ML-KEM / ML-DSA cases (default 21, i.e. 7 per parameter set)")
    ap.add_argument("--seed", default="opentls-mathref", help="seed of the pseudo-random inputs")
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1), help="worker processes (default min(4, CPUs))")
    ap.add_argument("--quick", action="store_true", help="sample of the KAT files only")
    ap.add_argument("--only", nargs="*", help="cross-check families whose name contains one of these words")
    ap.add_argument("--skip", nargs="*", default=[], choices=["kats", "params", "cross", "envelope"], help="steps to skip")
    ap.add_argument("--slow", action="store_true", help="also the envelope vectors with the profile parameters (64 / 128 MiB, up to about 4 min)")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every check")
    a = ap.parse_args()

    rep = Report(a.verbose)
    t0 = time.monotonic()
    with multiprocessing.Pool(a.jobs) as pool:
        # Envelope vectors (Argon2id with 19 MiB or more): started first so
        # that they run while the other steps proceed.
        env = None if "envelope" in a.skip else envelope.start(pool, a.slow)
        if "kats" not in a.skip:
            print("== 1. Python reference against published vectors")
            kats.run(rep, a.quick, pool, 4 * a.jobs)
            rep.end()
        if "params" not in a.skip:
            print("== 2. Mathematical parameters and OpenTLS constant tables")
            if not a.dump:
                ap.error("--dump is required for the parameter step")
            params.run(rep, load_dump(a.dump))
            rep.end()
        if "cross" not in a.skip:
            print(f"== 3. OpenTLS against the reference (seed {a.seed!r}, n-fast {a.n_fast}, n-pqc {a.n_pqc})")
            if not a.oracle:
                ap.error("--oracle is required for the cross-check step")
            oracle = Oracle(a.oracle)
            cross.run(rep, oracle, pool, a.seed, a.n_fast, a.n_pqc, a.only)
            rep.end()
            print(f"   {oracle.requests} OpenTLS requests")
        if env is not None:
            print("== 4. OpenTLS envelope vectors against the reference")
            envelope.report(rep, env, a.slow)
            rep.end()

    passed = sum(s[1] for s in rep.sections)
    failed = sum(s[2] for s in rep.sections)
    print(f"== mathref: {passed} checks passed, {failed} failed, {time.monotonic() - t0:.0f} s")
    if failed:
        print("FAILURES:")
        for f in rep.failures:
            print("  " + f)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
