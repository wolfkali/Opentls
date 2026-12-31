# x86_64 performance — hardware acceleration of `crypto-core`

Report on the x86_64 acceleration batches (`core::arch` intrinsics, `asm!`
only where the compiler is not enough; `docs/specs/crypto-core.md`
§3–§4). Each accelerated path has a portable twin in safe Rust, which remains
the reference and the fallback, and bit-for-bit equality tests.

## Measurement conditions

| Item | Value |
|---|---|
| CPU | Intel Core i7-11390H (Tiger Lake), 4 cores / 8 threads, max 5.0 GHz |
| Extensions used | AES-NI, PCLMULQDQ, VAES, VPCLMULQDQ, AVX2, AVX-512F/BW/VL/IFMA, BMI1/BMI2, SHA-NI, SSSE3, SSE4.1 |
| Compiler | rustc 1.96.1 (31fca3adb 2026-06-26, LLVM 22.1.2), `release` profile (`lto = "fat"`, `codegen-units = 1`), `RUSTFLAGS` empty, no `.cargo/config.toml`: **no `-C target-cpu`**, SIMD paths chosen at run time (CPUID) |
| Reference | OpenSSL 4.0.4 (Fedora 45 package) since 2026-12-22, accelerated and with `OPENSSL_ia32cap=0:0`; batches 1 to 15 below were measured against OpenSSL 4.0.3 |
| System | Linux 7.3.8-300.fc45.x86_64, governor `performance` (all CPUs), EPP `performance`, turbo **on** (`intel_pstate/no_turbo` = 0), AC power |
| Tool | `python3 -I scripts/bench_vs_openssl.py [filter]` (16 KiB buffers, one thread; op/s for asymmetric) |

Throughput varies by 5 – 10 % from one run to the next (turbo,
temperature, background load); only ratios well away from 1 are
meaningful.

## Current results (2026-12-22, OpenSSL 4.0.4)

Later measurements replace some rows: P-256, Ed448, X448, PBKDF2 and
ML-DSA-65 in "Wave 1 — official figures" and "Wave 2 — official figures"
(2026-12-23), then P-256 in waves 3 and 4 (2026-12-26). The SLH-DSA rows
below are already the ones of 2026-12-26.

Range over two quiet runs (1-minute load 1.0 – 1.2, the benchmark itself
using one core). An earlier run, started while another build was running, gave
OpenTLS figures 15 – 50 % lower on some lines and is not used. Ratio =
OpenTLS / OpenSSL (> 1: OpenTLS faster). Everything is single-threaded
except `sign-mt` (SLH-DSA signing with its default thread pool, up to 8
threads; **not** comparable with `openssl speed`, shown for information).
`verify-coldkey` (ML-DSA) decodes the public key for every call, so the
cached `Â` and `t₁·2^d` are rebuilt each time.

| algorithm | operation | unit | OpenTLS | OpenSSL 4.0.4 (accelerated) | ratio | OpenSSL 4.0.4 (`OPENSSL_ia32cap=0:0`) | ratio |
|---|---|---|---:|---:|---:|---:|---:|
| aes-128-gcm | enc | MB/s | 11 510 – 12 552 | 12 564 – 12 743 | 0.92 – 0.99 | 146 – 156 | 73.58 – 85.76 |
| aes-192-gcm | enc | MB/s | 10 931 – 11 743 | 10 820 – 11 590 | 1.01 | 127 – 130 | 84.03 – 92.34 |
| aes-256-gcm | enc | MB/s | 9 831 – 11 057 | 10 047 – 10 535 | 0.98 – 1.05 | 111 – 113 | 88.47 – 98.18 |
| aes-128-gcm-siv | enc | MB/s | 1 352 – 1 515 | 489 – 534 | 2.53 – 3.10 | 116 – 117 | 11.67 – 12.96 |
| aes-256-gcm-siv | enc | MB/s | 1 144 – 1 253 | 442 – 443 | 2.59 – 2.83 | 96.8 – 97.4 | 11.74 – 12.95 |
| aes-128-siv | enc | MB/s | 1 824 – 1 953 | 1 553 – 1 638 | 1.11 – 1.26 | 123 | 14.88 – 15.93 |
| aes-256-siv | enc | MB/s | 1 320 – 1 428 | 1 167 – 1 273 | 1.12 – 1.13 | 90.5 – 97.4 | 14.59 – 14.67 |
| chacha20-poly1305 | enc | MB/s | 4 244 – 4 686 | 4 646 – 4 942 | 0.86 – 1.01 | 622 – 672 | 6.32 – 7.54 |
| aes-128-cbc | enc | MB/s | 2 077 – 2 250 | 2 193 – 2 316 | 0.90 – 1.03 | 447 – 467 | 4.65 – 4.81 |
| aes-128-cbc | dec | MB/s | 22 574 – 24 644 | 12 316 – 12 815 | 1.76 – 2.00 | 437 – 460 | 51.71 – 53.56 |
| aes-256-cbc | enc | MB/s | 1 486 – 1 626 | 1 565 – 1 650 | 0.95 – 0.99 | 323 – 352 | 4.60 – 4.62 |
| aes-256-cbc | dec | MB/s | 16 463 – 17 598 | 8 939 – 9 210 | 1.84 – 1.91 | 330 – 335 | 49.14 – 53.25 |
| sha256 | hash | MB/s | 1 738 – 1 908 | 1 697 – 1 820 | 1.02 – 1.05 | 398 – 430 | 4.37 – 4.43 |
| sha512 | hash | MB/s | 732 – 763 | 755 – 785 | 0.97 | 640 – 649 | 1.13 – 1.19 |
| sha384 | hash | MB/s | 737 – 739 | 805 – 813 | 0.91 – 0.92 | 607 – 619 | 1.19 – 1.22 |
| sha3-256 | hash | MB/s | 663 – 672 | 483 – 489 | 1.37 – 1.38 | 452 – 490 | 1.37 – 1.47 |
| sha3-384 | hash | MB/s | 518 – 519 | 374 – 379 | 1.37 – 1.38 | 340 – 368 | 1.41 – 1.53 |
| sha3-512 | hash | MB/s | 359 – 362 | 260 – 263 | 1.37 – 1.38 | 239 – 259 | 1.39 – 1.50 |
| shake128 | hash | MB/s | 826 – 828 | — | — | — | — |
| shake256 | hash | MB/s | 672 – 678 | — | — | — | — |
| hmac-sha256 | mac | MB/s | 1 684 – 1 705 | 1 661 – 1 795 | 0.94 – 1.03 | 411 – 426 | 4.00 – 4.10 |
| hkdf-sha256 | derive-64 | op/s | 877 257 – 881 256 | — | — | — | — |
| aes-128-kw | wrap-32 | op/s | 4 480 474 – 4 874 462 | — | — | — | — |
| aes-128-kw | unwrap-32 | op/s | 4 285 778 – 4 503 488 | — | — | — | — |
| aes-256-kw | wrap-32 | op/s | 3 495 791 – 3 732 302 | — | — | — | — |
| aes-256-kw | unwrap-32 | op/s | 3 289 253 – 3 462 660 | — | — | — | — |
| rsa2048 | sign | op/s | 4 040 – 4 049 | 3 822 – 3 836 | 1.06 | 1 487 – 1 508 | 2.68 – 2.72 |
| rsa2048 | verify | op/s | 124 033 – 132 759 | 69 992 – 70 408 | 1.77 – 1.89 | 48 272 – 50 535 | 2.57 – 2.63 |
| rsa3072 | sign | op/s | 1 388 – 1 550 | 1 279 – 1 282 | 1.08 – 1.21 | 445 – 477 | 3.12 – 3.25 |
| rsa3072 | verify | op/s | 63 440 – 64 695 | 30 323 – 30 938 | 2.05 – 2.13 | 22 233 – 22 483 | 2.85 – 2.88 |
| rsa4096 | sign | op/s | 647 – 648 | 591 – 593 | 1.09 – 1.10 | 198 – 203 | 3.19 – 3.27 |
| rsa4096 | verify | op/s | 40 086 – 40 340 | 17 733 – 17 863 | 2.24 – 2.27 | 12 826 – 13 779 | 2.93 – 3.13 |
| p256 | ecdsa-sign | op/s | 40 143 – 40 504 | 54 361 – 54 531 | 0.74 | 50 987 – 52 177 | 0.78 – 0.79 |
| p256 | ecdsa-verify | op/s | 15 498 – 16 864 | 17 563 – 17 659 | 0.88 – 0.95 | 17 677 – 17 867 | 0.87 – 0.95 |
| p256 | ecdh | op/s | 14 794 – 15 045 | 22 983 – 23 602 | 0.63 – 0.65 | 22 022 – 23 710 | 0.63 – 0.67 |
| p384 | ecdsa-sign | op/s | 12 625 – 12 736 | 5 166 – 5 336 | 2.39 – 2.44 | 5 519 – 5 697 | 2.24 – 2.29 |
| p384 | ecdsa-verify | op/s | 3 594 – 3 610 | 2 346 – 2 366 | 1.53 | 2 343 – 2 501 | 1.44 – 1.53 |
| p384 | ecdh | op/s | 3 632 – 3 653 | 3 352 – 3 386 | 1.07 – 1.09 | 3 538 – 3 600 | 1.01 – 1.03 |
| ed25519 | sign | op/s | 28 836 – 30 359 | 29 975 – 30 466 | 0.95 – 1.01 | 30 427 – 32 960 | 0.92 – 0.95 |
| ed25519 | verify | op/s | 34 457 – 34 617 | 10 855 – 11 083 | 3.11 – 3.19 | 11 123 – 11 936 | 2.90 – 3.10 |
| ed448 | sign | op/s | 3 933 – 3 972 | 5 318 – 5 350 | 0.74 – 0.75 | 5 210 – 5 701 | 0.70 – 0.75 |
| ed448 | verify | op/s | 4 840 – 4 864 | 5 421 – 5 654 | 0.86 – 0.89 | 5 532 – 5 907 | 0.82 – 0.88 |
| x25519 | derive | op/s | 51 064 – 51 107 | 34 778 – 34 895 | 1.46 – 1.47 | 29 687 – 31 987 | 1.60 – 1.72 |
| x25519 | keygen | op/s | 118 662 – 118 918 | — | — | — | — |
| x448 | derive | op/s | 5 621 – 5 640 | 5 452 – 5 555 | 1.01 – 1.03 | 5 239 – 6 201 | 0.91 – 1.07 |
| ml-kem-512 | keygen | op/s | 47 807 – 48 093 | 37 957 – 38 070 | 1.26 | 36 793 – 36 966 | 1.30 |
| ml-kem-512 | encaps | op/s | 124 935 – 125 888 | 51 436 – 52 526 | 2.40 – 2.43 | 49 222 – 52 720 | 2.39 – 2.54 |
| ml-kem-512 | decaps | op/s | 78 325 – 78 539 | 32 655 – 32 850 | 2.38 – 2.41 | 32 265 – 35 250 | 2.22 – 2.43 |
| ml-kem-768 | keygen | op/s | 33 056 – 33 183 | 24 783 – 24 915 | 1.33 – 1.34 | 24 466 – 25 987 | 1.28 – 1.35 |
| ml-kem-768 | encaps | op/s | 96 343 – 96 919 | 37 720 – 38 201 | 2.52 – 2.57 | 37 185 – 39 597 | 2.43 – 2.61 |
| ml-kem-768 | decaps | op/s | 59 144 – 64 086 | 24 064 – 24 232 | 2.44 – 2.66 | 24 161 – 25 892 | 2.28 – 2.65 |
| ml-kem-1024 | keygen | op/s | 24 652 – 26 233 | 16 705 – 17 298 | 1.48 – 1.52 | 16 125 – 17 561 | 1.40 – 1.63 |
| ml-kem-1024 | encaps | op/s | 70 970 – 76 936 | 27 982 – 28 172 | 2.52 – 2.75 | 28 413 – 29 434 | 2.41 – 2.71 |
| ml-kem-1024 | decaps | op/s | 43 818 – 43 985 | 18 542 – 18 650 | 2.36 | 18 627 – 19 643 | 2.24 – 2.35 |
| x25519mlkem768 | encaps | op/s | 21 884 – 23 218 | 11 873 – 12 146 | 1.80 – 1.96 | 11 079 – 11 267 | 1.98 – 2.06 |
| x25519mlkem768 | decaps | op/s | 22 872 – 23 428 | 14 358 – 14 691 | 1.56 – 1.63 | 13 815 – 14 136 | 1.62 – 1.70 |
| secp256r1mlkem768 | encaps | op/s | 9 536 – 9 944 | 10 833 – 11 601 | 0.82 – 0.92 | 10 961 – 11 135 | 0.86 – 0.91 |
| secp256r1mlkem768 | decaps | op/s | 11 638 – 11 730 | 10 584 – 10 607 | 1.10 – 1.11 | 10 547 – 11 102 | 1.05 – 1.11 |
| secp384r1mlkem1024 | encaps | op/s | 2 895 – 2 903 | — | — | — | — |
| secp384r1mlkem1024 | decaps | op/s | 3 327 – 3 483 | — | — | — | — |
| x448mlkem1024 | encaps | op/s | 2 786 – 2 794 | — | — | — | — |
| x448mlkem1024 | decaps | op/s | 4 958 – 5 084 | — | — | — | — |
| ml-dsa-44 | keygen | op/s | 6 870 – 6 938 | 10 652 – 11 021 | 0.63 – 0.64 | 10 848 – 11 107 | 0.62 – 0.64 |
| ml-dsa-44 | sign | op/s | 12 113 – 13 183 | 1 954 – 1 973 | 6.20 – 6.68 | 1 913 – 2 113 | 6.24 – 6.33 |
| ml-dsa-44 | verify | op/s | 85 988 – 92 547 | 9 838 – 9 852 | 8.74 – 9.39 | 9 928 – 10 641 | 8.66 – 8.70 |
| ml-dsa-44 | verify-coldkey | op/s | 32 434 – 32 920 | 9 838 – 9 852 | 3.30 – 3.34 | 9 928 – 10 641 | 3.09 – 3.27 |
| ml-dsa-65 | keygen | op/s | 4 286 – 4 593 | 5 993 – 6 054 | 0.72 – 0.76 | 6 187 – 6 452 | 0.69 – 0.71 |
| ml-dsa-65 | sign | op/s | 8 369 – 8 904 | 1 221 – 1 223 | 6.85 – 7.28 | 1 271 – 1 339 | 6.58 – 6.65 |
| ml-dsa-65 | verify | op/s | 68 996 – 69 736 | 6 290 – 6 465 | 10.79 – 10.97 | 6 401 – 6 861 | 10.16 – 10.78 |
| ml-dsa-65 | verify-coldkey | op/s | 20 522 – 20 698 | 6 290 – 6 465 | 3.17 – 3.29 | 6 401 – 6 861 | 2.99 – 3.23 |
| ml-dsa-87 | keygen | op/s | 3 633 – 3 720 | 4 193 – 4 423 | 0.84 – 0.87 | 4 421 – 4 495 | 0.82 – 0.83 |
| ml-dsa-87 | sign | op/s | 8 134 – 8 872 | 1 056 – 1 081 | 7.70 – 8.21 | 1 009 – 1 111 | 7.32 – 8.79 |
| ml-dsa-87 | verify | op/s | 51 905 – 56 630 | 4 022 – 4 357 | 12.91 – 13.00 | 4 014 – 4 136 | 12.55 – 14.11 |
| ml-dsa-87 | verify-coldkey | op/s | 12 582 – 13 906 | 4 022 – 4 357 | 3.13 – 3.19 | 4 014 – 4 136 | 3.04 – 3.46 |
| slh-dsa-sha2-128f | sign | op/s | 334 – 384 | 150 – 151 | 2.23 – 2.54 | 51.5 – 55.0 | 6.50 – 6.98 |
| slh-dsa-sha2-128f | sign-mt | op/s | 756 – 911 | 150 – 151 | 5.04 – 6.03 | 51.5 – 55.0 | 14.67 – 16.56 |
| slh-dsa-sha2-128f | verify | op/s | 5 071 – 5 400 | 2 453 – 2 469 | 2.05 – 2.20 | 852 – 869 | 5.95 – 6.21 |
| slh-dsa-shake-128f | sign | op/s | 165 – 175 | 29.4 | 5.61 – 5.96 | 30.4 – 31.4 | 5.42 – 5.58 |
| slh-dsa-shake-128f | sign-mt | op/s | 404 – 498 | 29.4 | 13.74 – 16.92 | 30.4 – 31.4 | 13.29 – 15.84 |
| slh-dsa-shake-128f | verify | op/s | 2 635 – 2 956 | 493 – 511 | 5.16 – 6.00 | 470 – 509 | 5.61 – 5.81 |
| argon2id | derive | op/s | 11.2 – 11.3 | 7.9 | 1.42 – 1.43 | 7.8 – 7.9 | 1.42 – 1.44 |
| pbkdf2-sha256 | derive | op/s | 7.5 | 10.5 – 11.7 | 0.64 – 0.71 | 4.1 – 4.2 | 1.80 – 1.81 |

Reading the table:

- When the OpenSSL columns with and without `OPENSSL_ia32cap=0:0` are close
  (P-384, Ed25519, Ed448, X448, ML-KEM, ML-DSA, SLH-DSA-SHAKE), OpenSSL 4.0.4
  has no CPU-specific path for that algorithm on this machine; OpenTLS uses
  AVX-512 IFMA (X25519, Ed25519, RSA), MULX/ADX (P-384) or AVX2/AVX-512 NTT
  with multi-lane Keccak (ML-KEM, ML-DSA). This explains the large ML-DSA
  ratios, together with the per-key caches (`verify` vs `verify-coldkey`).
- SLH-DSA (rows updated 2026-12-26 after the multi-buffer hashing, see the
  section "SLH-DSA multi-buffer hashing" at the end): single-threaded
  signing is 2.23 – 2.54 (SHA2-128f, against OpenSSL's SHA-NI) and
  5.61 – 5.96 (SHAKE-128f); before, 0.86 – 0.91 and 1.39 – 1.41.
- At that date OpenTLS was behind on P-256 (OpenSSL's `ecp_nistz256`
  assembly), Ed448, ML-DSA key generation (pairwise test, intended) and
  PBKDF2. Since then PBKDF2 (1.56) and P-256 signature and verification are
  ahead; P-256 ECDH, Ed448 and ML-DSA key generation stay behind.
- Rows without an OpenSSL figure have no `openssl speed` equivalent.

## Reproducing

1. Record the environment:

   ```sh
   rustc -Vv; cargo -V; openssl version -a
   lscpu | grep -E 'Model name|^CPU\(s\)|MHz'
   echo "RUSTFLAGS=$RUSTFLAGS"; cat .cargo/config.toml 2>/dev/null
   cat /sys/devices/system/cpu/cpufreq/policy*/scaling_governor | sort | uniq -c
   cat /sys/devices/system/cpu/intel_pstate/no_turbo
   uname -r; cat /proc/loadavg
   ```

2. Quiet the machine: AC power, governor `performance`
   (`sudo cpupower frequency-set -g performance`), no build or test running
   (1-minute load below 1.5 before starting). Turbo was left on for the
   figures above; turning it off (`echo 1 | sudo tee
   /sys/devices/system/cpu/intel_pstate/no_turbo`) lowers both sides and
   reduces the spread.
3. Build once, then run the comparison at least twice and keep the range:

   ```sh
   cargo build --release -p crypto-core --example speed_all
   python3 -I scripts/bench_vs_openssl.py > report-1.md   # about 4 min
   python3 -I scripts/bench_vs_openssl.py > report-2.md
   ```

   A filter restricts the algorithms, e.g.
   `python3 -I scripts/bench_vs_openssl.py ml-dsa`. OpenTLS alone:
   `cargo run --release -p crypto-core --example speed_all -- [filter]`
   (600 ms per measurement, `category;algorithm;operation;value;unit`
   lines).
4. What the script runs on the OpenSSL side: `openssl speed -mr -seconds 1
   -bytes 16384 -evp <cipher>` (and `-hmac sha256`), `openssl speed -seconds
   1 rsa2048 … ecdsap256 ecdhp256 …`, `openssl speed -kem-algorithms …`,
   `openssl speed -signature-algorithms …`, each once as is and once with
   `OPENSSL_ia32cap=0:0`; `openssl kdf` (best of 3, process start-up
   included) for Argon2id (m = 64 MiB, t = 3, p = 1) and PBKDF2-SHA-256
   (600 000 iterations).
5. Micro-benchmarks with a fixed iteration count (comparable by
   instruction count with `perf stat -e instructions`):
   `cargo bench -p crypto-core --bench primitives -- [FILTER] [SCALE]`.

## End-to-end (nginx)

`scripts/bench-e2e.sh` measures whole TLS connections through a real
server. The same unmodified nginx binary runs once on the system OpenSSL
4.0.4 and once on OpenTLS (`LD_LIBRARY_PATH=target/opentls`, as
`scripts/system-integration.sh` does). Every client (`ab`,
`openssl s_time`, `curl`) stays on the system OpenSSL, so only the server
library changes.

### Method

- **Measures**:
  - full TLS 1.3 handshakes per second: `ab`, one new connection per
    request, no keep-alive, no resumption, ECDSA P-256 and RSA-2048
    certificates, with 1 worker and with one worker per server CPU;
  - the same for each key exchange group (X25519, X25519MLKEM768, P-256);
  - serial `openssl s_time -new` (full handshake) and `-reuse` (ticket
    resumption);
  - bulk download of a 100 MB file, 8 times over one HTTP/1.1 keep-alive
    connection (`curl`), for AES-128-GCM, AES-256-GCM and
    ChaCha20-Poly1305, with 1 stream and with one stream per worker.
- **Fixed settings**: the group and the cipher suite are forced on both
  ends (nginx `ssl_ecdh_curve` / `ssl_conf_command Ciphersuites`, and a
  client `OPENSSL_CONF` or `curl --curves` / `--tls13-ciphers`), so there
  is no HelloRetryRequest. Handshakes use TLS_AES_256_GCM_SHA384 and,
  except in the groups section, X25519MLKEM768. Otherwise nginx keeps its
  defaults: both libraries send 2 session tickets per full handshake.
- **Placement**: nginx runs on one logical CPU per core of the first half
  of the cores (their SMT siblings stay idle), the clients on the other
  half (`taskset`, `worker_cpu_affinity auto`).
- **Repetitions**: 3 runs per measure. The two libraries alternate
  (OpenSSL then OpenTLS, then the reverse) and nginx restarts for every
  run. The table gives medians.
- **Server CPU**: besides the rate, the script reads the CPU time of the
  nginx workers from `/proc`. "Per server CPU s" is handshakes (or MB) per
  CPU second. It does not depend on which side is the bottleneck, so it is
  the figure to compare on a busy machine. "Kernel %" is the system-time
  share of that CPU time.
- **`--profile`**: runs `perf record` on nginx with 1 worker, once during
  the handshake load and once during the AES-128-GCM bulk load, for each
  library. nginx runs as a single process under perf. Samples and call
  chains are user-space only (`cpu-clock:u --user-callchains`, enough at
  `perf_event_paranoid` 2): kernel time is not in the profile, only in the
  "kernel %" column. Without perf installed, an unpacked `perf` package
  works: `dnf download perf`, `rpm2cpio … | cpio -id`, then `PERF=path`.
- **Command** for official figures, on a quiet machine:

  ```sh
  NGINX_BIN=/path/to/nginx scripts/bench-e2e.sh --profile > e2e.md
  ```

### Indicative results (2026-12-23, busy machine)

> **Indicative, busy machine**: the 1-minute load was 8.6 to 10.4 while
> other builds ran. Absolute rates are not meaningful; the "per server
> CPU s" ratios and the kernel share are more robust. Same machine as
> above, nginx 1.30.9 (Fedora 45), commit 92394436 (with the wipe change
> below). Server on CPUs 0,1, clients on 2,3,6,7, "workers=2" = one
> worker per server CPU.

| Measure | Unit | OpenSSL 4 | OpenTLS | ratio | OpenSSL per server CPU s | OpenTLS per server CPU s | ratio | kernel % (OpenSSL / OpenTLS) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 1093 | 828 | 0.76 | 1278 | 879 | 0.69 | 14 / 58 |
| full handshake, ecdsa, X25519MLKEM768, workers=2 | hs/s | 1423 | 1392 | 0.98 | 1282 | 852 | 0.66 | 15 / 58 |
| full handshake, rsa, X25519MLKEM768, workers=1 | hs/s | 715 | 248 | 0.35 | 761 | 277 | 0.36 | 9 / 27 |
| full handshake, rsa, X25519MLKEM768, workers=2 | hs/s | 1350 | 431 | 0.32 | 744 | 271 | 0.36 | 9 / 27 |
| full handshake, ecdsa, X25519, workers=1 | hs/s | 1188 | 800 | 0.67 | 1593 | 942 | 0.59 | 17 / 61 |
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 669 | 556 | 0.83 | 1252 | 834 | 0.67 | 15 / 58 |
| full handshake, ecdsa, P-256, workers=1 | hs/s | 1395 | 792 | 0.57 | 1587 | 908 | 0.57 | 16 / 55 |
| s_time -new (serial), ecdsa, X25519MLKEM768 | conn/s | 650 | 594 | 0.91 | 1569 | 1074 | 0.68 | 14 / 56 |
| s_time -reuse (serial), ecdsa, X25519MLKEM768 | conn/s | 1157 | 1246 | 1.08 | 2142 | 2139 | 1.00 | 16 / 58 |
| bulk AES-128-GCM, 1 stream, workers=1 | MB/s | 871 | 1053 | 1.21 | 1472 | 1375 | 0.93 | 61 / 64 |
| bulk AES-128-GCM, 2 streams, workers=2 | MB/s | 1597 | 1087 | 0.68 | 1261 | 1311 | 1.04 | 62 / 62 |
| bulk AES-256-GCM, 1 stream, workers=1 | MB/s | 833 | 877 | 1.05 | 1104 | 1291 | 1.17 | 66 / 57 |
| bulk AES-256-GCM, 2 streams, workers=2 | MB/s | 1391 | 1471 | 1.06 | 1311 | 1342 | 1.02 | 59 / 57 |
| bulk ChaCha20-Poly1305, 1 stream, workers=1 | MB/s | 782 | 781 | 1.00 | 1023 | 987 | 0.96 | 49 / 52 |
| bulk ChaCha20-Poly1305, 2 streams, workers=2 | MB/s | 776 | 1135 | 1.46 | 1017 | 1062 | 1.04 | 47 / 45 |

What the table shows:

- **Bulk**: on par. Server efficiency is 0.93 to 1.17 of OpenSSL. In both
  libraries about 60 % of the worker's CPU is kernel time (socket copies).
- **Resumption**: on par (1.00).
- **Full handshakes**: behind. 0.57 to 0.69 of OpenSSL's efficiency with
  ECDSA, 0.36 with RSA-2048. The primitives do not explain it: RSA-2048
  signing is at 1.06 in the table above, and P-256 signing (0.74) is only
  8.5 % of the handshake profile. The P-256 group row is also lower
  because P-256 ECDH is at 0.63 – 0.65. Most of the gap comes from the
  surrounding code, analysed below.

### Profile findings (handshake: ECDSA P-256, X25519MLKEM768, 1 worker)

Kernel time: the OpenTLS worker spends 55 – 61 % of its CPU in the kernel
on full handshakes, against 14 – 17 % for OpenSSL. In one direct
measurement (8 136 handshakes) OpenTLS used 201 µs of user time and 267 µs
of system time per handshake; OpenSSL used 266 µs user and 46 µs system.
**OpenTLS's user-space code is already faster than OpenSSL's; the
handshake gap is kernel time.**

Main user-space items (share of the worker's user samples):

| Item | Share | Where |
|---|---:|---|
| Key exchange + ML-KEM encapsulation (`HybridEncapsKey::encapsulate`, X25519 ladder) | 13 % | primitives |
| ECDSA signing | 8.5 % | primitives |
| HKDF (`hkdf_expand`), of which re-keying HMAC (`HmacAny::new`) | 13 %, 7.9 % | `crates/crypto-core/src/kdf/hkdf.rs:54`, called by `crates/tls-proto/src/key_schedule.rs:79` |
| Wiping locked buffers (`sys::zeroize`) | 12.6 % before the fix below, 4.5 % after | `crates/crypto-core/src/sys/locked.rs` |
| Rebuilding the certificate and key for every connection (`Inner::start` → `certified_parts`) | 10 % (ECDSA), **48 % (RSA)** | `crates/compat-openssl/src/ssl/conn.rs:1161`, `:829`, `:854` |
| Session tickets (`send_tickets`: derivation, sealing, a temporary `SSL_SESSION`) | 7.7 % | `crates/tls-proto/src/server.rs:1755`, `crates/compat-openssl/src/ssl/session_cache.rs:234` |
| Transcript hash | 2.2 % | primitives |

Bulk (AES-128-GCM): `gcm_stitched::seal` takes 43 % of user samples,
against 50 % for `ossl_aes_gcm_encrypt_avx512` in OpenSSL. `memmove`
takes 28 % (OpenSSL: 18 %): nginx's own copy (12 %, the same in both),
then two copies that OpenSSL does not make: `Inner::send` (8 %) and
`RecordCipher::seal` (7.4 %).

### Waste outside the primitives and proposals

Estimated gains are in server CPU per full handshake (ECDSA unless
stated), from the profile shares above; to be confirmed by A/B runs on a
quiet machine.

1. **A locked region for every short-lived secret** (the largest item).
   - What happens: every `SecretBytes` (each `Secret::expand_label` output,
     `extract`, the resumption PSK, ticket state) is its own
     `mmap` + `mprotect` + `madvise` + `mlock`, then `munlock` + `munmap`
     (`crates/crypto-core/src/sys/locked.rs`, `Region::new` / `Drop`).
     That is six system calls and a page fault for 32 – 48 bytes, about 20
     times per handshake, and it accounts for most of the 55 – 61 % kernel
     share.
   - Proposal: a per-thread pool of locked pages cut into fixed slots
     (64 / 128 bytes) inside `sys/`, with slots wiped on release and pages
     kept mapped. This keeps the S5 guarantees (no swap, no core dump,
     wiped). Alternatively, keep `mlock` only for long-lived keys and put
     per-connection secrets on the zeroized heap, as the module
     documentation already intends ("reserved for long-lived secrets") and
     as OpenSSL does.
   - Estimated gain: −40 to −50 % of handshake CPU, i.e. ECDSA handshakes
     on par with or above OpenSSL. This touches decisions.md §1.1 (S5), so
     it needs a decision.
2. **Certificate and key rebuilt for every connection**.
   - What happens: `Inner::certified` (`crates/compat-openssl/src/ssl/conn.rs:1161`)
     calls `certified_parts` for every `SSL`. That re-encodes the
     certificate (`X509::encode`, `:806`), rebuilds the private key from
     the `EVP_PKEY` (`EvpPkey::store_private`,
     `crates/compat-openssl/src/pkey.rs:5276`) and re-parses the
     certificate's public key (`CertifiedKey::new`). For ECDSA that means
     computing d·G again (`EcPrivateKey::from_limbs`); for RSA it means
     computing two Montgomery contexts (`Monty::new`) for the private key
     and one for the public key.
   - Proposal: cache the `Arc<CertifiedKey>` in the `SSL_CTX` and clear it
     whenever the certificate, chain, key or sigalgs change. `Arc` already
     makes sharing free.
   - Estimated gain: −10 % (ECDSA), **−45 % (RSA)** of handshake user CPU,
     i.e. roughly double the RSA handshake rate.
3. **HMAC re-keyed for every HKDF-Expand-Label**.
   - What happens: each `hkdf_expand` hashes the ipad / opad blocks again
     for the same PRK (`crates/crypto-core/src/kdf/hkdf.rs:54`). A handshake
     makes about 20 expansions from 5 PRKs.
   - Proposal: keep the keyed `HmacAny` state with each `Secret` in
     `tls-proto` (the PBKDF2 trick).
   - Estimated gain: −3 to −4 % of user CPU.
4. **Extra copies on the write path** (bulk).
   - `RecordCipher::seal` (`crates/tls-proto/src/record/cipher.rs:220`)
     copies the plaintext into the output and then encrypts in place. An
     out-of-place seal would save one pass over the data.
   - `Inner::send` (`crates/compat-openssl/src/ssl/conn.rs:1462`) copies
     `take_tls()` into `self.out` even when `self.out` is empty. Moving the
     vector instead (or swapping buffers to keep their capacity) saves one
     more pass, and so would `drain(..n)` at `:1471` after partial writes.
   - Estimated gain: −10 to −15 % of bulk server CPU.
5. **Allocations per read and per record**.
   - `Inner::fill` (`conn.rs:1495`) allocates a zeroed 16.5 KiB `Vec` on
     every transport read, then copies it into `inbuf`.
   - `take_tls` (`crates/tls-proto/src/conn.rs:896`) hands over the
     outgoing vector with `mem::take`, so the next record reallocates.
   - Proposal: reuse buffers owned by the connection.
   - Estimated gain: 1 – 3 %.
6. **Ticket issuance**.
   - What happens: each ticket builds a full `ServerSession`, encodes it,
     creates and frees a temporary `SSL_SESSION`
     (`session_cache.rs:234` → `v1_adopt_session` → `SSL_SESSION_free`)
     and decodes the session it has just encrypted.
   - Proposal: skip the round trip when no new-session callback or
     internal cache is configured.
   - Estimated gain: 2 – 4 %.

Implemented (separate commit, A/B evidence in its message):
`LockedBuf::drop` now wipes only the bytes the buffer ever exposed
(`len · size_of::<T>()`) instead of the whole 4 KiB page, one volatile
byte at a time. Every byte that held a secret is still wiped. The rest of
the page was never reachable and is unmapped right after. Result: wiping
fell from 12.6 % to 4.5 % of user samples, and user CPU per handshake from
275 to 257 µs (median of 4 alternated pairs, busy machine).

### Follow-up: items 2 to 6 (2026-12-23, provisional)

> **Provisional, busy machine** (1-minute load 1.1 to 2.8). A/B runs
> alternate the old and new libraries; the coordinator re-measures on a
> quiet machine. Figures in each commit message.

| Item | Status | A/B (busy machine) |
|---|---|---|
| 2. Certified key rebuilt per connection | **done**: per-context cache (`crates/compat-openssl/src/ssl/cert_cache.rs`) | handshakes per server CPU s (`bench-e2e.sh`, 1 worker, X25519MLKEM768): ECDSA 1854 → 2040 (+10 %), RSA-2048 600 → 1370 (× 2.3); ratio to OpenSSL 0.68 → 0.73 (ECDSA), 0.38 → 0.87 (RSA) |
| 3. HMAC re-keyed per HKDF-Expand-Label | **done**: `HkdfPrk` (crypto-core), kept by each `Secret` | `tls-proto` bench, instructions per iteration: resumption −2.6 %, full handshake −1.0 % |
| 4. Write path copies | **partly**: `append_tls` (swap, no copy) and positional writes in `Inner::send` | bulk server efficiency ratio to OpenSSL (with item 5): AES-128-GCM 0.95 → 1.03, ChaCha20-Poly1305 0.99 → 1.02 |
| 5. Allocations per read / record | **done**: one read buffer per connection; record buffer capacity reused through `append_tls` | measured with item 4 |
| 6. Ticket issuance round trip | **not done** (see below) | — |

How the certified-key cache stays correct: no setter invalidates it.
An entry is reused only when every input matches at lookup time: the
current DER of the certificate and chain (an `X509` can be modified in
place), the key's address and its material stamp (`EvpPkey::stamp`,
unique in the process and renewed by `EVP_PKEY_assign`, so a freed key
reallocated at the same address does not match), the
`SSL_CTX_set1_sigalgs_list` restriction and the serverinfo SCT list. The
storage (4 entries) is shared by a context and its connections, behind a
lock of that context only, never held while building. Each lookup still
re-encodes the certificates (cheap next to the key rebuild).
`tests/diff/libssl_cert_change.c` changes the pair, the chain, the
sigalgs and the X509 itself between handshakes on one `SSL_CTX`.

Not done, and why:

- **Out-of-place record sealing** (`RecordCipher::seal` still copies the
  plaintext into the record, then encrypts in place). Removing the copy
  needs AES-GCM and ChaCha20 kernels reading from a separate source
  (the stitched VAES kernel and its fallbacks), and `tls-proto` forbids
  `unsafe`, so the output bytes would still have to be initialised (a
  `memset` in place of the `memcpy`): a modest gain for audited `asm!`
  changes. Left for a dedicated crypto-core change.
- **Ticket issuance** (item 6): the server `SSL_SESSION` built for each
  ticket is visible to C even without callbacks or an internal cache
  (`SSL_get_session` / `SSL_get1_session` give the session of the last
  ticket, as in OpenSSL), so it cannot be skipped. Only the decode of the
  just-encoded state could go, and that needs a change of the public
  `Ticketer` trait for about 1 % of the handshake. The resumption PSK of
  each ticket already benefits from item 3.

## Parallelism inside one handshake (2026-12-26, decisions.md §1.37)

Same machine, busy (other builds running on some cores): medians, single
process, client and server in memory. `seq` = `Parallelism::Sequential`,
`par` = forced, `auto` = default.

**Thread cost** (`cargo run --release -p crypto-core --example
parallel_speed`): `parallel::join` with empty jobs (spawn + join of one
scoped thread) 23 µs; with an X25519 key generation in the helper 34 µs
(the fresh thread seeds its own DRBG and maps its own locked-memory slab,
§1.33). In a TLS handshake the forced split costs about 65 µs per step.

**Hybrid key exchange halves** (same tool, µs per operation, seq / par):

| Group | keygen | encaps | decaps |
|---|---|---|---|
| X25519MLKEM768 | 34 / 80 | 40 / 39 | 37 / 45 |
| SecP256r1MLKEM768 | 43 / 83 | 91 / 90 | 80 / 70 |
| SecP384r1MLKEM1024 | 109 / 101 | 359 / 362 | 295 / 282 |
| X448MLKEM1024 | 234 / 218 | 410 / 408 | 221 / 201 |

The ML-KEM half costs 15 – 40 µs, less than a helper thread: no gain is
possible on the ML-KEM hybrids, and `Auto` keeps them sequential. HQC
(keygen / encaps / decaps: HQC-1 0.59 / 1.30 / 1.90 ms, HQC-3 1.66 / 3.69 /
5.31 ms, HQC-5 3.39 / 7.50 / 10.72 ms) dominates its groups; `Auto` splits
only the groups whose non-HQC part is heavy enough (X448: `HQCKEM256X448`,
`HQCKEM256MLKEM1024X448`).

Full TLS 1.3 handshakes (`cargo bench -p tls-proto -- tls13/parallel`,
P-256 certificate, ms, seq / auto / par): X25519MLKEM768 0.358 / 0.358 /
0.559; SecP384r1MLKEM1024 1.076 / 1.078 / 1.232; MLKEM1024X448 1.12 – 1.19
/ 1.09 – 1.16 / 1.13 – 1.31; HQCKEM192X25519 11.8 / 11.9 / 12.1;
HQCKEM256X448 22.9 – 24.1 / 23.0 – 24.2 / 23.3 – 23.9;
HQCKEM256MLKEM1024X448 24.0 – 24.4 / 22.5 – 23.3 / 23.0 – 23.6. The
expected saving on the HQC + X448 groups (about 0.8 ms of 23 ms) is within
the run-to-run noise; `Auto` is never slower than `seq` beyond the noise.

**Chain signatures** (`cargo bench -p pki-x509 -- verify/parallel`, whole
`verify` of a root → intermediate → leaf chain, two links, µs, seq / par /
auto):

| Keys | seq | par | auto |
|---|---|---|---|
| Ed25519 | 81 | 70 | 81 |
| RSA-2048 | 767 | 792 | 765 |
| P-256 | 125 | 98 | 99 |
| P-384 | 505 | 310 | 305 |
| ML-DSA-65 | 102 | 85 | 99 |
| ML-DSA-87 | 147 | 111 | 148 |
| SLH-DSA-SHA2-128s | 356 | 211 | 207 |
| SLH-DSA-SHA2-128f | 984 | 548 | 544 |

Verification needs no randomness and no secret, so the helper thread is
cheaper than in the key exchange: `par` already wins 10 – 25 µs on Ed25519
and ML-DSA chains, but that is in the noise of a loaded server, where the
extra thread competes with other connections; `Auto` (saving ≥ 150 µs
estimated) keeps those sequential and takes the P-256 (-21 %), P-384
(-40 %) and SLH-DSA (-42 to -45 %) chains. The RSA-2048 chain time is not
in its signatures (9 µs each): no gain possible.

## Batch API — multi-buffer AEAD and hashing (2026-12-26, decisions.md §1.38)

Same machine (i7-11390H, AVX-512 + IFMA + VAES + SHA-NI), busy (load
average 6 – 8 from other builds): ratios vary by ±0.1 between runs.
`cargo bench -p crypto-core --bench batch`: one call per message versus
one batch call over the same messages, distinct keys and nonces per
message (the many-sessions case), equal lengths in one case. Ratio =
batch / single throughput (> 1: batch faster). The open rows use wrong
tags: they measure the tag check, the decryption of valid items costing
what sealing does.

| Case | 64 B ×8 | 64 B ×64 | 256 B ×8 | 256 B ×64 | 1 KiB ×8 | 1 KiB ×64 | 16 KiB ×8 | 16 KiB ×64 |
|---|---|---|---|---|---|---|---|---|
| ChaCha20-Poly1305 seal | 1.26 | 2.16 | 1.56 | 1.86 – 2.00 | 1.02 – 1.07 | 1.16 | 1.01 | 0.99 |
| ChaCha20-Poly1305 open | — | 2.35 | — | 1.81 – 1.94 | 1.07 | 1.16 – 1.17 | 1.01 | 1.07 |
| AES-128/256-GCM seal | 1.5 – 1.8 | 1.5 – 1.8 | 0.95 – 1.07 | 1.05 – 1.15 | loop: 0.93 – 0.96 (noise) | loop: 0.96 | loop: 0.99 | loop: 0.97 |
| AES-128/256-GCM open | 1.1 – 1.4 | 1.1 – 1.4 | — | 1.09 | 1.01 – 1.04 | 1.01 – 1.07 | 1.00 | 1.00 – 1.04 |
| SHA-256 | — | 2.2 – 3.0 | — | 2.16 | 1.05 | 1.92 | 0.97 | 1.87 |
| SHA-384 / SHA-512 | — | 5.0 – 6.0 | 4.75 | 5.0 | 4.3 | 4.5 | 4.2 | 4.2 |
| SHA3-256 / 512, SHAKE128 / 256 | — | 3.7 – 4.5 | 3.7 – 3.9 | 3.8 – 4.0 | 3.9 – 4.3 | 3.7 – 4.1 | 3.9 – 4.5 | 3.6 – 4.6 |

Absolute values at 1 KiB ×64: ChaCha20-Poly1305 seal 1522 → 1762 MB/s,
SHA-256 1214 → 2335 MB/s, SHA-512 477 → 2157 MB/s, SHA3-256 491 → 1951
MB/s. At 16 KiB the single-message paths are already at the core's limit
(ChaCha20 AVX-512 ×16 blocks, stitched VAES AES-GCM 8.5 – 9.8 GB/s): the
batch path then is a plain loop.

**What runs across messages** (`crypto_core::batch`):

- ChaCha20-Poly1305: one-time Poly1305 keys (block 0 of every message)
  and the tail blocks of all messages through a 16-lane (AVX-512) or
  8-lane (AVX2) ChaCha20 kernel where each lane is an independent state
  (`arch::x86_64::chacha20_simd::blocks_multi_*`); bodies through the
  single-message ×16 kernel. Poly1305 of messages up to 34 blocks
  (≈ 540 bytes with AAD) through an 8-lane IFMA Horner kernel (52-bit
  limbs, one lane per message, a lane refilled as soon as its message
  ends; `poly1305_ifma::multi_steps`), with at least 3 such messages;
  longer messages keep the single-message 8-way IFMA Poly1305, which is
  already faster per byte.
- AES-GCM: the tag masks `E(K, J₀)` of all messages and the whole
  keystream of messages ≤ 64 bytes through a multi-key AES-NI kernel
  (8 independent keys and blocks in flight, `aes_ni::encrypt_multi_key`:
  4.1 ns per block against 0.9 for the VAES ×4 single-key loop, so it only
  helps where the single path pays its pipeline latency); longer bodies
  use the single-key VAES CTR, and GHASH borrows each key's precomputed
  powers (no copy). Messages ≥ 512 bytes are sealed one by one, the
  single seal stitching CTR and GHASH in one pass.
- Hashing: SHA-256 ×16 (AVX-512) from 6 messages when SHA-NI is present
  (one SHA-NI block costs about one AVX-512 lane, hence the ~1.0 at 8
  messages), SHA-384 / 512 ×8 (AVX-512) and Keccak-f[1600] ×8 from 3
  messages; each lane carries its own state and takes the next message
  when its own is done.

**Discarded (measured)**: multi-key AES for bodies > 64 bytes (slower than
VAES single-key, 4.1 vs 0.9 ns per block); 8-lane Poly1305 for long
messages (up to 1100 blocks: 16 KiB batches four times slower than the
8-way single kernel); per-byte volatile wiping of keystream buffers
(replaced by word-wise `zeroize_bytes`).

**Security**: every item gets its own verdict; opening computes all tags
first, compares them in constant time (`ct::eq`) and decrypts only the
verified items; keystream and one-time key buffers are wiped. Outputs are
byte-identical to one-by-one calls (`crypto-core/tests/batch.rs`: random
counts 0 – 64, lengths 0, 1, 15, 16, 63, 64, 1500, 16 KiB and random,
tampered tags, AAD and ciphertexts, bad nonce / tag lengths; `arch` tests
of each multi-lane kernel against the portable code). Constant time:
`examples/ct_audit` section `batch` (open ×8 with a bad tag first / last,
seal with fixed / random keys; |t| 1.4 – 3.2, threshold 4.5).

**Not done**: no multi-key VAES kernel (four keys per 512-bit register
would need per-lane round keys, i.e. 4× the key loads); no GHASH across
messages (aggregated reduction already amortises it per message); AVX2-
only CPUs not measured (the AVX2 ChaCha20 and Keccak paths are tested,
not timed).

## Batch 1 — AES, AES-GCM, GHASH/POLYVAL (2026-11-30)

### Results (MB/s, higher = better)

| Algorithm | Op. | OpenTLS before (portable) | OpenTLS after | OpenSSL accelerated | Ratio OpenTLS / OpenSSL | Gain |
|---|---|---:|---:|---:|---:|---:|
| aes-128-gcm | encryption | 132 | **9 867** | 11 650 | 0.85 | × 75 |
| aes-256-gcm | encryption | 109 | **8 349** | 10 273 | 0.81 | × 77 |
| aes-128-cbc | encryption | 46 | **2 054** | 2 155 | 0.95 | × 45 |
| aes-128-cbc | decryption | 161 | **6 164** | 12 477 | 0.49 | × 38 |
| aes-256-cbc | encryption | 36 | **1 482** | 1 582 | 0.94 | × 41 |
| aes-256-cbc | decryption | 123 | **5 499** | 9 057 | 0.61 | × 45 |

For comparison, OpenSSL without acceleration: 142 (aes-128-gcm), 107
(aes-256-gcm), ≈ 440 / 320 (CBC) MB/s; OpenTLS's fixsliced portable core,
in constant time, is on par with unaccelerated OpenSSL for GCM.

Throughput of the components alone (AES-128, internal measurement, 16 KiB):

| Component | MB/s |
|---|---:|
| Raw AES, VAES 16 blocks | ≈ 25 500 |
| VAES CTR32 stream (counters in registers) | ≈ 26 000 |
| VPCLMULQDQ GHASH (16 aggregated blocks) | ≈ 11 400 |

GCM chains two passes (CTR then GHASH): `1 / (1/26 000 + 1/11 400)`
≈ 7 900 MB/s, consistent with the end-to-end measurement.

### What was implemented

- `arch/x86_64/aes_ni.rs`:
  - AES-NI with 8 interleaved blocks (the `AESENC` latency, 3–4 cycles, is
    hidden by 8 independent streams); AVX-512 VAES, 4 `zmm` registers,
    i.e. 16 blocks per iteration, keys broadcast across the 4 lanes;
  - decryption keys in "equivalent form" (`AESIMC`, FIPS 197
    §5.3.5), computed on the first decryption;
  - GCM CTR32 stream with counters incremented **in registers**
    (`VPADDD` on the byte-reversed big-endian word), without going through
    memory: this path takes GCM from ≈ 3 000 to ≈ 9 800 MB/s;
  - CBC encryption with the round keys kept in registers (the mode
    is sequential: the `AESENC` latency bounds throughput, as in OpenSSL).
- `arch/x86_64/polyval_clmul.rs`:
  - 128 × 128-bit product in 4 `PCLMULQDQ`; **aggregation** of 8
    (PCLMULQDQ) or 16 (VPCLMULQDQ, 4 blocks per register) blocks with the
    powers `H₁ … H₁₆`, 256-bit products summed without reduction;
  - Montgomery reduction in registers (2 `PCLMULQDQ` by the constant
    `0xC2…01`); the accumulator never leaves the vector registers;
  - a single code path for GHASH (blocks reversed by `PSHUFB`) and POLYVAL
    (AES-GCM-SIV).
- Single selection per process (`arch::aes_impl`, `arch::clmul_impl`,
  `OnceLock`): VAES-512 › AES-NI › portable; VPCLMULQDQ-512 › PCLMULQDQ
  › portable.
- `Gcm` precomputes the powers of `H` once per key (otherwise each
  message paid for 15 portable multiplications); counter batches raised from
  4 to 32 blocks; CBC decryption batches raised from 4 to 32 blocks.
- MSRV raised from 1.88 to 1.89 (stabilisation of the AVX-512 intrinsics).

### Security

- `unsafe` limited to unaligned loads / stores (pointers derived
  from exact-size references) and to calls of `#[target_feature]`
  functions, each justified by `// SAFETY:`; none in the
  rest of the crate.
- AES-NI, VAES, PCLMULQDQ and VPCLMULQDQ run in constant time
  (no table in memory); no branch or indexing depending on a
  secret; the choice of implementation depends only on the (public) CPU
  features.
- Hardware round keys and powers of `H` wiped on `Drop`.
- *dudect* audit (`cargo run --release --example ct_audit -- aes|ghash`):
  AES-128 fixed/random block |t| = 0.81, fixed/random key |t| = 1.73,
  AES-GCM/GHASH fixed/random key |t| = 1.48 — no leak detected
  (threshold 4.5).

### Validation

- `cipher::aes::batch_tests::hardware_matches_portable_bit_for_bit`: AES-NI
  and VAES against the portable core, 3 key sizes, batches of 0 to 100 blocks,
  encryption / decryption, CTR32 with counter wrap-around modulo 2³²
  and lengths not multiple of 16, CBC.
- `mac::polyval::tests::hardware_matches_portable_bit_for_bit`: PCLMULQDQ
  and VPCLMULQDQ against the portable version, POLYVAL and GHASH, lengths
  covering groups of 16, of 8 and remainder, in successive calls.
- FIPS 197 / SP 800-38D / RFC 8452 vectors and existing differential tests
  against OpenSSL (`tests/aes_aead.rs`, `tests/aes_modes.rs`);
  `scripts/check.sh`: 526 tests, 0 failures (534 after batches 2 to 4, 536
  after pass 2).

### Remaining deviation and leads

- **GCM (0.81–0.85)**: OpenSSL "stitches" CTR and GHASH into a single loop
  (a single memory pass, the AES and PCLMUL units working in
  parallel). Lead: stitched VAES + VPCLMULQDQ loop, GHASH of the blocks
  encrypted in the previous iteration.
- **CBC decryption (0.49–0.61)**: backup copy of the ciphertexts and
  generic XOR around one call per batch. Lead: dedicated in-register CBC
  decryption. Low priority: CBC is exposed only for PBES2
  (`decisions.md` §1.12), on small data.

## Batch 2 — ChaCha20-Poly1305 (2026-11-30)

| Measurement | Before | After | OpenSSL accelerated | Ratio |
|---|---:|---:|---:|---:|
| chacha20-poly1305 (MB/s) | 560 | **3 822 – 4 024** | 4 518 – 4 661 | 0.85 – 0.87 |
| ChaCha20 alone (internal measurement, MB/s) | ≈ 600 | ≈ 7 200 | 6 854 (`speed -evp chacha20`) | 1.05 |
| Poly1305 alone (internal measurement, MB/s) | 2 931 | ≈ 12 000 | — | — |

- `arch/x86_64/chacha20_simd.rs`: word-sliced representation (one block per
  32-bit lane), **16 blocks** per iteration with AVX-512 (native
  `VPROLD`), **8** with AVX2 (16/8 rotations via `VPSHUFB`); transposition
  in registers (`VPUNPCK*`, `VSHUFI32X4`, `VPERM2I128`), the stream never
  goes through memory. The 32-bit counter never overflows in
  the vector path (blocks beyond go to the portable version, which
  propagates the carry into word 13 as OpenSSL does).
- `arch/x86_64/poly1305_ifma.rs`: **AVX-512 IFMA**, 8 Horner lanes in
  `r⁸` recombined by `r⁸ … r¹`, in the 44/44/42-bit representation of
  the portable version (which fits in IFMA's 52-bit inputs);
  used from 32 blocks upwards.
- Remaining deviation: two passes (ChaCha20 then Poly1305) instead of a
  stitched loop.
- Constant time: *dudect* on 2 KiB (vector paths and scalar
  remainder): fixed/random key |t| = 0.68, open with wrong tag at
  the start/at the end |t| = 1.72.
- Validation: `cipher::chacha20::tests::simd_matches_portable_bit_for_bit`
  (counter overflow included), `mac::poly1305::tests::ifma_matches_portable_bit_for_bit`
  (including maximal `r` and `s`).

## Batch 3 — SHA-2 / SHA-3 (2026-11-30)

| Algorithm | Before | After | OpenSSL accelerated | Ratio |
|---|---:|---:|---:|---:|
| sha256 (SHA-NI, already present) | 1 660 | 1 636 | 1 621 | 1.01 |
| sha512 | 492 | **556 – 574** | 734 – 740 | 0.75 – 0.78 |
| sha384 | 502 | **550 – 588** | 716 – 759 | 0.75 – 0.78 |
| sha3-256 (unchanged) | 374 | 377 | 444 | 0.85 |

- `arch/x86_64/sha512_avx2.rs`: vectorised message schedule (2 words
  per register, `PALIGNR` for `W[t−15]` / `W[t−7]`), `Wₜ + Kₜ` precomputed,
  scalar rounds with `RORX` (BMI2). This processor does not have SHA512-NI
  (Arrow Lake and later).
- Remaining deviation: OpenSSL interleaves the schedule computation with the rounds
  (and processes that of two blocks at a time); SHA-3: scalar Keccak
  (OpenSSL too), a single-state or multi-state AVX-512 version (for
  ML-KEM / ML-DSA / SLH-DSA-SHAKE) is the next lead.
- Validation: `arch::tests::sha512_avx2_matches_portable_bit_for_bit`.

## Batch 4 (RSA part) — AVX-512 IFMA modular exponentiation (2026-11-30)

| Operation (op/s) | Before | After | OpenSSL accelerated | Ratio |
|---|---:|---:|---:|---:|
| rsa2048 sign | 1 044 | **2 782 – 2 825** | 3 416 – 3 454 | 0.81 – 0.82 |
| rsa2048 verify | 34 118 | **49 136 – 50 042** | 62 513 – 63 401 | 0.79 |
| rsa3072 sign | 332 | **1 195 – 1 206** | 1 179 – 1 190 | 1.00 – 1.02 |
| rsa3072 verify | 14 403 | **24 246 – 24 392** | 29 459 – 30 119 | 0.81 – 0.83 |
| rsa4096 sign | 148 | **561 – 577** | 572 – 573 | 0.98 – 1.01 |
| rsa4096 verify | 8 508 | **15 422 – 15 429** | 16 799 – 17 575 | 0.88 – 0.92 |

- `arch/x86_64/modexp_ifma.rs`: "almost reduced" Montgomery
  multiplication (AMM, Gueron–Krasnov) in radix 2⁵², `VPMADD52LUQ/HUQ`, lanes in
  redundant form normalised once per product, no conditional
  subtraction between products (`4n < R`); moduli from 1 024 to 4 096 bits
  (20 to 80 lanes, number of registers fixed at compile time).
- Fixed-window exponentiation, table scanned in full (constant
  time); the two CRT exponentiations are **interleaved** in the same
  loop (the `T₀ → m → N·m` latency of one is covered by the other).
  Public-exponent version (verification, anti-fault check of the
  signature) using square-and-multiply.
- Also benefits the Miller-Rabin tests of RSA key generation.
- OpenTLS signing remains more expensive by security choice
  (blinding, verification of the produced signature against CRT
  faults, stack wiping) — decision 1.1.
- Constant time: *dudect* RSA-2048 OAEP valid/invalid |t| = 1.01,
  PKCS#1 v1.5 signature fixed/random digest |t| = 1.61.
- Validation: `bigint::tests::ifma_pow_matches_portable` (1 024 to 4 096
  bits, bases 0, 1, n − 1, modulus `2^(64L) − 1`, short and long exponents,
  one and two instances, public-exponent version); RSA differential tests
  against OpenSSL.

## Pass 2 — complementary optimisations (2026-11-30)

Each remaining optimisation from batches 1 to 4 was implemented, tested bit for
bit against the portable version, then **measured**: those that win are
kept, the others are removed from the code and recorded below
(decision 1.7: "discarded, measured"). The removed attempts are described here
so that they are not redone without a new reason (another microarchitecture).

### End-to-end results after pass 2

| Algorithm | Before pass 2 | After pass 2 | OpenSSL accelerated | Ratio |
|---|---:|---:|---:|---:|
| aes-128-cbc decryption (MB/s) | 6 133 | **21 770 – 21 828** | 12 101 – 12 114 | **1.80** |
| aes-256-cbc decryption (MB/s) | 5 850 | **15 592 – 16 062** | 8 808 – 8 904 | **1.75 – 1.82** |
| sha512 (MB/s) | 556 – 574 | **658 – 681** | 737 – 762 | 0.88 – 0.90 |
| sha384 (MB/s) | 550 – 588 | **663 – 678** | 750 – 753 | 0.88 – 0.90 |
| rsa2048 sign (op/s) | 2 782 – 2 825 | **3 121 – 3 122** | 3 481 – 3 483 | 0.90 |
| rsa2048 verify (op/s) | 49 136 – 50 042 | **97 902 – 101 198** | 63 356 – 64 690 | **1.55** |
| rsa3072 sign / verify (op/s) | 1 206 / 24 392 | **1 273 – 1 288 / 53 900 – 55 459** | 1 199 – 1 212 / 30 234 – 30 911 | **1.05 / 1.74** |
| rsa4096 sign / verify (op/s) | 577 / 15 422 | **597 – 617 / 36 714 – 38 238** | 569 – 581 / 17 498 – 17 891 | **1.05 / 2.05** |
| aes-128-gcm, chacha20-poly1305 (MB/s) | 9 296 – 9 867 / 3 822 – 4 024 | 9 502 / 3 849 (unchanged, see discarded) | 11 347 / 4 581 | 0.84 / 0.84 |

RSA verification exceeds OpenSSL because the latter does not use IFMA
for the public exponent (generic path), whereas OpenTLS does; the
signature remains more expensive by security choice (blinding,
anti-fault verification, stack wiping).

### Optimisations kept

| Optimisation | Measurement | Detail |
|---|---|---|
| **In-register CBC decryption** (AES-NI 8 blocks, VAES-512 16 blocks, VAES-256 16 blocks) | aes-128-cbc dec 6 133 → 21 800 MB/s (× 3.6) | All the ciphertexts of the group are loaded before any store (no backup copy); previous ciphertext of each lane rebuilt in registers (`VALIGNQ` in 512 bits, `VPERM2I128` in 256 bits). `cipher::aes::batch_tests` (0 to 100 blocks). *dudect* audit 33 blocks: \|t\| = 2.8 – 3.0 (A/A control: 1.7 – 1.9; fixed non-zero: 1.9 – 2.5) — no leak detected. |
| **256-bit VAES** (AVX2, without AVX-512: Alder Lake, Raptor Lake, Zen 3) | CTR32 9 917 → 19 807 MB/s; CBC dec 10 587 → 19 586 MB/s (forced on i7-11390H, against AES-NI) | 16 blocks per iteration in 8 `ymm`; new implementation `AesImpl::Vaes256`, chosen when VAES exists without AVX-512. Tested bit for bit (forced path). |
| **R² cached per modulus** (`Monty::hw_rr`, `OnceLock`) | rsa2048 verify 50 042 → 99 125 op/s; sign 2 825 → 2 981 | `2^(104·L) mod n` is no longer recomputed on each exponentiation. |
| **Vector IFMA normalisation with carry lookahead** | rsa2048 sign 2 981 → 3 122 op/s (+ 5 %) | Two vector carry passes (`VALIGNQ`), then propagation of the 0/1 carries via masks: lanes to increment `((G ≪ 1) + P) ⊕ P` (128-bit integer addition) instead of a scalar chain of `L` carries. Constant time. Targeted test `arch::x86_64::modexp_ifma::tests::normalize_matches_scalar_carries` (runs of 2⁵² − 1 lanes across 10 registers). |
| **SHA-512: schedule/round interleaving + OpenSSL's Maj** | 556 → 640 MB/s (+ 15 %) | Next schedule pair computed every 2 rounds; `Maj = ((a ⊕ b) ∧ (b ⊕ c)) ⊕ b` with `a ⊕ b` reused in the next round. Measured separately: Maj alone + 3 % (575), interleaving alone ± 0 — it is the combination that wins (the latency freed by Maj leaves room for the interleaved vector instructions). |
| **SHA-512: schedule of two blocks at a time** | 631 → 670 MB/s on average (+ 6 %, 3 + 3 measurements) | One 128-bit lane per block in a `ymm` (`VPALIGNR` and shifts operate lane by lane); the second block rereads its `Wₜ + Kₜ`. Measured bound "rounds only, free schedule": ≈ 795 MB/s. |
| **ChaCha20: vector path for message tails** (4 to 8 blocks) | AEAD 256 B: 364 → 386 MB/s; 448 B: 434 → 583 MB/s (+ 34 %) | Stream of 8 blocks through the AVX2 kernel into a wiped buffer, unused bytes kept for the next call. Measured threshold: 2 blocks lose (219 versus 267 MB/s), 3 blocks lose slightly (308 versus 327), hence 4 blocks. |

### Discarded optimisations (measured)

| Attempt | Measurement | Reason |
|---|---|---|
| **Stitched AES-GCM** (VAES + VPCLMULQDQ in one loop, GHASH of the previous group during the AES rounds of the current group) | 9 400 – 9 800 → 7 900 – 8 000 MB/s (− 17 %) | On Tiger Lake, `VAESENC zmm` and `VPCLMULQDQ zmm` both go through port 0 only: no overlap possible, and the common loop spills registers (735 stack accesses). The two separate passes (26 and 18 GB/s) are already at the limit of that port. Opening cannot be stitched anyway: the tag is verified before decryption (no unauthenticated data written). To retry on a microarchitecture where AES and CLMUL have distinct ports (Zen 4/5). |
| **Karatsuba GHASH** (3 `PCLMULQDQ` per product instead of 4, cross term corrected once per group) | PCLMUL 14 163 versus 14 180 MB/s; VPCLMUL 18 659 versus 18 244 MB/s | Equal within measurement precision: the added `XOR` and `PSHUFD` offset the saved product (`PCLMULQDQ` throughput of one per cycle). Direct form kept, simpler. |
| **256-bit VPCLMULQDQ** for GHASH (without AVX-512) | 11 570 (groups of 8) / 12 167 (groups of 16) versus 13 706 – 14 210 MB/s with 128-bit PCLMULQDQ | Slower than 128-bit on this processor; without AVX-512, GHASH stays on PCLMULQDQ. |
| **Stitched ChaCha20-Poly1305** (one 8-block IFMA Poly1305 step after each of the first 8 ChaCha20 double rounds of the next group) | 3 904 – 3 938 versus 3 822 – 4 024 MB/s | No gain: `VPMADD52*` (port 0) and the 512-bit ARX operations (ports 0 and 5) compete for port 0, and the loop spills registers (72 `zmm` stack accesses versus 26). |
| **ChaCha20-Poly1305 in slices** (one pass per slice of 1 to 4 KiB, data in L1 cache) | 2 850 (1 KiB), 3 292 (2 KiB), 3 578 – 3 728 (4 KiB) versus 3 822 – 4 024 MB/s | Each Poly1305 call recomputes `r⁵ … r⁸` and recombines its 8 lanes: the fixed cost dominates; 16 KiB already fit in cache. |
| **AVX2 Poly1305** (radix 2²⁶, 4 lanes, then 2 accumulators of 4 lanes and carries in two parallel chains) | 2 796 / 2 840 versus 2 989 – 3 016 MB/s (portable) | AVX2 has only 16 `ymm` registers: accumulators (5 or 10), `r` and `5r` (10) and temporaries spill (264 stack accesses). OpenSSL achieves the gain in assembly with manual register allocation; that is the lead (`asm!`) if processors without IFMA become a priority. The first attempt also revealed a trap: the value of a 44/44/42 integer (< 2¹³¹) does not fit in a `u128` — direct conversion of the limbs. |
| **Lazy reduction in IFMA Poly1305** | — (analysis) | Not applicable: the `VPMADD52*` inputs must stay < 2⁵²; full carry propagation after each product is therefore mandatory (the last carry `5c` can reach 2⁵⁴). |
| **Dedicated IFMA squaring** (at round `i`, only the terms `j ≥ i`, `2·a_i mod 2⁵²` and carry correction by mask, registers below the diagonal skipped) | rsa2048 sign 3 122 → 1 436 op/s (÷ 2.2) | Correct (tests), but the variable starting point of the loop (`i/8`) and the diagonal branch prevent full unrolling and register allocation; the ≈ 13 % of products saved are more than lost. A kernel unrolled per size (generator) would be needed. |
| **Montgomery MULX / ADCX / ADOX** in `asm!` (processors without IFMA; two carry chains CF/OF, sliding window without shift) | 16 words: 496 versus 424 ns; 24: 1 004 versus 828 ns; 32: 2 138 versus 1 374 ns (product-scanning portable kernel) | Correct on the first attempt (1 to 64 words), but the loop rereads and rewrites `T` in memory on each row. OpenSSL keeps `T` in registers with fully unrolled kernels generated per size; the portable kernel with two interleaved accumulators remains better. |
| **SHA512-NI** | — | Not implemented: absent from the i7-11390H (Arrow Lake / Lunar Lake and later) and no Intel SDE emulator on the machine; no path is added without an executed test. |

The sources of the removed attempts are kept outside the repository (session
working directory); they are not needed to reproduce the
measurements, the description above is sufficient.

## Batch 5 — elliptic curves, Keccak and PQC (2026-12-01)

### Results (op/s or MB/s, ratio OpenTLS / OpenSSL accelerated)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---:|
| P-256 ECDSA signature | 26 065 | **37 785** | 53 673 | 0.49 → **0.70** |
| P-256 ECDSA verification | 9 074 | **15 276** | 17 161 | 0.52 → **0.89** |
| P-256 ECDH | 8 396 | **14 704** | 22 510 | 0.37 → **0.65** |
| SecP256r1MLKEM768 encaps / decaps | 5 489 / 6 518 | **8 060 / 10 132** | 10 430 / 10 319 | 0.52 / 0.63 → **0.77 / 0.98** |
| X25519 | 23 203 | **30 717** | 34 654 | 0.67 → **0.89** |
| X25519MLKEM768 encaps / decaps | 10 241 / 13 006 | **13 446 / 15 716** | 10 798 / 13 358 | 0.95 / 0.98 → **1.25 / 1.18** |
| SHA3-256 (MB/s) | 374 – 378 | **478 – 484** | 446 – 457 | 0.85 → **1.05 – 1.09** |
| SLH-DSA-SHAKE-128f signature / verification | 64.5 / 397 | **78.1 / 506** | 27.7 / 459 | 2.35 / 0.87 → **2.82 / 1.10** |
| ML-KEM-768 key generation | 23 242 | **29 273** | 24 202 | 0.93 → **1.21** |
| ML-KEM-1024 key generation | 15 950 | **21 804** | 16 173 | 1.00 → **1.35** |
| ML-DSA-65 key generation | 1 595 | **1 943** | 5 938 | 0.27 → 0.33 |

### What was implemented

- **P-256, `arch/x86_64/p256_adx.rs`** (`asm!`, targeted where the compiler
  cannot do it):
  - fully unrolled MULX/ADCX/ADOX Montgomery product, two carry
    chains, reduction specific to the prime (`m = T₀`,
    `m·p = m·2⁹⁶ + m·p₃·2¹⁹² − m`: a single reduction `MULX` per word),
    window of 6 registers that rotates without `MOV`;
  - dedicated squaring (10 + 4 `MULX`, reduction of the low half then addition of
    the high half by linearity);
  - addition and subtraction modulo `p` with operands in registers
    (`ADC`/`SBB`, `CMOVC` or mask);
  - Montgomery product for an **arbitrary** 4-word modulus (order
    `n` of P-256: operations on the ECDSA scalars).
- **Decisive point**: an `asm!` block does not need `#[target_feature]`
  to emit MULX/ADX; the kernels are inlinable `unsafe fn`s,
  chosen once in `Field::new` (`Kind::P256Adx`, `Kind::Any4Adx`).
  With `#[target_feature]`, they were not inlined into the point
  formulas (calls, operands in memory, `OnceLock` test on every product):
  Jacobian doubling 947 → 725 ns just by removing this brake.
- **P-256 inversion by addition chain** (`p − 2 = 1³² 0³¹ 1 0⁹⁶ 1⁹⁴ 0 1`,
  255 squarings + 12 products, BoringSSL / fiat-crypto chain): 6.4 µs
  (binary GCD) → 3.4 µs. For the order `n`, the GCD remains better
  (6.4 versus 6.5 µs by Fermat).
- **AVX2 table lookups** (`arch/x86_64/ct_select.rs`): entries
  read in full, `VPCMPEQQ` masks, `AND`/`OR` accumulation, without a scalar
  barrier; Booth tables (16 projective points) and row of the fixed
  generator table (32 affine points).
- **X25519 in 4 × 64 bits** (`arch/x86_64/fe25519_adx.rs`, technique from
  OpenSSL's `x25519-x86_64`): product (16 + 4 `MULX`, `2²⁵⁶ ≡ 38`), dedicated
  squaring (10 + 4 `MULX`), addition / subtraction with ×38 fold by mask,
  product by 121 666, inversion by the ref10 chain; full Montgomery
  ladder in `arch` (rule: `unsafe` only in `arch/`),
  with an `Adx` capability token created once by a justified `unsafe`.
- **Keccak**:
  - **BMI1/BMI2** variant of the same source code (`ANDN` for χ, `RORX`):
    + 27 % on SHA-3/SHAKE, across all uses;
  - **8 permutations in parallel with AVX-512** (`arch/x86_64/keccak_x8.rs`:
    25 `zmm` registers, θ via two `VPTERNLOGQ`, χ via one `VPTERNLOGQ`,
    `VPROLQ`) and **batched** SHAKE sponge (`digest::sha3::shake_batch`):
    the first blocks of 8 XOFs are squeezed together, the rest by the
    continued sponge — bytes identical to separate XOFs; used
    for the ML-KEM matrix Â (3 blocks ahead) and ML-DSA ExpandA
    (5 blocks).

### Discarded (measured) in this batch

| Attempt | Measurement | Reason |
|---|---|---|
| Specialised P-256 reduction in pure Rust (without `asm!`) | 18.7 → 18.3 ns | The compiler keeps a single serial carry chain. |
| P-256 addition in `asm!` with operands in memory | ECDH unchanged, isolated addition 4.7 → 9 ns | Operands forced into memory on every call; replaced by the version with operands in registers. |
| Inversion by Fermat for the P-256 order `n` | 6.52 versus 6.37 µs (GCD) | Sequence of squarings limited by latency. |

### Remaining

| Primitive | Ratio | Reason / lead |
|---|---:|---|
| Ed25519 signature | 0.37 | Each signature is **verified** before being returned (fault countermeasure, decision 1.1); verification alone is at 1.33. Lead: Edwards arithmetic in 4 × 64 bits (base point table, NAF), like X25519. |
| Ed448 signature / verification, X448 | 0.62 / 0.78 / 0.97 | Field `2⁴⁴⁸ − 2²²⁴ − 1` in MULX/ADX (7 words); same verification after signing for Ed448. |
| P-256 signature / ECDH | 0.70 / 0.65 | Whole point formulas in assembly (values kept in registers between operations); stack wiping and projective randomisation intended. |
| ML-DSA key generation | 0.33 | Cost dominated by the sign + verify consistency test (FIPS 140-3 IG 10.3.A), intended. |
| P-384 ECDH | 0.84 | 6-word MULX/ADX kernel. |

## Batch 6 — Ed25519, P-384, Curve448 (2026-12-01)

### Results (op/s, ratio OpenTLS / OpenSSL accelerated, 2 measurements)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| Ed25519 signature | 10 666 – 11 149 | **16 843 – 17 385** | 29 565 – 30 056 | 0.37 → **0.56 – 0.59** |
| Ed25519 verification | 13 883 – 14 633 | **21 808 – 22 406** | 10 373 – 10 674 | 1.33 → **2.04 – 2.16** |
| P-384 ECDH | 2 664 – 2 691 | **3 476 – 3 635** | 3 162 – 3 360 | 0.83 → **1.07 – 1.09** |
| P-384 ECDSA verification | 2 589 – 2 603 | **3 444 – 3 616** | 2 284 – 2 343 | 1.12 → **1.50 – 1.56** |
| P-384 ECDSA signature | 9 802 – 10 180 | **11 860 – 12 492** | 5 053 – 5 238 | 1.90 → **2.26 – 2.41** |
| Ed448 signature / verification, X448 | 3 201 / 4 084 / 5 518 | unchanged | 5 381 / 5 573 / 5 693 | 0.59 / 0.73 / 0.97 (see "discarded") |

### What was implemented

- **Ed25519 in 4 × 64 bits**: the Edwards formulas (`Ge`, `Niels`,
  unified addition, mixed addition, doubling, verification NAF,
  encoding) are generic over the field arithmetic (`Arith` trait):
  portable 5 × 51 bits or the MULX/ADX token of `fe25519_adx` (product, squaring
  and inversion already written for X25519). Chosen once per public call
  (`with_arith!`), monomorphisation: no dispatch per operation.
  Fixed table of `B` converted once to 4 × 64 bits; row lookups
  in AVX2 (`ct_lookup4`, 3 coordinates). Decoding (square root) left
  portable, the point is converted afterwards. Projective randomisation,
  opaque masks, wiping and verification after signing unchanged.
- **P-384, `arch/x86_64/mont6_adx.rs`**: fully unrolled 6-word CIOS
  MULX/ADCX/ADOX Montgomery product (generated), window of 8
  registers, two carry chains; for lack of registers (13 free,
  `rbx`/`rbp` reserved), operands read through a single pointer to
  `[a, b, n₀, n]`, final subtraction of `n` masked by the borrow (since
  `AND` clobbers CF, masked `n` is prepared in the freed registers
  before the `ADC` chain). Used for `p` **and** `n` (`Kind::Any6Adx`).
- Validation: `ec::field::tests::adx_kernels_match_portable` (new:
  `p` and `n` of P-256 and P-384, values 0, 1, `m − 1`, saturated words,
  300 pseudo-random values; product, squaring, addition, subtraction),
  `curve25519::tests::edwards64_matches_portable` (new: `ENC(k·B)`
  with AVX2 lookup, `ENC([k](−A) + [S]B)`, X25519 `u`, decoding,
  scalars 0, 1, `2²⁵⁵ − 1`, `L − 1`); RFC 8032 vectors and differential
  tests against OpenSSL.
- Constant time (*dudect*, threshold 4.5): Ed25519 `k·B` |t| = 0.62,
  X25519 0.98 / 1.13; P-384 ECDH 1.39, `d·G` 2.68, ECDSA signature 1.41;
  P-256 unchanged (1.15 to 2.35) — no leak detected.

### Discarded (measured) in this batch

| Attempt | Measurement | Reason |
|---|---|---|
| **448 field in 7 × 64-bit MULX/ADX** (product 49 `MULX`, dedicated squaring 28 `MULX` with doubling `ADCX x, x` + diagonal `ADOX`, product-free reduction via `2⁴⁴⁸ ≡ 2²²⁴ + 1`, X448 and Ed448 made generic) | product 32.9 versus 38.9 ns; squaring 34.5 versus 28.7 ns (23.5 on the first attempt, unstable); addition + subtraction 7.7 versus 4.4 ns; end to end Ed448 3 031 / 3 935 versus 3 201 / 4 084 op/s, X448 5 348 versus 5 518 | Hamburg's 8 × 56-bit representation (OpenSSL, libdecaf) keeps 8 bits of headroom per word: additions without carry propagation, "golden" Karatsuba with 48 products. In full 64 bits, each addition propagates and folds its carry twice, and the gain on the product does not compensate. Code removed (zero or negative net result). |
| **Dedicated P-384 Montgomery squaring** (15 doubled cross products + 6 diagonal = 21 `MULX` instead of 36, then `REDC(T_low) + T_high`) | ECDH 3 534 – 3 635 (without) versus 3 326 – 3 384 op/s (with); verification 3 510 – 3 616 versus 3 338 – 3 356 | Correct (tests), but the 12 words of the square go through memory before the reduction (only 13 registers): the round trips cost more than the 15 saved `MULX`. Removed. |

## Batch 7 — stitched AES-GCM, key schedule (2026-12-01)

### Results

| Measurement | Before | After | OpenSSL accelerated | Ratio before → after |
|---|---:|---:|---:|---|
| aes-128-gcm encryption (MB/s, 16 KiB) | 9 122 – 9 633 | **11 031 – 11 102** | 11 413 – 11 429 | 0.81 – 0.85 → **0.97** |
| aes-256-gcm encryption (MB/s, 16 KiB) | 7 866 – 8 067 | **9 768 – 9 809** | 9 982 – 10 139 | 0.77 – 0.80 → **0.97 – 0.98** |
| `Aes::new` 128 / 256 bits (ns) | 695 / 778 | **132 – 139 / 142 – 143** | — | × 5.2 |
| `Gcm::new` AES-128 (ns) | 1 390 | **306 – 327** | — | × 4.4 |
| fresh key + encryption of 64 bytes (ns) | 1 717 | **450 – 473** | — | × 3.7 |

Alternating A/B measurement (same binary, stitched path forced or not, 4 rounds):
aes-128-gcm 10 031 – 10 794 versus 9 123 – 9 632 MB/s, aes-256-gcm
9 163 – 9 533 versus 7 867 – 8 067. By message size (AES-128,
encryption): 16 KiB 11 221 – 12 022 versus 8 951 – 9 558 MB/s, 1 MiB
10 767 – 12 007 versus 8 951 – 9 042, 4 MiB 10 643 – 12 071 versus
9 238 – 9 364.

### Port analysis (micro-measurements, i7-11390H)

Throughput of 12 independent chains per instruction:

| Instruction | Throughput | Mix with AES |
|---|---|---|
| `VAESENC` xmm / ymm | 2 per cycle (ports 0 and 1) | — |
| `VAESENC` zmm | 1 per cycle (port 0) | — |
| `PCLMULQDQ` xmm | 1 per cycle (port 5) | almost complete overlap with `VAESENC` ymm or zmm |
| `VPCLMULQDQ` ymm | 1 every 2 to 2.2 cycles | overlap with `VAESENC` ymm |
| `VPCLMULQDQ` zmm | 1 every 2 cycles | **conflict** with `VAESENC` zmm and ymm (cause of the batch 2 failure) |

But the limit of a real loop is not a unit: it is the **total number
of vector operations**, 3 ports (0, 1, 5), and only 2
when a 512-bit operation is in flight (vector port 1 disabled).
Proof: AES-128 alone (16 blocks) takes 43 cycles; with 72 independent `VPXOR`
added, 62 cycles, exactly `(113 + 72) / 3`. A loop
where AES and CLMUL do not get in each other's way remains slow if it has too many
operations around them (byte reversals, accumulation `XOR`s, folding).

### What was implemented

- **Stitched loop in `asm!`** (`arch/x86_64/gcm_stitched.rs`, generated):
  CTR32 of group `g` (4 × `VAESENC` zmm, 16 blocks) and GHASH of group
  `g − 1` (reread from the buffer) in the same loop body, round
  keys in `zmm16–30`, **Karatsuba** GHASH with `VPCLMULQDQ` zmm
  (3 products per block; `hᵢ_low ⊕ hᵢ_high` precomputed, `x_low ⊕ x_high`
  via `VPSHUFD`), `VPTERNLOGQ` for the cross term, one reduction per
  group. Block 0 (the only one depending on the previous group's accumulator)
  is processed last; the GHASH instructions are spread
  evenly between the AES rounds. About 105 vector operations
  per group, versus about 200 for the 128/256-bit variants.
  Group 0 and the last GHASH group by the existing kernels; remainder
  (< 256 bytes) in two passes. Encryption only: opening
  verifies the tag before decrypting. Enabled if AVX-512F/BW/VL, VAES and
  VPCLMULQDQ (`has_gcm_stitched`).
- **`AESKEYGENASSIST` key schedule** (`aes_ni::expand_key`, 128 and
  256 bits; AES-192 stays portable): the portable constant-time
  key schedule (table-free S-box) cost 0.7 µs, i.e. 90 % of a small
  message with a fresh key.
- **Powers `H₁₆ … H₁` via PCLMULQDQ** (`polyval_clmul::powers`) instead
  of 16 portable products.
- Validation: `aead::gcm::tests::stitched_matches_two_pass` (new:
  128/192/256 keys, 11 lengths around the 256-byte groups, IV of 12
  and 7 bytes, 32-bit counter overflowing mid-message, ciphertext
  and tag against the portable path, then opening),
  `cipher::aes::batch_tests::hardware_key_schedule_matches_portable`
  (new: 400 keys including 0 and `0xff…`, against FIPS 197 §5.2 reimplemented),
  `mac::polyval::tests::hardware_matches_portable_bit_for_bit` (powers
  now in hardware); `scripts/check.sh` without errors.
- Constant time (*dudect*, threshold 4.5): stitched AES-GCM 1 KiB fixed /
  random key |t| = 1.08, fixed / random data (AES-256) 1.54; GHASH
  0.98; AES-128 fixed / random key (`AESKEYGENASSIST` key schedule)
  1.47; AES-128 block 1.66; CBC 3.11 — no leak detected.

### Packet size (lead examined)

There is no parameter left to tune: the hardware path did not split
the message (the 512-byte packets only concern the portable
fallback), encryption is now a single pass, and opening must
stay in two full passes (GHASH of the whole ciphertext, then
decryption) so as never to write unauthenticated plaintext. Measured
cost of this rule on large messages (opening with a copy of the
buffer): 9 286 – 9 376 MB/s at 16 KiB, 6 027 – 6 568 at 1 MiB, 4 881 –
5 025 at 4 MiB (the buffer no longer fits in the L2 cache).

### Discarded (measured) in this batch

Cost of a group of 16 AES-128 blocks in the isolated kernel (ns, same
conditions); AES alone 9.4 – 10.2, GHASH alone depending on the variant.

| Attempt | Measurement | Reason |
|---|---|---|
| **Stitched AES ymm + GHASH `PCLMULQDQ` xmm** (distinct ports according to the micro-measurements) | kernel 22.3 ns; end to end 8 303 – 8 763 versus 9 097 – 9 396 MB/s (two passes) | 9 vector operations per GHASH block (load, reversal, 4 products, 4 `XOR`): about 270 per group, i.e. 90 cycles on 3 ports. |
| Same loop, block 0 last / GHASH of group `g − 2` | 8 089 – 8 584 / 7 686 – 7 800 MB/s | The accumulator chain and rereading the just-written ciphertext were not the limit (also checked: reading another area and removing the writes had no effect). |
| **Stitched AES ymm + GHASH `VPCLMULQDQ` ymm** (schoolbook, then Karatsuba) | kernel 19.9 then 19.2 – 21.4 ns (Karatsuba: GHASH alone 13.5 ns) | Fewer operations, but `VPCLMULQDQ` ymm costs 2.2 cycles of port 5 and port assignment at allocation is imperfect; the 512-bit variant does better (17.4 – 18.6 ns). |
| Body schedulings (GHASH before, after, in the middle of the AES rounds) | 22.5 – 26.4 ns versus 19.2 ns (spread) | Overlap depends on the execution window: the even spread is kept. |

## Batch 8 — ChaCha20-Poly1305, GHASH fusions (2026-12-01)

### Results

| Measurement | Before | After | OpenSSL accelerated | Ratio before → after |
|---|---:|---:|---:|---|
| chacha20-poly1305 (MB/s, 16 KiB) | 3 872 – 3 924 | **3 993 – 4 116** | 4 539 – 4 610 | 0.84 – 0.87 → **0.87 – 0.90** |
| Poly1305 alone (internal measurement, MB/s) | 11 647 – 12 482 | **13 946 – 15 346** | ≈ 14 800 (inferred) | — |
| ChaCha20 alone (internal measurement, MB/s) | 5 909 – 6 292 | unchanged | 6 841 | 0.86 – 0.92 |

Breakdown: the AEAD is exactly the sum of the two passes
(`1 / (1/6.1 + 1/12.1)` ≈ 4.05 GB/s, measured 4.07 – 4.12); the deviation from
OpenSSL therefore comes from both kernels, about 10 % each.

### What was implemented

- **IFMA Poly1305 with two Horner chains** (`poly1305_ifma::blocks`):
  even and odd groups of 8 blocks in two independent accumulators
  multiplied by `r¹⁶`, merged by `A·r⁸ + B`, then a single chain in
  `r⁸` for a remaining group. The single chain waited on each group for
  the `VPMADD52*` products and the carry propagation of the previous one.
  `r¹⁶ = r⁸·r⁸` is computed with the other powers (`powers8`).
- Validation: `mac::poly1305::tests::ifma_matches_portable_bit_for_bit`
  extended (a single call of 3 to 9 groups: two chains with and without
  a remaining group); `scripts/check.sh` without errors. Constant time:
  ChaCha20-Poly1305 / Poly1305 fixed / random key |t| = 1.09.

### Discarded (measured) in this batch

| Attempt | Measurement | Reason |
|---|---|---|
| **Stitched ChaCha20-Poly1305 in `asm!`** (16 ChaCha20 blocks in zmm, unrolled rounds, and 8 IFMA Poly1305 steps of the previous kilobyte spread between the rounds; accumulator in `zmm16–18`, `r⁸` as broadcast `{1to8}` operands; bit-for-bit identical) | 4 091 – 4 244 versus 4 044 – 4 211 MB/s (two passes, two-chain Poly1305); without spreading the Poly1305 instructions: 3 775 – 3 838 | Tie. Unlike AES-GCM (AES and PCLMULQDQ on distinct ports), ChaCha20 (`VPROLD` port 0, `VPADDD` / `VPXORD` ports 0 and 5) and Poly1305 (`VPMADD52*` port 0) compete for the same two ports as soon as 512-bit work is in flight: stitching creates no parallelism, only the total number of operations counts. A 256-bit version (3 ports) doubles that number. Code removed. |
| **16- and 8-bit rotations via `VPSHUFB`** (port 5) instead of `VPROLD` (port 0), alone or together | ChaCha20 alone 5 587 – 6 437 MB/s depending on the combination, versus 5 712 – 6 236 | Tie within noise: the processor's port balancing is already sufficient. |
| **`VPTERNLOGQ` for the GHASH accumulations** (products of two quadruplets merged, Karatsuba cross term merged), with reduction over the 4 `zmm` lanes then a single fold, or fold then reduction in `xmm` (the reduction was already deferred: only one per group of 16 blocks) | kernel: 111 instructions instead of 128; AES-128 16.1 – 17.0 versus 16.9 – 18.1 ns (8 rounds), AES-256 tie; end to end aes-128-gcm 10 730 – 11 148 versus 10 912 – 11 057 MB/s, aes-256-gcm 9 733 – 9 957 versus 9 720 – 9 843 (4 alternating rounds) | Tie: the limit of the stitched loop is no longer the total number of operations but port 0, occupied by the 40 `VAESENC` zmm and the `VPCLMULQDQ` zmm (2 cycles each); removing `XOR`s (ports 0 and 5) does not unload it. Not kept. |

## Batch 9 — ML-DSA, Ed25519, Ed448 (2026-12-01)

### Results (op/s, ratio OpenTLS / OpenSSL accelerated)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| ML-DSA-44 key generation (with consistency test) | 3 114 | **6 101** | 10 207 | 0.30 → **0.60** |
| ML-DSA-44 signature / verification | 5 005 / 41 247 | **11 606 / 81 606** | 1 909 / 9 618 | 2.57 / 4.28 → **6.08 / 8.48** |
| ML-DSA-65 key generation (with consistency test) | 1 921 | **4 112** | 5 895 | 0.32 → **0.70** |
| ML-DSA-65 signature / verification | 3 284 / 30 272 | **8 337 / 64 658** | 1 172 / 6 203 | 2.83 / 4.89 → **7.11 / 10.42** |
| ML-DSA-87 key generation (with consistency test) | 1 566 | **3 565** | 4 042 | 0.38 → **0.88** |
| ML-DSA-87 signature / verification | 3 100 / 22 802 | **7 731 / 48 659** | 978 / 3 915 | 3.06 / 5.84 → **7.90 / 12.43** |
| Ed25519 signature / verification | 18 398 / 23 375 | **21 099 – 21 410 / 27 204 – 27 567** | 29 450 – 29 822 / 10 307 – 10 825 | 0.63 / 2.25 → **0.72 / 2.55 – 2.64** |
| Ed448 signature / verification | 3 302 / 4 158 | **3 679 – 3 681 / 4 535 – 4 561** | 5 084 – 5 174 / 4 928 – 5 339 | 0.65 / 0.81 → **0.71 – 0.72 / 0.85 – 0.92** |

Internal measurements (ML-DSA-65, µs): NTT 1.00 → 0.236, inverse NTT
1.13 → 0.27; dot product of 5 polynomials 0.60 → 0.19; pointwise
product 0.21 → 0.13; decomposition of 256 coefficients 0.50 → 0.056;
signature 316 → 124; verification 33.5 → 15.4; key generation with
consistency test 518 → 245. Ed448 (µs): verification 256 → 224,
signature 314 → 268.

### ML-DSA: what was implemented

- **AVX-512 NTT and inverse NTT** (`arch/x86_64/mldsa_ntt.rs`): same
  formulas as the portable version (lazy Shoup, Harvey's deferred
  reductions, identical final reduction), hence bit-for-bit identical;
  levels `len ≥ 16` on whole registers, levels 8 to 1 by grouping
  butterfly pairs (`VPERMT2D`) over 32 coefficients, permutation
  tables computed at compile time (generic parameter `L`; a
  first version that built them at runtime, divisions included,
  brought nothing: 1.00 µs).
- **AVX-512 NTT-domain products** (`Σ aⱼ∘bⱼ mod q`, `A·y`, `c·s₁`…):
  32 × 32 → 64-bit products, 64-bit sum, then **exact** reduction
  via `2²³ ≡ 2¹³ − 1 (mod q)` (three folds and a masked subtraction):
  canonical remainder, identical to the portable `% q`.
- **Division-free decomposition** (`decompose`, FIPS 204 algorithm 36):
  the old version computed `r mod 2γ₂` with a 64-bit division by a
  variable divisor, hence with the `DIV` instruction, on `w = A·y` and
  `w − c·s₂`, values derived from secrets during signing (same
  pattern as KyberSlash: data-dependent division time). It
  is replaced by the method of the Dilithium reference
  implementation (quotient by product and shift, masked correction), 9 times
  faster, **verified equal to the FIPS 204 definition for every
  `r < q` and both values of `γ₂`**. Machine code inspection: no
  division on secret data remains in signing (what remains is
  `div_ceil` and `chunks_exact` on public lengths).
- **Batched ExpandMask (`y`) and sampling of `s₁, s₂`**: the `l`
  (resp. `k + l`) SHAKE256 XOFs in one batch (8-lane Keccak), same bytes
  as separate XOFs; the input block of `shake_batch`, now secret,
  is wiped.
- **Caches primed by KeyGen**: `Â`, `tr`, `NTT(t₁·2ᵈ)` and `ŝ₁, ŝ₂, t̂₀`
  computed during generation are no longer recomputed by the consistency
  test (IG 10.3.A, kept) nor by subsequent signatures;
  `SimpleBitUnpack` with 64-bit reads.
- Validation: `pqc::mldsa::tests::ntt_hw_matches_portable` (300 + 300
  polynomials and extremes, round trips), `products_hw_match_portable` (1 to
  8 terms), `decompose_matches_fips204` (exhaustive), deterministic
  signatures identical to OpenSSL 4.0.3 (`tests/pqc_mldsa.rs`).

### Ed25519 and Ed448: what was implemented

- **Straus's method** for verification: `[S]B − [k]A` in a single
  loop of shared doublings, width-8 NAF for `S` (fixed table of
  64 odd multiples of `B`, variable time: `S` is public) and 5 for `k`
  (odd multiples of `−A`); the old computation did `[S]B` with the constant-time
  table (useless for public data) then `[k]A` separately.
- **Doublings without `T`** when no addition follows, additions with
  `−A` in "cached" form `(Y + X, Y − X, 2dT, 2Z)`: 8 products instead
  of 9.
- **Ed448 verified on the twisted curve** (`a = −1`) in extended
  coordinates: `[S]φ(B) − [k]φ(A) − φ(R) = O` replaces
  `[4]([S]B − [k]A − R) = O`. Equivalence: `φ` (degree-4 isogeny) is
  a morphism whose kernel is exactly the rational 4-torsion
  (`(0, ±1)`, `(±1, 0)`); if the projective form of `φ(A)` or `φ(R)`
  is not defined (zero denominator, impossible on the prime-order
  subgroup), fall back to the direct computation on edwards448. Twisted
  doubling rewritten with 6 additions instead of 8 (opposite factors, same projective
  point): 274 → 263 ns.
- **`A` kept decoded with the private key**: the check verification of
  each signature (fault countermeasure, kept) no longer redecodes
  the public key; `R` is still decoded from the produced signature. The
  affine form is derived from `s·B` by inverting the encoding, without
  a branch (a first version that redecoded `A` exposed, in
  the *dudect* audit of key creation, the public branch of the square
  root: |t| up to 4.94).
- Validation: `curve448::iso_tests::twisted_verification_matches_direct`
  (valid signatures, `R` shifted by 4-torsion points, `A` with a
  torsion component, arbitrary `R`, scalars 0 and `L − 1`),
  `curve25519::tests::edwards64_matches_portable` extended (Straus, both
  arithmetics, against the old computation), `ec::recode` (width-8 NAF);
  RFC 8032 vectors, verification rules and signatures identical to
  OpenSSL. Constant time: Ed25519 `k·B` |t| = 1.18 to 1.98 (5 measurements),
  Ed448 0.91, X25519 0.58 / 1.53, X448 1.25.

### Not done, with the reason

| Lead | Reason |
|---|---|
| Batch verification (Ed25519, Ed448) | A batch equation with random coefficients is not equivalent to OpenSSL's strict verification (small-torsion components, signatures that cancel out): already discarded (§1.1, §1.2). |
| Ed25519 in AVX-512 IFMA | The field is already in 4 × 64-bit MULX/ADX; an IFMA version would require vectorising independent operations (4 lanes) in the point formulas, with no guaranteed gain given the vector-operation limit measured in batches 7 and 8. |
| Lazy additions in the 448 field (without a carry pass) | Estimated gain ≈ 10 % on doublings, but requires a proof of the bounds of each product (`u128`); not undertaken without that proof. |
| ML-DSA NTT in AVX2 only (without AVX-512) | AVX-512 path only; AVX2 processors keep the portable NTT. |

## Batch 10 — AVX-512 ML-KEM, P-256 (2026-12-01)

### Results (op/s, ratio OpenTLS / OpenSSL accelerated)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| ML-KEM-512 encapsulation / decapsulation | 87 804 / 55 683 | **121 251 – 121 361 / 71 208 – 71 873** | 49 632 – 50 476 / 31 673 – 32 291 | 1.75 / 1.78 → **2.40 – 2.44 / 2.23 – 2.25** |
| ML-KEM-768 generation / encapsulation / decapsulation | 28 804 / 68 694 / 43 287 | **29 900 – 30 215 / 93 905 – 94 084 / 54 026 – 54 429** | 23 735 – 23 777 / 36 624 – 37 030 / 23 233 – 23 602 | 1.22 / 1.89 / 1.86 → **1.26 – 1.27 / 2.54 – 2.56 / 2.31 – 2.33** |
| ML-KEM-1024 encapsulation / decapsulation | 53 260 / 33 568 | **68 697 – 70 244 / 40 341 – 40 748** | 27 078 – 27 177 / 17 470 – 17 529 | 1.97 / 1.94 → **2.53 – 2.59 / 2.30 – 2.33** |
| X25519MLKEM768 encapsulation / decapsulation | 14 258 / 15 191 | **15 467 / 16 153** | 10 752 / 13 424 | 1.33 / 1.14 → **1.44 / 1.20** |
| SecP256r1MLKEM768 encapsulation / decapsulation | 8 827 / 10 166 | 8 653 / 10 303 | 10 270 / 10 018 | 0.85 / 0.99 → 0.84 / 1.03 (P-256: ≈ 85 % of the time) |
| P-256 ECDH / signature / verification | 14 882 / 40 342 / 15 189 | unchanged | 22 590 / 54 254 / 17 459 | 0.66 / 0.74 / 0.87 |

### What was implemented

- **ML-KEM NTT and inverse NTT in AVX-512BW** (`arch/x86_64/mlkem_ntt.rs`):
  32 16-bit coefficients per register, Seiler's "high halves" Montgomery
  product with `ζ·q⁻¹ mod 2¹⁶` precomputed (same `t` as the
  scalar code), 16-bit Barrett; levels `len ≥ 32` on whole registers,
  levels 16 to 2 by `VPERMT2W` grouping over 64 coefficients, per-lane
  roots and permutations computed at compile time. Inverse NTT
  0.80 µs and NTT 0.30 µs in scalar code (automatic SSE2 vectorisation);
  bit-for-bit identical (`pqc::mlkem::tests::ntt_hw_matches_portable`,
  400 polynomials and extremes).
- **Batched SamplePolyCBD** (`sample_cbd_batch`): the `2k` (generation)
  or `2k + 1` (encryption) SHAKE256 PRFs in one 8-lane Keccak batch;
  7 polynomials 3 657 → 2 858 ns; seeds and streams wiped; equality with
  separate XOFs (`cbd_batch_matches_single`), encapsulations and keys
  identical to OpenSSL (`tests/pqc_mlkem.rs`, `tests/pqc_hybrid.rs`).
- Constant time: ML-KEM-768 decapsulation valid / implicit rejection
  |t| = 1.48.

### P-256: analysis and discarded attempts

Profile (ns): field product 11.2 in throughput but **16.7 in latency**
(chain), squaring 9.0, Jacobian doubling 127, complete addition 273;
ECDH 56 800 = 52 windows × (5 doublings 736 + addition 273 + lookup
41): **70 % in doublings**, chains of dependent products. The CIOS
MULX/ADCX/ADOX product has ≈ 80 cycles of latency (carry chains
of about 16 to 18 cycles per row), the `asm!` kernel alone as well as
through `Field::mul` (17.4 versus 16.2 ns per chained product): the latency
is in the kernel, not in the Rust wrapper.

| Attempt | Measurement | Reason |
|---|---|---|
| **`n` Jacobian doublings in a single `asm!` block** (product and squaring sequences reused as is, stack work area wiped on exit; bit-for-bit identical) | 5 doublings 720 → 713 ns; ECDH 56.8 → 58.3 µs | No gain: the copies and the dispatch between operations cost almost nothing; the limit is the product's own latency. Removed. |
| **Inverse modulo `n` by Fermat** (`a^(n−2)`, sliding window, generic MULX/ADX kernel) instead of the binary GCD | 6 589 – 6 909 ns versus 6 362 – 6 589 (k⁻¹ in ECDSA); signature and verification unchanged | 256 chained squarings, limited by the same latency. Removed. |

Catching up with `ecp_nistz256` would require a different organisation of the product
(short-latency scheduling, values passed in registers from one
operation to the next like OpenSSL's subroutines); not undertaken
in this batch.

### X25519, Ed25519, X448

- X25519 (0.86): 4 × 64-bit MULX/ADX ladder (batch 5), same product
  latency limit; lead: 4 independent products per ladder
  step in AVX-512 IFMA ("4-lane" vectorisation), a separate project.
- Ed25519 signature (0.72): bounded by the verification after signing
  (fault countermeasure, intended); verification alone is at 2.6.
- X448 (0.96 – 0.99): on par with OpenSSL; 8 × 56-bit representation
  kept (7 × 64 discarded in batch 6).

## Batch 11 — RSA: critical chain of the IFMA AMM (2026-12-02)

### Results (op/s, ratio OpenTLS / OpenSSL accelerated, 2 measurements)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| RSA-2048 signature | 3 121 – 3 122 | **3 637 – 3 648** | 3 479 – 3 550 | 0.90 → **1.02 – 1.05** |
| RSA-2048 verification | 97 902 – 101 198 | **117 733 – 120 377** | 63 197 – 64 532 | 1.55 → **1.86 – 1.87** |
| RSA-3072 signature / verification | 1 273 – 1 288 / 53 900 – 55 459 | **1 376 – 1 385 / 62 588 – 63 514** | 1 169 – 1 194 / 30 357 – 30 374 | 1.05 / 1.74 → **1.15 – 1.19 / 2.06 – 2.09** |
| RSA-4096 signature / verification | 597 – 617 / 36 714 – 38 238 | **622 – 648 / 38 171 – 38 880** | 579 – 597 / 17 432 – 17 746 | 1.05 / 2.05 → **1.04 – 1.12 / 2.15 – 2.23** |

Internal measurements (µs): RSA-2048 CRT pair (2 × 1 024 bits)
293 → 248, 1 024-bit exponentiation alone 245 → 194; RSA-3072
pairs 714 → 682, RSA-4096 pairs 1 521 → 1 473; complete private
operation (blinding, CRT, verification with `e`) 326 → 283 at 2 048 bits.

### Analysis

Profile of a signature: the CRT exponentiation takes 92 to 97 % of the time
(blinding, Garner and verification with the public exponent: the rest).
Already in place before this batch: CRT and Garner, Montgomery, fixed 5-bit
window with full table scan, cached blinding
(`r ← r²`), verification with `e` against faults, IFMA AMM, the two
CRT halves interleaved (like `rsaz-2k-avx512`).

AMM machine code (1 024-bit pair): loop without any stack
access, 24 `VPMADD52` per limb, everything in `zmm` registers; measured
throughput 1 `VPMADD52` zmm per cycle (2 in ymm, i.e. the same number of lanes)
and a latency of 4 cycles. A single exponentiation cost ≈ 44 cycles per
limb: the limit was the **latency chain** `T₀ → vmovq → imul →
vpbroadcastq → madd(N·m) → valignq → madd hi → madd hi → next limb`,
not the number of instructions.

### What was implemented

- **Short-chain AMM** (`arch/x86_64/modexp_ifma.rs`): `m` computed in
  scalar code from lane 0 of `T` and `lo₅₂(a₀·bᵢ)` (an independent
  `IMUL`), without waiting for the vector product `A·bᵢ`; high parts
  `hi₅₂(A·bᵢ) + hi₅₂(N·m)` and carry accumulated in a separate register,
  added in a single addition after the shift. Same sums in a
  different order: same values (`bigint::tests::ifma_pow_matches_portable`,
  1 024 to 4 096 bits, single instance, CRT pair and variable time, extreme
  bases; RSA differential tests against OpenSSL).
- Number of limbs as a constant generic parameter (loop bound known
  at compile time).
- Constant time (*dudect*): RSA-2048 OAEP valid / invalid |t| = 1.63,
  PKCS#1 v1.5 signature 1.32.

### Discarded or not done

| Lead | Measurement or reason |
|---|---|
| Full unrolling (constant bound `L`) alone | 1 024-bit pair 301 → 294 µs (noise): the loop was already entirely in registers; it was latency, not loop management, that was the limit. |
| High parts added to `T` after the shift for 3 072 / 4 096 bits (fewer registers) | 682 → 684 µs and 1 473 → 1 436 µs, within noise: single variant kept. |
| Dedicated squaring (symmetry `aᵢaⱼ = aⱼaᵢ`) | At 2 048 bits the loop is limited by the latency of computing `m`, which a squaring does not shorten; it can only win at 3 072 and 4 096 bits (`VPMADD52` throughput limit, ≈ 15 % fewer products at best). Non-unrolled version discarded in batch 4 (÷ 2.2); a version generated per size remains to be done. |
| `VPMADD52` in ymm (like `rsaz-*-ifma256`) | Same lane throughput as zmm on this processor (measured); twice as many instructions and registers. |

## Batch 12 — X25519 in AVX-512 IFMA, lazy additions for Curve448 (2026-12-02)

### Results (op/s, ratio OpenTLS / OpenSSL accelerated, 2 measurements)

| Operation | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| X25519 | 28 719 | **47 417 – 49 493** | 33 787 – 34 207 | 0.86 → **1.39 – 1.46** |
| X25519MLKEM768 encapsulation / decapsulation | 15 467 / 16 153 | **20 029 – 20 052 / 21 241 – 21 554** | 10 948 – 10 982 / 13 281 – 13 413 | 1.44 / 1.20 → **1.82 – 1.83 / 1.58 – 1.62** |

Ladder alone (µs): MULX/ADX 4 × 64 bits 33.5; IFMA, first version
(52-bit limbs, sequential carries) 32.5; **IFMA, 51-bit
limbs and parallel carries 18.1**; with the final division 20.1.

### What was implemented

- **4-lane IFMA X25519 ladder** (`arch/x86_64/x25519_ifma.rs`): state
  `[x₂, z₂, x₃, z₃]` in the 4 lanes of one `ymm` per limb; three layers
  of products per step (`[a², b², d·a, c·b]`, then
  `[(da + cb)², (da − cb)², aa·bb, e·(bb + 121666e)]`, then
  `x₁·(da − cb)²`), sums and differences via lane permutations,
  conditional swap by mask.
- Representation in **5 limbs of 51 bits**: the `VPMADD52` inputs
  must have limbs `< 2⁵²` (beyond that, the product is wrong without
  any error); one bit of headroom allows **a single carry pass, in
  parallel** over the five limbs, instead of two sequential chains.
  The first version (52-bit limbs, strict invariant, two sequential
  passes per operation, columns accumulated serially) was no
  faster than MULX/ADX: carry chains ≈ 33 cycles, columns of
  9 dependent `madd` ≈ 36 cycles. Low and high parts of the products
  accumulated separately (`zₖ = Lₖ + 2Hₖ₋₁`), fold `2²⁵⁵ ≡ 19` at a
  limb boundary. Bounds detailed in the module documentation.
- Choice: IFMA if AVX-512F/VL/IFMA, otherwise MULX/ADX, otherwise portable;
  final division `x₂/z₂` by the existing arithmetic.
- Validation: `curve25519::tests::ladder_ifma_matches_portable` (306 `u`
  including `u ≥ p`, bit 255, small-order points, `u = 9`; random
  scalars and all bits set), RFC 7748 vectors, tests against OpenSSL.
  Constant time: X25519 fixed / random scalar |t| = 0.64 to 1.31
  (3 measurements).

### Discarded (measured): lazy additions for Curve448

`add_lazy` / `sub_lazy` (sum without a carry pass, value passed
directly to a product) were written with their bounds proof:
reduced value ≤ 2⁵⁶ + 2⁴ per word; sum ≤ 2⁵⁷ + 2⁵, difference
`a + 2p − b` < 2⁵⁷·⁶; golden product with coefficients ≤ 40B² ≈ 2¹²⁰·⁵ < 2¹²⁸
and final carry ≤ 16B²/2⁵⁶ ≈ 2⁶³·² < 2⁶⁴; a single lazy
operation before each product. Test at the bounds (`extreme + extreme`,
`extreme − 0`) against the reference on canonical forms, passed in
*release* and in *debug* (checking every arithmetic overflow).

| Attempt | Measurement (A/B, same binary, 3 rounds) | Decision |
|---|---|---|
| X448 ladder, the 8 lazy sums and differences | 4 948 – 4 991 versus 5 304 – 5 332 op/s (−6 to −7 %) | Discarded |
| Ed448 twisted doubling, 3 lazy operations | verification 4 515 – 4 551 versus 4 585 – 4 656 op/s (−1.5 to −2 %) | Discarded |

Fewer instructions but slower on this processor, cause not elucidated
(scheduling of the compiled code, most likely); code removed, diff kept
outside the repository.

## Batch 13 — AVX-512 SHA-512, AVX-512VL Keccak, SHA-256 review (2026-12-04)

### Results (MB/s or op/s, ratio OpenTLS / OpenSSL accelerated)

| Algorithm | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| sha512 | 640 – 642 | **690 – 717** | 724 – 750 | 0.86 → **0.93 – 0.97** |
| sha384 | 640 | **699 – 727** | 717 – 740 | 0.85 → **0.95 – 1.00** |
| sha3-256 | 454 – 461 | **654 – 660** | 440 – 454 | 1.02 → **1.44 – 1.49** |
| sha256 (unchanged) | 1 713 | 1 713 – 1 768 | 1 639 – 1 662 | 1.03 – 1.08 |
| slh-dsa-shake-128f signature / verification | 79 – 80 / 493 – 516 | **111 / 658** | 26.7 / 460 | 2.95 / 1.13 → **4.15 / 1.43** |
| ml-kem-768 generation / decapsulation | 29 428 / 51 791 | **32 004 / 56 592** | 24 182 / 23 625 | 1.24 / 2.22 → **1.32 / 2.40** |
| ml-dsa-65 signature / verification | 8 294 / 66 068 | **8 456 / 69 798** | 1 144 / 6 258 | 7.2 / 10.9 → **7.4 / 11.2** |

ML-KEM, ML-DSA and SLH-DSA: same binary, AVX-512VL Keccak versus BMI
(`if false &&` toggle), one measurement each.

### What was implemented

- **SHA-512 / SHA-384** (`arch/x86_64/sha512_avx512.rs`, chosen if
  AVX-512F/BW and BMI2, otherwise the AVX2 kernel from batch 3):
  - schedule of **four blocks** in `zmm` registers (one 128-bit lane
    per block; `VPALIGNR` acts lane by lane), σ₀ and σ₁ via
    `VPRORQ` + `VPTERNLOGQ` (4 instructions instead of 9), `Wₜ + Kₜ`
    stored as 64-byte rows in a single write;
  - 80 rounds per block in an unrolled `asm!`, state in `r8`–`r15`
    renamed on every round, imposed order (`h + Wₜ + Kₜ + Ch` formed during
    Σ₁(e)), OpenSSL's `Maj`; remainder of 1 to 3 blocks padded by
    repeating the last one for the schedule.
  - Validation: `arch::tests::sha512_avx512_matches_portable_bit_for_bit`
    (0 to 40 blocks, 255, 1 024), KAT.
- **Single-state Keccak-f[1600]** (`arch/x86_64/keccak_avx512.rs`, chosen if
  AVX-512F/VL, otherwise BMI1/BMI2): one lane per `xmm` register (32
  registers with AVX-512VL: neither copies nor spills), π = renaming,
  θ and χ via `VPTERNLOGQ`, ρ via `VPROLQ`; ≈ 95 logical operations per
  round on the three vector ports. 929 cycles per permutation versus
  1 309 with BMI (−29 %). Serves SHA3, non-batched SHAKE (ML-KEM, ML-DSA,
  SLH-DSA), HMAC-SHA3. Validation:
  `arch::tests::keccak_avx512_matches_portable` (200 chained states), KAT.

### SHA-512 analysis

Cycle probe (frequency measured by a chain of dependent
additions): rounds alone cost **8.4 cycles per round** for
24 micro-operations (≈ 2.9 µop/cycle), far from the theoretical bounds
(critical chain 5 cycles, ports 6 cycles). Every µop added to the round costs
roughly proportionally: the practical limit is µop throughput,
not latency nor the front end (loops of 8 and 16 rounds fitting in the
µop cache: same speed). OpenSSL's round (`bodyx_00_15`: Σ₀
deferred to the next round, `Ch` via `ANDN` + additions via `LEA`) measures
**9.2 cycles** in the same probe: our rounds are faster than
its own, the remaining deviation is the cost of the schedule (rounds alone 766 MB/s;
schedule alone, 4 blocks, 5 500 MB/s; the two passes do not overlap:
1/(1/766 + 1/5 500) ≈ 672). OpenSSL is at ≈ 9.6 cycles per round
schedule included.

### Discarded (measured) in this batch

| Attempt | Measurement (A/B, same binary) | Decision |
|---|---|---|
| SHA-512: 80 rounds in `asm!` with fixed registers, AVX2 schedule in a separate pass | 639 – 647 versus 636 – 651 MB/s | Discarded (tie) |
| SHA-512: one `asm!` per round (registers chosen by LLVM) in the interleaved AVX2 kernel | 625 – 641 versus 627 – 648 | Discarded |
| SHA-512: AVX-512VL σ₀/σ₁ in the AVX2 kernel (2 blocks) | 640 – 656 versus 652 – 662 | Discarded |
| SHA-512: `e → e′` chain shortened to 4 cycles (+2 additions); additive Maj `(a ∧ (b ⊕ c)) + (b ∧ c)` | 8.8 and 10.0 – 10.3 versus 8.4 cycles/round | Discarded |
| SHA-512: OpenSSL's round (deferred Σ₀, `ANDN`, `LEA`) | 9.1 – 9.3 versus 8.4 – 8.6 cycles/round | Discarded |
| SHA-512: schedule of the next group interleaved in Rust between 8-round `asm!` blocks | 541 – 558 versus 690 – 709 MB/s (state saved on the stack at each `asm!` block) | Discarded |
| SHA-512: same interleaving **inside** the `asm!` (8 pairs per block, `zmm16`–`23`, addresses in `xmm15`) | 696 – 718 versus 693 – 709 MB/s | Discarded (≤ 2 %, within noise, a lot more `unsafe`) |
| Keccak: one state row per `zmm` (θ and χ lane by lane, π via `VPERMQ` + transposition in 12 `VPERMT2Q`) | 969 cycles/permutation, SHA3-256 604 – 623 versus 654 – 660 MB/s | Discarded: 19 permutations per round, all on port 5, serialised level by level (≈ 40 cycles/round, model verified by removing the stages one by one) |

### SHA-256: no change

SHA-NI at 1.03 – 1.08: both implementations are bounded by
`SHA256RNDS2` on the state chain (a single chain per message).
Multi-buffer (8 or 16 messages per register) only helps batched uses;
SLH-DSA-SHA2 already signs 2.5 times faster than OpenSSL.

### Not done, with the reason

- SHA512-NI (`VSHA512RNDS2`, Arrow Lake / Lunar Lake): absent from this
  processor; path not added without an executed test (Intel SDE required).
- ARMv8.2 SHA3 (`EOR3`, `RAX1`, `XAR`, `BCAX`) and ARMv8.2 SHA-512: no
  ARM hardware to run the tests; not written.

## Batch 14 — Ed25519 in AVX-512 IFMA, AVX2 fallbacks for ML-DSA and Keccak (2026-12-05)

### Results (op/s, three measurements)

| Algorithm | Before | After | OpenSSL | Ratio before → after |
|---|---:|---:|---:|---|
| Ed25519 signature (anti-fault verification included) | 21 330 – 21 490 | **26 750 – 27 120** | 30 117 | 0.71 → **0.89 – 0.90** |
| Ed25519 verification | 25 800 – 26 370 | **29 430 – 32 820** | 10 555 | 2.4 – 2.5 → **2.8 – 3.1** |

Detail per step (averages over 20 000 calls): `k·B` 7.8 → 5.0 µs, Straus
(verification) 28.5 → 22.4 µs; decoding of `A` (3.9 µs) and encoding
(3.0 µs) unchanged.

Fallbacks **without AVX-512** (measured on the same machine by disabling the
AVX-512 paths, `if false &&` toggle):

| Algorithm | Portable (BMI Keccak) | AVX2 NTT | NTT + AVX2 Keccak x4 | AVX-512 (reference) |
|---|---:|---:|---:|---:|
| ml-dsa-44 generation / signature / verification | 3 057 / 5 322 / 46 214 | — | **4 995 / 8 999 / 80 218** | 6 138 / 11 969 / 87 582 |
| ml-dsa-65 generation / signature / verification | 2 165 / 3 533 / 36 662 | 2 832 / 5 767 / 61 278 | **3 380 / 6 480 / 61 682** | 4 182 / 8 293 / 68 351 |
| ml-dsa-87 generation / signature / verification | 1 846 / 3 661 / 25 995 | — | **2 975 / 6 126 / 45 894** | 3 597 / 7 870 / 51 801 |
| ml-kem-768 generation / encapsulation / decapsulation (AVX-512 NTT) | 22 531 / 75 581 / 49 441 (BMI Keccak) | — | **26 624 / 85 009 / 54 560** (AVX2 Keccak x4) | — |

### What was implemented

- **Ed25519, 4-lane Edwards formulas** (`arch/x86_64/ed25519_ifma.rs`,
  chosen if AVX-512F/VL/IFMA): `(X, Y, Z, T)` in the four lanes of a
  `ymm`, field from batch 12 (5 × 51 bits, parallel carries). Addition
  with a cached point `[Y − X, Y + X, 2Z, 2dT]` and doubling in **two
  vector products** each (Hisil–Wong–Carter–Dawson §3.1/§3.3,
  curve25519-dalek approach); the Niels points of the fixed table
  are stored as cached points with `Z = 1` (`[y − x, y + x, 2,
  2dxy]`, the product by 2 is free in its lane). Serves `k·B`
  (signing, key generation, X25519 public key: full read
  of each row by masks, negation by mask, masked neutral element
  `(0 : λ : λ : 0)`) and Straus (verification, variable time). Same
  tables, same recoding, identical encodings. Validation:
  `curve25519::tests::edwards_ifma_matches_portable` (85 scalars including
  extremes, Straus on 86 points), RFC 8032 vectors and comparison with
  OpenSSL. *dudect* audit: `k·B` |t| = 1.95, X25519 public key |t| =
  1.58 (threshold 4.5).
- **ML-DSA, AVX2 NTT and products** (`arch/x86_64/mldsa_ntt_avx2.rs`,
  chosen without AVX-512F): 8 coefficients per register, same formulas
  as the portable and AVX-512 versions; levels `len ≥ 8` on whole
  registers, `len ∈ {4, 2, 1}` in packets of 16 with two `VPERMD` and a
  blend (no `VPERMT2D` in AVX2); final subtraction of the products
  via `VPCMPGTQ` (no `VPSRAQ`). Validation:
  `pqc::mldsa::tests::ntt_avx2_matches_portable`.
- **Keccak, four AVX2 states** (`arch/x86_64/keccak_x4_avx2.rs`):
  the eight-state interface calls the kernel on each half, without
  copying; rotations via two shifts and an OR, χ via `VPANDN`.
  Validation: `digest::sha3::batch_tests::batched_shake_avx2_matches_scalar`.

### Discarded (measured) in this batch

| Attempt | Measurement | Decision |
|---|---|---|
| Ed25519 IFMA: dedicated vector squaring in the doubling (30 `VPMADD52` instead of 50) | Straus 23.9 versus 22.4 µs | Discarded (tie: the products are not the bottleneck; ≈ 400 vector instructions per addition, of which ≈ 100 are products) |
| Ed25519 IFMA: operands assembled via `VPERMT2Q` (one per limb instead of permutation + blend) | 23.3 versus 22.4 µs | Discarded (tie) |
| Ed25519 IFMA: two sets of accumulators in the product (chains of 3 `VPMADD52` instead of 5) | 24.3 versus 22.4 µs | Discarded (tie): the addition → product → carry chain remains serial from one point operation to the next |
| Ed25519: batch verification | not written | Batching is only fast with the cofactored equation, which accepts signatures that OpenSSL's strict verification refuses (order-8 component); strict batch = proof that `A` and `R` have no torsion, at least as expensive as individual verification. Decision upheld (`curve25519` header, §1.1/§1.2) |

### Not done, with the reason

- aarch64 (`MUL`/`UMULH`, NEON): no ARM hardware or emulator
  to run the tests; not written.
- ML-KEM NTT in AVX2: outside this batch (requested: ML-DSA and Keccak).

## Batch 15 — AES-SIV, AES-KW, Argon2, AES-192 key schedule (2026-12-05)

Primitives added to the base the same day (decisions.md §1.17) and still
little or not accelerated.

### Results

| Measurement | Before | After | OpenSSL |
|---|---:|---:|---:|
| AES-SIV-128, 16 KiB (MB/s) | 319 | **1 724** | 1 560 |
| AES-SIV-256, 16 KiB (MB/s) | 307 | **1 321** | 1 190 |
| AES-SIV-128, 64 bytes (MB/s) | — | **181** | 49 |
| AES-128-WRAP / WRAP-INV, 32-byte key (ns) | 481 / 460 | **188 / 180** | — |
| AES-256-WRAP / WRAP-INV, 32-byte key (ns) | 559 / 535 | **248 / 249** | — |
| Argon2d / 2i / 2id, m = 64 MiB, t = 3, p = 1 (ms) | 157 / 158 / 154 | **97 / 94 / 94** | 140 / 130 / 130 |
| `Aes::new` AES-192 (ns) | 554 | **218** | — |

### What was implemented

- **AES-SIV**: encryption via the GCM CTR32 stream (AES-NI / VAES),
  exact for any message of fewer than 2³¹ blocks since RFC 5297 clears
  bits 31 and 63 of the counter (§2.5); beyond that, generic 128-bit
  CTR. CMAC: CBC-MAC chain with round keys loaded once
  (`BlockCipher::cbc_mac`, `aes_ni::cbc_mac`).
- **AES-KW / KWP, forward and inverse**: whole W / W⁻¹ loop in
  AES-NI (`aes_ni::kw_wrap` / `kw_unwrap`), keys and `A` in registers;
  ≈ 35 cycles per step, the latency of one AES encryption (each step depends
  on the previous one).
- **Argon2**: `G` compression in AVX2 (`arch/x86_64/argon2_avx2.rs`),
  layout of the authors' optimised code (two rows or two columns
  per pass, `VPERM2I128` for the columns).
- **AES-192**: key schedule via `AESKEYGENASSIST` (`SubWord` / `RotWord`
  by the instruction, words XORed).
- Validation: `cipher::aes::batch_tests::cmac_and_keywrap_hardware_match_portable`,
  `hardware_key_schedule_matches_portable` (192 bits included),
  `kdf::argon2::tests::fill_block_avx2_matches_portable`, RFC 5297,
  RFC 3394 / 5649, RFC 9106 vectors and comparisons with OpenSSL.

### Discarded (measured)

| Attempt | Measurement | Decision |
|---|---|---|
| Argon2: AVX-512VL variant (`VPRORQ` rotations instead of `VPSHUFB`) | 92.5 – 95.2 versus 93.6 – 97.2 ms | Discarded (≤ 2 %): the computation is memory-bound |
| AES-KW: first kernel with byte-by-byte copies of `A ‖ R` at each step | 406 ns | Replaced by `A` in a register (188 ns) |

## Batch 16 — RSA-OAEP decoding: constant-time audit and fix (2026-12-22)

The former audit row "RSA-2048 OAEP (valid / invalid)" compared one fixed
valid ciphertext with random invalid ones and reached |t| = 5.06, 7.19 and
5.24 in about 12 runs (Δ ≈ +1.3 to +1.7 %). It mixed three effects (fixed /
random public input, success / failure, secret plaintext), so the rows were
split. Every row of `examples/ct_audit.rs` now uses a **fresh** ciphertext
per measurement, prepared before timing:

| Row (`ct_audit`, `rsa`) | Classes | What it shows |
|---|---|---|
| `valid / invalid` | fresh valid (32-byte message) / random bytes | informational: success or failure is returned by the API anyway |
| `valid / valid, A/A` | fresh valid / fresh valid | control: same distribution |
| `fixed / fresh valid ct` | the same ciphertext / fresh ones | public input only (cache, predictors) |
| `fixed / random message` | fresh ciphertexts of a fixed / random 32-byte message | secret plaintext content |
| `1 B / 190 B message` | fresh ciphertexts, 1-byte / 190-byte messages | secret plaintext length (separator position) |

The failure causes need chosen encoded messages `EM = Y ‖ maskedSeed ‖
maskedDB`, encrypted with the internal raw public operation, so they live in
`rsa::ct_probes` (ignored tests run by `scripts/ct-audit.sh`): OAEP decoding
alone (200 000 samples) and full decryption (4 000 samples) for `Y ≠ 0` /
bad lHash (Manger 2001), bad lHash / no 0x01 separator, bad lHash / non-zero
padding byte, bad lHash / message too long for `out`, 1-byte / 190-byte
message, and valid / bad lHash (decoding alone).

**Root cause.** In `padding::ct_extract`, the masked logarithmic shift
`(moved & m) | (b & !m)` used a per-pass mask `m = 0 - ((shift >> k) & 1)`.
LLVM proved `m ∈ {0, 0xFF}` and compiled each pass into "skip if bit k of
`shift` is clear" (`test $0x1, %r8b; je`): the work done depended on the
popcount of the separator position, i.e. on the decrypted plaintext length
for valid ciphertexts and on the position of the first 0x01 byte of the
decoded DB for invalid ones. The explicit zeroing of `out` on failure also
added a small success / failure difference. The Manger case (`Y ≠ 0`) was
not distinguishable, and the lHash / length checks were compiled to `cmov`.

**Exploitability.** Each skipped pass saves one 223-byte masked copy (eight
passes in all); the measured mean difference reached 1.4 – 2.0 % of a
2048-bit decryption at the cropped percentiles. For valid ciphertexts it leaks bits
of the plaintext length to a local timing observer. For chosen invalid
ciphertexts it is a plaintext-dependent timing signal on `c^d mod n` (the
popcount of the first 0x01 position), the kind of side channel that
Bleichenbacher / Manger-style attacks turn into a decryption oracle given
enough precise measurements. No practical attack was built, but it is a
secret-dependent difference and was fixed.

**Fix** (`rsa/padding.rs`, results unchanged): `black_box` value barriers
on every mask (`eq8`, the per-pass shift mask, the new `lt8` length mask),
lHash' compared by OR-accumulation into a mask instead of
`if ct::eq(…) {0xff} else {0}`, `mlen ≤ out.len()` as an arithmetic mask,
and no separate zeroing on failure (`ct_extract` already writes every byte
of `out`, masked by `good`). The generated code of the shift is now
`and`/`or` only; the remaining branches depend on public indexes. New unit
tests: `rsa::padding::tests` (masks; round trip at every message length,
`out` one byte short, wrong label, `Y ≠ 0`, `out` all zero after failure).

**Measurements** (|t|, threshold 4.5, five runs each, load < 1.5):

| Row | Before the fix | After the fix |
|---|---|---|
| decode: `Y ≠ 0` / bad lHash | 1.99, 0.78, 1.64, 1.76, 1.09 | 1.04, 1.42, 1.51, 0.49, 0.98 |
| decode: bad lHash / no separator | 1 018 – 3 312 (every run) | 1.53, 1.62, 2.74, 1.23, 1.14 |
| decode: bad lHash / bad PS byte | 1.68, 1.41, 1.41, 1.76, 1.77 | 0.90, 2.11, 1.34, 1.75, 2.02 |
| decode: bad lHash / too long for `out` | 12 – 70 (every run) | 0.78, 1.77, 1.22, 2.09, 0.88 |
| decode: 1 B / 190 B message | 598 – 2 602 (every run) | 0.87, 0.71, 1.59, 0.68, 2.19 |
| decode: valid / bad lHash | 7.3 – 23.0 (every run) | 1.35, 1.13, 1.97, 1.45, 2.14 |
| decrypt: `Y ≠ 0` / bad lHash | 0.77, 1.64, 1.56, 0.42, 3.84 | 1.27, 0.95, 1.69, 0.83, 0.80 |
| decrypt: bad lHash / no separator | 4.02, 3.21, 16.49, 4.29, 2.97 | 1.88, 1.52, 0.36, 1.52, 0.70 |
| decrypt: bad lHash / too long | 0.71, 1.42, 0.88, 1.22, 1.95 | 2.01, 1.57, 1.36, 1.49, 2.12 |
| decrypt: 1 B / 190 B message | 7.10, 3.89, 1.49, 3.59, 2.05 | 0.83, 0.39, 1.45, 1.77, 2.12 |
| API: valid / invalid | 6.07, 5.42, 5.11, 5.54, 4.03 | 2.01, 1.98, 0.59, 1.91, 1.59 |
| API: valid / valid, A/A | 0.74, 1.47, 1.66, 1.34, 0.85 | 0.56, 1.55, 1.60, 2.30, 1.86 |
| API: fixed / fresh valid ct | 3.55, 3.02, 2.52, 0.99, 1.48 | 1.05, 1.14, 2.01, 0.31, 1.11 |
| API: fixed / random message | 1.48, 1.59, 1.79, 1.16, 0.65 | 1.44, 1.54, 1.89, 2.00, 1.13 |
| API: 1 B / 190 B message | 9.55, 4.41, 4.72, 3.15, 8.79 | 1.86, 1.83, 1.90, 2.18, 2.81 |

Five earlier runs of the API rows on the unfixed code gave the same
picture (valid / invalid 2.43 – 9.16, 1 B / 190 B 2.26 – 8.01, fixed /
fresh 0.57 – 1.82). The fixed / random public input was therefore not the
cause; the separator-position branch was. Two full `scripts/ct-audit.sh`
runs after the fix: every RSA-OAEP row 0.32 – 2.63, except decode valid /
bad lHash 3.60 and 4.15 (success / failure, returned by the API; the probe
replays up to twice before failing); every other section below 4.5 except
Argon2id (4.70 once, data-dependent by design).

## Wave 2 — ML-DSA key generation, ChaCha20-Poly1305 analysis (2026-12-23, provisional)

**Provisional figures**: busy shared machine (load average 1 – 4, other
builds running), A/B alternating the `main` build at 811d0d92 (A) and this
one (B), each figure the **minimum over 30 batches of 100 calls**, pinned to
one core (`taskset`); cleanest alternation shown. The coordinator
re-measures with `speed_all` on a quiet machine.

### Profile before the changes (ML-DSA-65, µs per call, quiet moment)

| Step | µs |
|---|---:|
| `generate` (keygen + PCT) | 225 |
| of which signature of the consistency test (≈ 5 rejection rounds on average) | 110 – 120 |
| of which verification of the consistency test | 13 |
| of which `from_seed` (KeyGen proper, caches seeded) | 78 |
| ExpandA (30 SHAKE128 XOFs) | 25 (8-way permutations 6.4, extraction / copies / wiping 9.4, scalar rejection 9) |
| ExpandS (`s₁ ‖ s₂`, 11 SHAKE256 XOFs) | 7.4 |
| NTT(s₁), Â·ŝ₁, inverse NTT, + s₂, Power2Round, t₁ packing | 7.8 |
| `tr = SHAKE256(pk)` (1 952 bytes, scalar) | 3.2 |
| skEncode (of which 5.4 for the locked `SecretBytes` allocation) | 11.1 |
| `SecNtt` (NTT of s₁, s₂, t₀; of which 9.8 for the locked buffer) | 14 |
| `NTT(t₁·2ᵈ)` for the public cache | 3.6 |

The consistency test (FIPS 140-3 IG 10.3.A, sign then verify) is about
55 % of `generate`; it already reuses the expanded forms computed by
KeyGen (`Â`, `tr`, `ŝ₁, ŝ₂, t̂₀`, `NTT(t₁·2ᵈ)`), so there is nothing left
to share without weakening it (the verification must run on the public
key alone): **kept unchanged**. OpenSSL's default provider runs no
consistency test, hence most of the remaining gap.

### What was implemented

- **`shake_batch_until`** (`digest/sha3`): the batched SHAKE XOFs are
  handed block by block, straight from the 8-way state, to the rejection
  sampler, which says when its polynomial is complete; a group of 8 keeps
  permuting until all its XOFs are done. No prefix buffers, no allocation
  per XOF, no byte-by-byte wiping of 25 KiB of public output (the
  per-block copy and the states stay wiped: ExpandS inputs are secret).
  Used by ExpandA and ExpandS. Test `batched_shake_until_matches_scalar`.
- **`shake_batch` extraction** (still used by ExpandMask and ML-KEM):
  direct 8-byte stores into preallocated prefixes instead of one
  `extend_from_slice` per word, and wiping by 8-byte words
  (`sys::zeroize_bytes`).
- **Branch-free rejection steps**: `rej_ntt_step` (public, ExpandA) and
  `rej_bounded_step` (**secret**, ExpandS): the slot is always written
  and the count advances by the acceptance bit; `b mod 5` by
  multiplication, canonical representative by masked addition of `q`.
  The previous `rej_bounded_from` branched on each secret nibble; it is
  kept as the test reference (`batched_rej_bounded_matches_scalar`,
  `rej_ntt_step_matches_literal_on_edge_values`). New probe
  `ML-DSA RejBoundedPoly step, η = 2 / 4` in `ct_probes`.
- **SimpleBitPack by 32-bit words** (`pack`: pk, sk, w1 and signature
  encodings), test `pack_matches_bytewise`.

Keys, signatures and encodings are byte-identical (ACVP, Wycheproof and
OpenSSL oracle tests unchanged and passing).

### Results (A → B, µs, minimum of batches)

| Operation | A | B | Gain |
|---|---:|---:|---:|
| ML-DSA-44 `from_seed` / `generate` | 54.8 / 137 | 46.8 / 133 | −15 % / ≈ −3 % |
| ML-DSA-65 `from_seed` / `generate` | 96.1 / 214 | 67.6 / 185 | −30 % / −14 % (4 673 → 5 415 op/s) |
| ML-DSA-87 `from_seed` / `generate` | 118.8 / 247 | 92.6 / 228 | −22 % / −7 % |
| signature | 74 / 98 / 108 | 70 / 99 / 118 | noise |

Expected ML-DSA-65 keygen ratio ≈ 0.85 – 0.9 (to be confirmed by the
quiet-machine measurement).

### Not done, with the reason

- **Locked allocations** (`SecretBytes` for sk, `LockedBuf` for
  `SecNtt`: `mmap` + guard pages + `mlock` + `madvise`, then `munmap`):
  ≈ 15 µs per key, the largest remaining KeyGen cost outside Keccak. A
  per-thread pool of locked pages, or a single mapping for both, would
  change the protected-memory design (`sys/locked.rs`): left for a
  decision.
- **Cheaper consistency test**: not possible without weakening it (see
  above); faster signing is the only lever.

### ChaCha20-Poly1305: stitching estimate (not implemented)

Internal measurement, same build, pinned core, best of 200 × 20 calls:

| Size | ChaCha20 alone | Poly1305 alone | Sum | AEAD (seal) |
|---|---:|---:|---:|---:|
| 16 KiB | 2.98 µs (5 500 MB/s) | 1.34 µs (12 260 MB/s) | 4.32 µs | 4.54 µs (3 610 MB/s) |
| 1 350 B | 0.64 µs | 0.32 µs | 0.96 µs | 1.17 µs |

The AEAD costs the sum of its parts, so the naive bound for stitching is
`max(parts)`, −34 %. But stitching only helps when the two halves use
different execution ports: ChaCha20 (`VPROLD` port 0, `VPADDD` / `VPXORD`
ports 0 and 5) and IFMA Poly1305 (`VPMADD52*` port 0) compete for the same
ports, so the per-port uop count does not drop. Two stitched
implementations were already measured as ties (batch 2, intrinsics; batch
8, `asm!` with the Poly1305 steps spread through the rounds). Estimated
gain below 10 %: **not implemented**. The 1 350-byte row shows a different
lead: ≈ 0.2 µs of fixed cost per message (block 0 for the one-time key,
Poly1305 key powers, length block), ≈ 18 % at MTU size.

## Wave 1 / O2 — PBKDF2-HMAC-SHA-2 and Ed448 (2026-12-23, provisional)

**Provisional figures**: measured on a heavily loaded machine (load
average 8 – 10, other builds running), A/B alternating the previous `main`
build (A) and this one (B), `speed_all` rows only; medians of the
alternations. The coordinator re-measures on a quiet machine.

| Row | A (median) | B (median) | B / A | Alternations |
|---|---:|---:|---:|---:|
| pbkdf2-sha256 derive (600 000 it.) | 4.2 op/s | 12.4 op/s | ≈ 2.9 | 6 |
| ed448 sign | 1 434 op/s | 1 977 op/s | ≈ 1.38 | 15 |
| ed448 verify | 1 773 op/s | 1 747 op/s | ≈ 1.0 (noise) | 15 |

What changed:

- **PBKDF2** (`kdf/pbkdf2.rs`): dedicated loop for SHA-256, SHA-384 and
  SHA-512. The chaining values after `K ⊕ ipad` and `K ⊕ opad` are
  computed once per call as raw state words; `U_{j−1}` always fits in one
  padded block after the pad block, so the padding and length field are
  built once and each iteration is exactly two calls to the selected
  compression function (SHA-NI, AVX2/AVX-512, portable), with no hasher
  copy, buffering or per-iteration wipe. Temporaries are `Wiped` guards
  wiped once, on drop. SHA-3 keeps the generic path.
- **Ed448**: the fixed-base Booth table on the 4-isogenous twist and the
  variable-time Straus verification already existed (batches 6 and 9).
  Added: (1) fixed addition chains for `a^((p−3)/4)` and `a^(p−2)`
  (451 / 453 squares, 12 / 13 products instead of the 5-bit sliding
  window's ~448 squares and ~90 products): ≈ 25 % fewer field operations
  per inversion or square root (decoding of `A` and `R`, encoding of `R`
  and of the public key); (2) `T` is no longer computed by additions
  followed only by a doubling in the Straus loop; (3) the verification
  that follows each signature (fault countermeasure, decision 1.1) uses
  per-key tables of `−φ(A)` and `−2²²⁴·φ(A)` built on the first signature,
  plus a static table of `2²²⁴·φ(B)`: both public scalars are split at
  2²²⁴ and the four-term Straus sum needs 224 doublings instead of 446.
  Same group element, hence the same decision (test
  `twisted_verification_matches_direct` now also checks the split form).
  The X448 field arithmetic is the one Ed448 already used (8 × 56-bit
  golden Karatsuba); a separate MULX/ADX field was discarded in batch 6.
- Constant time (busy machine): `ct_audit edwards` `Ed448 k·B` |t| = 1.21,
  `X448` 2.63; `ct_audit pbkdf2` |t| = 0.66.

## Wave 1 — P-256 (2026-12-23)

**Provisional figures, measured on a busy machine (other builds running in
parallel); the final figures are the coordinator's, on a quiet machine.**
Method: A/B alternation of `speed_all p256` between the previous `main`
build (A) and this build (B), two series of 5 alternations, median of each
series (op/s). Against the README's OpenSSL 4.0.4 figures (signature
54 361 – 54 531, verification 17 563 – 17 659, ECDH 22 983 – 23 602), this
puts the ratios near 1.05 (signature), 1.17 – 1.23 (verification) and 0.69
(ECDH), to be confirmed.

| Operation | A (before) | B (after) | B / A |
|---|---:|---:|---:|
| P-256 ECDSA signature | 41 112 – 42 488 | 57 131 – 57 738 | 1.36 – 1.39 |
| P-256 ECDSA verification | 16 016 – 16 586 | 20 511 – 21 634 | 1.28 – 1.30 |
| P-256 ECDH | 15 358 – 15 878 | 15 935 – 16 042 | 1.01 – 1.04 |
| SecP256r1MLKEM768 encapsulation | 9 598 – 9 779 | 9 533 – 9 867 | 0.99 – 1.01 (noise) |
| SecP256r1MLKEM768 decapsulation | 11 573 – 11 698 | 11 324 – 11 848 | 0.97 – 1.02 (noise) |

### Profile before the changes (ns, `Field` and `Curve` level)

Field product 17.5 (chain) / 13 (independent), squaring 15.4; Jacobian
doubling 124; complete addition 253; ECDH scalar multiplication 56 000;
`k·G` 13 000; **inversion modulo `p` (Fermat chain) 3 700, modulo `n`
(generic binary GCD) 6 700**; verification `u₂·Q` (NAF, complete
additions) 50 000 + `u₁·G` 10 000. A signature therefore spent about a
third of its time in its two inversions; an ECDH spends 6 300 ns (≈ 9 %) in
the locked allocation of its 32-byte result (`SecretBytes`: `mmap` +
`mlock` + guard pages + `munmap`).

### What was implemented

- **Inversion by Bernstein–Yang *safegcd*** for every 4-word modulus
  (`ec/modinv.rs`: `p` and `n` of P-256), libsecp256k1 `modinv64`
  organisation: 5 signed 62-bit limbs, 10 × 59 *divsteps* on 64-bit
  words (590, the bound proven for 256-bit inputs), transition matrix
  applied once per batch to `f, g` and to the Bézout coefficients (62-bit
  Montgomery-like correction). Constant time: fixed iteration count, masks
  only; the masks go through a new **register-only barrier**
  `arch::opaque_u64` (empty `asm!`, value kept in a register): with
  `black_box` the barrier went through memory on the critical path of every
  divstep (×2 run time), and without any barrier LLVM compiled the
  normalisation masks into branches on the sign of `d` (checked in the
  generated assembly; the final code has no data-dependent jump). Replaces
  the Fermat addition chain for `p` and the generic binary GCD for `n`.
- **Jacobian doubling 4M + 4S** (`ecp_nistz256_point_double` sequence) in
  place of EFD `dbl-2001-b` (3M + 5S): `4XY²` and `8Y⁴` come out of the
  products (`(2Y)²`, `((2Y)²)²/2` with a new `Field::half`), `2YZ` replaces
  `(Y + Z)² − Y² − Z²`: 11 modular additions instead of 16. ECDH and
  verification + 2 to 3 % (A/B against the old doubling).
- **ECDSA verification by interleaved NAFs** (`Curve::mul2_vartime`,
  public data only): one chain of Jacobian doublings for `u₁·G + u₂·Q`,
  width-7 NAF of `u₁` over a fixed affine table of the odd multiples of `G`
  (`G … 63G`, built once with the curve context), width-5 NAF of `u₂` over
  `Q … 15Q` brought to affine form with a single inversion, Jacobian–affine
  mixed additions (8M + 3S) with the exceptional cases (`P = Q`, `P = −Q`)
  handled by branches. Replaces the separate `u₁·G` (43 complete mixed
  additions) and `u₂·Q` (complete additions and conversions at each
  non-zero digit); the old functions remain as test references.
- Tests: `ec::modinv::tests::matches_fermat` (`p`, `n`, random odd moduli,
  extreme values, against Fermat and `a·a⁻¹ = 1`), interleaved NAFs against
  the naive references including the doubling and infinity cases
  (`scalar_multiplications_are_consistent`), `Field::half` in the Python
  proofs (`field::proofs`) and in `adx_kernels_match_portable`; new dudect
  probe `ec::modinv::ct_probes` (`a = 1`, `a = 2` versus random, modulo `p`
  and `n`): |t| = 0.70 / 2.05 / 1.88 / 1.37; `ct_audit ec`: ECDH 2.79,
  `d·G` 0.54, signature 1.91 (P-256), all P-384 rows ≤ 2.12,
  `EC_POINT_mul` 1.37 – 2.29 (busy machine: indicative).

### Discarded (measured) in this wave

| Attempt | Measurement | Reason |
|---|---|---|
| `MULX` by `2³²` instead of the two shifts of each reduction row (fewer `p0/p6` µops) | product 14.5 → 14.5 ns (chain), 10.1 → 10.3 ns (independent) | No gain: the shorter µop count is offset by the longer latency of `MULX`. Removed. |
| First doubling of each run straight from homogeneous to Jacobian coordinates (6M + 3S instead of conversion 2M + 1S + doubling 4M + 4S) | ECDH 0.97, signature 0.97 (A/B) | Fewer operations but a longer dependency chain. Removed. |
| 7-bit fixed-base windows (37 rows × 64 points, like `ecp_nistz256`) instead of 6-bit (43 × 32) | signature 0.94 (A/B) | Six additions saved, but each row scan doubles. Kept 6 bits. |

### Not done, with the reason

- The fixed-base table is still computed once at first use (curve context
  in a `OnceLock`, no lock afterwards) rather than as a `const` table
  generated by a script: no effect on the measured rows (about 0.4 ms once
  per process).
- ECDH remains behind (`ecp_nistz256` uses incomplete Jacobian additions in
  assembly; the complete formulas are a §1.7 decision). The remaining
  levers outside the arithmetic: the locked allocation of the shared secret
  (≈ 9 % of an ECDH, shared with X25519 / X448: a per-thread pool of locked
  pages would remove the `mmap`/`munmap` pair), and the field product
  itself.

## Remaining (next batches)

| Primitive | Current ratio | Lead |
|---|---:|---|
| Ed25519 signature | 0.89 – 0.90 | 4-lane IFMA formulas (batch 14); still bounded by the verification after signing, intended (decision 1.1); verification alone is at 2.8 – 3.1 |
| Ed448 signature / verification | 0.72 / 0.85 – 0.92 (before wave 1 / O2) | Straus and twisted curve done (batch 9); lazy additions proven but slower (batch 12); verification after signing intended, now with split per-key tables (wave 1 / O2, to re-measure) |
| P-256 signature / ECDH / verification | 0.74 / 0.66 / 0.87 | merged formulas in assembly tried without gain (batch 10): the limit is the latency of the MULX/ADX product |
| AES-GCM | 0.97 – 0.98 | stitched in batch 7; opening in two passes (security rule) |
| ChaCha20-Poly1305 | 0.87 – 0.90 | stitched `asm!` loop discarded (batch 8: same ports); what remains is the deviation of the ChaCha20 (0.86 – 0.92) and Poly1305 kernels |
| SHA-512 / SHA-384 | 0.93 – 1.00 | rounds already faster than OpenSSL's (batch 13); what remains is the cost of the schedule; SHA512-NI (Arrow Lake and later) to test under Intel SDE |
| ML-DSA key generation | 0.60 – 0.88 (before wave 2) | sign + verify consistency test (FIPS 140-3 IG 10.3.A) kept; ExpandA / ExpandS streamed and branch-free (wave 2, to re-measure); remaining: locked allocations (≈ 15 µs per key) |
| SecP256r1MLKEM768 encapsulation | 0.84 | latency of the P-256 product (`ecp_nistz256` organisation), frozen |
| X25519 (1.4 – 1.5), X25519MLKEM768 (1.6 – 1.8), ML-KEM (2.3 – 2.6), ML-DSA signature/verification, SLH-DSA, SHA3-256 (1.44 – 1.49), SHA-256 (1.03 – 1.08), RSA (signature 1.02 – 1.19, verification 1.9 – 2.2) | 1.02 – 12 | already faster than OpenSSL |

## Wave 1 — official figures (2026-12-23, quiet machine)

Measured by the coordinator after merging O1 and O2, load < 1, with `python3 -I scripts/bench_vs_openssl.py` against OpenSSL 4.0.4 (same environment as above). They supersede the provisional figures of the two previous sections. `scripts/ct-audit.sh` was run twice: every section below 4.5 except Argon2id (data-dependent by design).

| algorithm | operation | unit | OpenTLS | OpenSSL (accelerated) | ratio | OpenSSL (unaccelerated) | ratio |
|---|---|---|---:|---:|---:|---:|---:|
| p256 | ecdsa-sign | op/s | 57 409 | 58 013 | 0.99 | 51 496 | 1.11 |
| p256 | ecdsa-verify | op/s | 21 237 | 18 774 | 1.13 | 17 508 | 1.21 |
| p256 | ecdh | op/s | 16 576 | 24 297 | 0.68 | 22 248 | 0.75 |
| ed448 | sign | op/s | 5 392 | 5 647 | 0.95 | 5 345 | 1.01 |
| ed448 | verify | op/s | 4 839 | 5 774 | 0.84 | 5 516 | 0.88 |
| x448 | derive | op/s | 5 971 | 6 051 | 0.99 | 5 493 | 1.09 |
| pbkdf2-sha256 | derive | op/s | 17.8 | 11.4 | 1.56 | 3.9 | 4.55 |

## Wave 2 — official figures (2026-12-23, quiet machine)

Measured by the coordinator after merging all wave-2 work (DANE, CT, ML-DSA keygen, handshake / record path), with `python3 -I scripts/bench_vs_openssl.py` and `scripts/bench-e2e.sh` (NGINX_BIN set to the Fedora nginx 1.30.9 build). `scripts/ct-audit.sh` was run twice: every section below 4.5 except Argon2id (data-dependent by design). They supersede the provisional figures of the wave-2 sections.

### Primitives (changed rows)

| algorithm | operation | unit | OpenTLS | OpenSSL (accelerated) | ratio | OpenSSL (unaccelerated) | ratio |
|---|---|---|---:|---:|---:|---:|---:|
| p256 | ecdsa-sign | op/s | 59 277 | 55 587 | 1.07 | 49 270 | 1.20 |
| p256 | ecdsa-verify | op/s | 22 022 | 17 852 | 1.23 | 16 782 | 1.31 |
| p256 | ecdh | op/s | 17 343 | 23 790 | 0.73 | 22 214 | 0.78 |
| ed448 | sign | op/s | 5 517 | 5 738 | 0.96 | 5 336 | 1.03 |
| ed448 | verify | op/s | 5 144 | 5 852 | 0.88 | 5 532 | 0.93 |
| ml-dsa-65 | keygen | op/s | 4 978 | 6 097 | 0.82 | 6 068 | 0.82 |
| ml-dsa-65 | sign | op/s | 8 800 | 1 235 | 7.13 | 1 225 | 7.18 |
| ml-dsa-65 | verify | op/s | 71 199 | 6 764 | 10.53 | 6 480 | 10.99 |
| ml-dsa-65 | verify-coldkey | op/s | 26 894 | 6 764 | 3.98 | 6 480 | 4.15 |

### End-to-end (nginx)

| Item | Value |
|---|---|
| Date | 2026-12-23 12:58 UTC |
| CPU | 11th Gen Intel(R) Core(TM) i7-11390H @ 3.40GHz, 8 logical CPUs |
| Kernel | 7.3.8-300.fc45.x86_64 |
| Governor / no_turbo |  8 performance / 0 |
| Load before (1/5/15 min) | 1.17 1.82 3.03 |
| OpenTLS | 9fa4ade4 2026-12-23, rustc 1.96.1 (31fca3adb 2026-06-26) |
| System OpenSSL | OpenSSL 4.0.4 1 Dec 2026 (Library: OpenSSL 4.0.4 1 Dec 2026) |
| nginx | nginx/1.30.9 (/tmp/claude-1000/s/302479546745/scratchpad/websrv/x/nginx-core-1.30.9-2.fc45.x86_64/usr/bin/nginx) |
| Clients | ApacheBench, curl 8.21.0, openssl s_time (all on the system OpenSSL) |
| Placement | server CPUs 0,1, client CPUs 2,3,6,7; auto = 2 workers |
| Repetitions | 3 (medians), 5 s per handshake measure, bulk 100 MB x 8 per connection |
| Measure | Unit | OpenSSL 4 | OpenTLS | ratio | OpenSSL per server CPU s | OpenTLS per server CPU s | ratio | kernel % (OpenSSL / OpenTLS) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 2769.17 | 2086.32 | 0.75 | 2915 | 2196 | 0.75 | 14 / 58 |
| full handshake, ecdsa, X25519MLKEM768, workers=2 | hs/s | 4373.3 | 3557.67 | 0.81 | 2432 | 1875 | 0.77 | 13 / 60 |
| full handshake, rsa, X25519MLKEM768, workers=1 | hs/s | 1560.32 | 1352.41 | 0.87 | 1612 | 1406 | 0.87 | 8 / 38 |
| full handshake, rsa, X25519MLKEM768, workers=2 | hs/s | 2765.37 | 2432.67 | 0.88 | 1429 | 1265 | 0.89 | 8 / 40 |
| full handshake, ecdsa, X25519, workers=1 | hs/s | 3267.5 | 2196.49 | 0.67 | 3476 | 2317 | 0.67 | 17 / 62 |
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 2708.74 | 2010.56 | 0.74 | 2852 | 2116 | 0.74 | 14 / 59 |
| full handshake, ecdsa, P-256, workers=1 | hs/s | 3134.31 | 2011.89 | 0.64 | 3327 | 2114 | 0.64 | 15 / 57 |
| s_time -new (serial), ecdsa, X25519MLKEM768 | conn/s | 1343.4 | 1195.6 | 0.89 | 3039 | 2388 | 0.79 | 16 / 58 |
| s_time -reuse (serial), ecdsa, X25519MLKEM768 | conn/s | 1732.7 | 1448.6 | 0.84 | 3500 | 2568 | 0.73 | 13 / 61 |
| bulk AES-128-GCM, 1 stream, workers=1 | MB/s | 1696 | 1734 | 1.02 | 2208 | 2208 | 1.00 | 70 / 69 |
| bulk AES-128-GCM, 2 streams, workers=2 | MB/s | 3204 | 1707 | 0.53 | 2046 | 2124 | 1.04 | 70 / 72 |
| bulk AES-256-GCM, 1 stream, workers=1 | MB/s | 1619 | 1652 | 1.02 | 2046 | 2097 | 1.02 | 68 / 70 |
| bulk AES-256-GCM, 2 streams, workers=2 | MB/s | 3106 | 3249 | 1.05 | 1928 | 2046 | 1.06 | 68 / 66 |
| bulk ChaCha20-Poly1305, 1 stream, workers=1 | MB/s | 1270 | 1320 | 1.04 | 1525 | 1583 | 1.04 | 56 / 57 |
| bulk ChaCha20-Poly1305, 2 streams, workers=2 | MB/s | 2472 | 2465 | 1.00 | 1525 | 1525 | 1.00 | 48 / 55 |

Note: the "bulk AES-128-GCM, 2 streams" wall-clock row (0.53) is an outlier of the run (per server CPU second the ratio is 1.04, and AES-256-GCM with 2 streams gives 1.05); the per-CPU column is the reliable one. The remaining handshake gap is kernel time (58–62 % vs 13–17 %): one locked mapping per short-lived secret (see the profile findings above).

## Wave 3 — P-256 (2026-12-26)

**Method.** The machine was shared with other builds, so wall-clock A/B was
too noisy (±25 % between runs of the same binary). The figures are user-mode
**cycles and instructions retired** per operation, read from hardware counters
(`perf_event_open`, `exclude_kernel`). Each figure is the difference between
a run of N operations and a run of 0, minimum of 3, N = 2000 – 3000. The
baseline is `main` at `565281d7`. OpenSSL 4.0.4 figures are cycles per
operation from the same counters around `openssl speed -seconds 2`.

| Operation | before (cycles) | after (cycles) | Δ cycles | before (instr.) | after (instr.) | Δ instr. | OpenSSL (cycles) | ratio after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ECDSA signature | 70 450 | 67 119 | −4.7 % | 226 040 | 214 151 | −5.3 % | ≈ 74 000 | ≈ 1.10 |
| ECDSA verification | 191 220 | 191 393 | 0 | 617 464 | 595 431 | −3.6 % | ≈ 228 000 | ≈ 1.19 |
| ECDH | 214 375 | 209 156 | −2.4 % | 684 513 | 633 948 | −7.4 % | ≈ 176 000 | ≈ 0.84 |

`python3 -I scripts/bench_vs_openssl.py p256` in the same session (load ≈ 2):
signature 53 591 op/s (ratio 1.08 accelerated, 1.07 unaccelerated),
verification 19 259 (1.21 / 1.21), ECDH 16 939 (0.82 / 0.81). The cycle
baseline puts the previous `main` near 0.82 for ECDH too, so most of the gap
from the wave-2 figure (0.73) is measurement conditions, not this wave.

### What was implemented

- **P-256 product and square, `arch/x86_64/p256_adx.rs`**: operand scanning
  then reduction, replacing the CIOS interleave (one reduction step after
  each row). The 512-bit product is built in four `MULX` rows on two flag
  chains (`ADOX` low halves, `ADCX` high halves). The square doubles its six
  cross products on CF while OF adds the four diagonal squares in the same
  pass. Then `REDC(T_low) + T_high` with the shift-based reduction specific
  to `p` and one conditional subtraction. A zero word in memory is the
  `ADCX` / `ADOX` source that folds a lone carry, since no register is free.
  This saves about ten instructions per operation; isolated throughput is
  +5 % for the product and +2 % for the square.
- **Complete additions for `a = −3`** (RCB 2016, algorithm 4, and algorithm 5
  for `Z₂ = 1`): 29 / 23 modular additions instead of 32 / 26, and products
  by `b` instead of `3b`. They are as complete as before: algorithm 1 stays
  as the test reference (`a3_additions_match_algorithm_1`, over random
  representations and every exceptional pair). P-384 gets the same formulas.
- **Doubling runs**: the `Z²` of the homogeneous-to-Jacobian conversion also
  serves the first doubling (one square less per ECDH window).
- **`Field::half` in assembly for P-256** (`NEG` parity mask, 257-bit
  addition, `SHRD` chain): −0.65 % ECDH instructions.
- Tests: `p256_adx_kernels_match_reference` checks the new product, square
  and halving against the generic kernels on 200 000 random operands, with
  the first factor over all of `[0, 2²⁵⁶)` (`Field::enter`) and saturated
  words. `scripts/ct-audit.sh`: every P-256 row below 4.5 (ECDH 0.75,
  `d·G` 1.07, signature 1.00, `EC_POINT_mul` 0.69 / 0.71, inversions
  1.32 – 2.89). Two unrelated rows (RSA-OAEP decoding probe and composite
  `from_bytes`) went over 4.5 once on the busy machine and were at 2.81 and
  2.66 when run again.

### Profile and discarded attempts

- With the counters, an ECDH is about 634 000 instructions at about
  3 instructions per cycle. The Jacobian doublings take about 56 %. The
  kernels dominate each doubling (4 products and 4 squares of about 110
  instructions each, plus about 11 modular additions); the Rust glue around
  them is small.
- **Hot kernels inline, others out of line** (to stop every product of the
  point formulas from inlining all kernel variants: about 8 000 instructions
  of code per Jacobian doubling): no measurable change. The untaken
  variants are never fetched (predictable branch on the kernel kind).
  Not kept.
- `callgrind` cannot profile the ADX path: valgrind does not emulate ADX, so
  detection falls back to the portable kernels.

### Not done, with the reason

- ECDH stays behind `ecp_nistz256` (about 0.84 in cycles), whose
  incomplete Jacobian additions cost fewer operations. The complete formulas
  are a §1.7 decision. A whole doubling in one `asm!` block was already
  tried without gain (batch 10). Larger Booth windows lose (table build and
  row scans grow faster than the additions they save).
- The inversion (*safegcd*, 590 *divsteps* at about 38 instructions each)
  is about 13 % of a signature (two inversions). A faster constant-time
  formulation would need packed `u, v` / `q, r` updates (Pornin's binary
  GCD). Blinded variable-time inversion was rejected: every operation on
  a secret stays constant time (CLAUDE.md §0.1).

## Wave 4 — P-256 inversion (2026-12-26)

**Method.** As in wave 3: user-mode cycles and instructions retired per
operation (`perf_event_open`, `exclude_kernel`), difference between runs of
3000 operations and of 0, minimum of 3, previous `main` (`bb7367ef`) and
this branch built side by side and run alternately (load ≈ 1 – 4). The
inversion alone was timed with the TSC (minimum over 3000 runs) in the same
conditions.

| Operation | before (cycles) | after (cycles) | Δ cycles | before (instr.) | after (instr.) | Δ instr. |
|---|---:|---:|---:|---:|---:|---:|
| inversion mod `p` or `n` (alone) | ≈ 7 450 | ≈ 5 950 | ≈ −20 % | 27 842 | ≈ 17 600 | −37 % |
| ECDSA signature | 67 029 | 64 122 | −4.3 % | 214 154 | 193 641 | −9.6 % |
| ECDSA verification | 190 384 | 188 525 | −1.0 % | 587 324 | 572 993 | −2.4 % |
| ECDH | 210 406 | 207 949 | −1.2 % | 633 948 | 623 692 | −1.6 % |

### What was implemented

- **Packed divsteps** (`ec::modinv::divsteps_20`). The 60-divstep batch
  is three runs of 20 divsteps whose rows `(f, u, v)` and `(g, q, r)` each
  fit in one 64-bit word, `x + a·2²⁰ + b·2⁴¹`. The step is written in its
  halving form (the `g` row becomes `(g ± f)/2` as a whole, the `f` row is
  only replaced by a former `g` row, coefficients start at `2²⁰`): every
  divstep matrix has rows of ℓ₁ norm at most 1, so the value fields stay in
  `[−2¹⁹, 2¹⁹)`, the coefficients in `(−2²⁰, 2²⁰]` and the arithmetic shift
  divides every field exactly. One divstep is then 18 instructions instead
  of about 38. The three 20-step matrices are multiplied (entries below
  `2⁶⁰`, then scaled to `2⁶²`) and the existing `d, e` and `f, g` updates
  run once per 60 divsteps (10 batches, 600 ≥ 590 divsteps).
- **`CMOV` kernel** (`arch/x86_64/divsteps.rs`, base x86-64): `±f` picked
  from a carried `−f` row by the sign of `ζ`, the addend zeroed by the
  parity of `g`, the swap as three `CMOVS`. The `g` dependency chain drops
  from six operations to four: −7 % on the 600 divsteps against the same
  packed loop with masks (kept as the portable version and test
  reference).
- **Last batch**: only `d` is updated; the sign of the final `f = ±1` is
  read from `f mod 4` (64 low bits of `u·f + v·g`), with no `f, g` update.
- **Verification**: `inv256_vartime` (stops once `g = 0`, same result) for
  the public `s` and the public odd-multiple tables: about −8 % on that
  inversion.
- Tests: `packed_divsteps_match_reference` (packed batches, assembly and
  masks, and their product against a per-step reference, 200 000 random
  inputs and extreme words), `inverse_random_and_edges` (200 000 random
  values per modulus, `0`, `1`, `2`, `m − 1`, `m − 2`, constant-time and
  variable-time versions equal), `matches_fermat`; Wycheproof ECDH / ECDSA
  P-256 pass.

### Measured and rejected

- **Fermat** with the MULX/ADX squaring (`p − 2`: 255 squarings and
  12 products, latency-bound): 2.1 times slower than the new GCD for `p`;
  for `n` (255 squarings and about 40 products with the generic Montgomery
  kernel) 4 times slower. Not kept.
- **Pornin's binary GCD** (31-bit packed update factors, 511 iterations of
  about 17 instructions on 64-bit approximations): each iteration is a
  dependency chain of about ten operations (compare, swap, subtract,
  shift), so its cycle count is latency-bound near the packed safegcd's,
  with extra approximation code per round; the packing idea was taken into
  the divsteps instead.
- **Interleaving the two inversions of a signature**: the packed kernel is
  already near its throughput limit (18 instructions for a four-cycle chain),
  two interleaved chains would not overlap.

### Still open

- The `d, e` and `f, g` updates (signed 62-bit limbs, `i128` products) are
  now about a third of an inversion; an assembly version would save a few
  hundred cycles per inversion.
- ECDH stays behind `ecp_nistz256` (complete formulas, §1.7, see wave 3):
  the inversion is about 3 % of an ECDH.

## Wave 5 — P-256 scalar multiplications (2026-12-31)

**Method.** As in waves 3 and 4: user-mode cycles and instructions retired
(`perf_event_open`, `exclude_kernel`), previous `main` (`812afdbe`) and this
branch built side by side and run alternately, minimum over 300 batches of 8
operations, three alternations, load ≈ 1. OpenSSL 4.0.4 through `EVP_PKEY_*`
in C with the same counters in the same series. "ADX" is this branch with the
vector path disabled, i.e. what a CPU with BMI2 / ADX but no AVX-512 IFMA runs.

| Operation | before (cycles) | after, ADX | after, IFMA | before (instr.) | after, ADX | after, IFMA | OpenSSL (cycles) | ratio before → ADX / IFMA |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ECDH | 207 100 | 179 000 (−13.6 %) | **112 300 (−45.8 %)** | 623 685 | 529 797 | 294 679 | 174 400 | 0.84 → 0.97 / **1.55** |
| ECDSA signature | 64 100 | 52 600 (−18 %) | same code | 193 633 | 152 426 | same code | 73 800 | 1.15 → 1.40 |
| ECDSA verification | 188 300 – 189 200 | 184 900 – 190 500 | same code | ≈ 575 000 | ≈ 560 000 | same code | 228 000 | 1.21 → 1.21 |

Wall clock, same machine, load ≈ 1.5 (`bench_vs_openssl.py p256`, accelerated
OpenSSL): signature 72 071 op/s (1.31), verification 20 585 (1.16), ECDH 33 600
(1.47); SecP256r1MLKEM768 encapsulation 19 270 (1.76), decapsulation 21 325
(1.97).

P-384 shares the point code: ECDH 927 000 → 816 000 cycles (−12 %),
signature 289 000 → 238 000 (−18 %), verification unchanged (single run).

### What was implemented

- **Jacobian additions with a proof, not a probability** (`ec::point`, module
  documentation, "Exceptional cases"). The complete formulas stay where an
  exceptional case can occur; elsewhere the incomplete additions (11M + 3S,
  8M + 3S for an affine operand) replace conversion + complete addition.
  - *Variable point*: with `k' = k + n` or `k + 2n` (fixed length) and 5-bit
    Booth windows, the accumulator before window `i ≥ 1` is `a·P` with
    `32 ≤ a < 2²⁵² + 16`, the digit at most 16: `a ± d` is never `0 mod n`.
    Zero digits: masked selection. In window 0 `a` exceeds `n` and exceptional
    scalars exist (`k = n − 4`: the last addition is a doubling; `k = 0`:
    infinity): that addition is the complete one.
  - *Generator*: regular recoding of `k` or `n − k` (the odd one) into odd
    6-bit digits: no zero digit, no infinity, no selection; the partial sum is
    odd and smaller than the next term. The last window (exceptional for
    `k = 30·2²⁵² − n`) is complete. Table rows hold odd multiples, same size.
- **4-lane AVX-512 IFMA for `k·P`** (`arch/x86_64/p256_ifma.rs`): same
  windows, up to four products of a doubling or an addition per vector product.
  With `W = −3Z⁴` carried along (modified Jacobian coordinates) a doubling is
  three dependent vector products instead of four, an addition five. 52-bit
  limbs, `R = 2²⁶⁰`, Montgomery rounds using `p ≡ −1 mod 2⁵²`. The last window
  and the conversion to affine stay in scalar code.
- **P-256 product and square**: one `MOV` less per reduction round
  (−4 instructions each); `Field::select` masks go through the register-only
  barrier.
- Tests: `jacobian_multiplications_match_complete` (both paths and the
  generator against the complete formulas alone, P-256 and P-384: 1 500 / 100
  random scalars and points, every edge scalar — `±0 … 69`, neighbours of the
  window boundaries, runs of 0 and 1 bits — on `G, −G, 2G, 3G, −2G, 4G`),
  `last_window_exceptional_cases`, `field_operations_match_reference` (vector
  field against `ec::field`, limbs of ±(2⁶² − 1)).
- Constant time: new probe `ec::point::ct_probes` (`k = 1` and `k = n − 4`
  against random, scalar path, vector path, generator): |t| = 1.01 – 2.31;
  `ct_audit ec`: P-256 rows 0.56 – 2.24, P-384 rows 0.89 – 1.94.
  **The probe found a real leak in the first version of the vector path**
  (|t| = 59, 54, 9 for `k = 1`): the selection for a zero digit used an
  AVX-512 mask register, which LLVM folded into a masked *store*; its
  forwarding to the next load depends on the mask. Secret-dependent selections
  are now bitwise operations on opaque vector masks.

### Measured and rejected

- **Vector product accumulated by rows** (as in `x25519_ifma`): ECDH 140 700
  cycles. Replaced by separate chains for low halves, high halves and
  reduction terms, computed column by column, so that the round factors do not
  wait for the high columns; together with the inlining of the doubling into
  its loop and shifts instead of a compiler-generated 64-bit multiplication by
  small constants: 113 000 cycles (the three changes were measured together).

### Still open

- Without IFMA, ECDH is at 0.97 of `ecp_nistz256`, with about the same number
  of instructions (529 797 against 534 059).
- The vector formulas would also serve verification (public data: the
  doublings are most of its cost) and the generator additions of a signature;
  both are already ahead of OpenSSL, not done.

## Per-thread pool of locked memory — nginx end to end (2026-12-23, quiet machine)

After decisions.md §1.33 (commit c4c3e5a7; the table header shows the previous HEAD because the run started from the uncommitted tree). `BENCH_SECTIONS="handshake groups resume" scripts/bench-e2e.sh`, 3 repetitions, server CPUs 0,1. The kernel share of OpenTLS handshakes fell from 58 – 62 % to 16 – 22 % (OpenSSL 13 – 17 %); every handshake measure is now ahead of OpenSSL per server CPU second (1.30 – 1.78; wave 2: 0.64 – 0.89).

| Measure | Unit | OpenSSL 4 | OpenTLS | ratio | OpenSSL per server CPU s | OpenTLS per server CPU s | ratio | kernel % (OpenSSL / OpenTLS) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 2758.16 | 3977.96 | 1.44 | 2909 | 4936 | 1.70 | 14 / 19 |
| full handshake, ecdsa, X25519MLKEM768, workers=2 | hs/s | 4377.02 | 4561.76 | 1.04 | 2451 | 4362 | 1.78 | 13 / 19 |
| full handshake, rsa, X25519MLKEM768, workers=1 | hs/s | 1549.92 | 2094.07 | 1.35 | 1601 | 2168 | 1.35 | 8 / 9 |
| full handshake, rsa, X25519MLKEM768, workers=2 | hs/s | 2791.94 | 3615.39 | 1.29 | 1441 | 1869 | 1.30 | 8 / 9 |
| full handshake, ecdsa, X25519, workers=1 | hs/s | 3244.29 | 4961.1 | 1.53 | 3445 | 5878 | 1.71 | 16 / 21 |
| full handshake, ecdsa, X25519MLKEM768, workers=1 | hs/s | 2664.87 | 3805.22 | 1.43 | 2811 | 4733 | 1.68 | 14 / 18 |
| full handshake, ecdsa, P-256, workers=1 | hs/s | 3097.68 | 4239.9 | 1.37 | 3289 | 4579 | 1.39 | 16 / 16 |
| s_time -new (serial), ecdsa, X25519MLKEM768 | conn/s | 1338.8 | 1555.2 | 1.16 | 3017 | 4809 | 1.59 | 15 / 18 |
| s_time -reuse (serial), ecdsa, X25519MLKEM768 | conn/s | 1737.3 | 2071.2 | 1.19 | 3527 | 5782 | 1.64 | 14 / 22 |

Ratio = OpenTLS / OpenSSL (> 1: OpenTLS faster). "Per server CPU s": handshakes (or connections, or MB) per CPU second used by the nginx worker processes (user + system), medians over 3 runs. "Kernel %": share of that CPU time spent in the kernel (system time).

## SLH-DSA multi-buffer hashing (2026-12-26)

The one-block tweakable hashes of SLH-DSA (F, PRF, H) are independent
across WOTS+ chains, FORS leaves and Merkle nodes: they are now computed 16
at a time (SHA-256, AVX-512F/BW, byte blocks decoded and transposed in
registers), 8 at a time (SHA-512 for the H of the `n > 16` SHA2 sets,
AVX-512F/BW; Keccak-f[1600] for the SHAKE sets), with a lane scheduler for
the WOTS+ chains (longest first, several key pairs together), whole FORS
trees, batched Merkle levels and level-synchronous FORS verification
(`docs/specs/crypto-core.md` §3). Below six useful lanes, SHA-NI one block
at a time (a 16-lane AVX-512 call costs about six SHA-NI blocks: 254 – 274 ns
against 44 – 45 ns). The AVX2 SHA-256 kernel (8 lanes) costs about one
SHA-NI block per lane: used only on CPUs without SHA-NI. Outputs unchanged
(KATs, OpenSSL differential tests, multi-buffer ≡ scalar test on the 12
sets); `scripts/ct-audit.sh`: SLH-DSA SHAKE-128f and SHA2-128f keygen /
signing |t| ≤ 1.5.

`python3 -I scripts/bench_vs_openssl.py slh-dsa`, two runs, machine **not
quiet** (other builds running, load 2.6 – 3.7): the ratios are reliable, the
absolute values less so.

| Set | Before: sign / verify ratio | After: sign / verify ratio |
|---|---:|---:|
| SLH-DSA-SHA2-128f | 0.82 / 0.95 (this machine, same day) | **2.23 – 2.54 / 2.05 – 2.20** |
| SLH-DSA-SHAKE-128f | 1.29 / 1.45 (this machine, same day) | **5.61 – 5.96 / 5.16 – 6.00** |

All twelve sets, single thread (one-off `#[ignore]` timing of `sign` /
`verify`, op/s; OpenSSL: `openssl speed -seconds 1
-signature-algorithms …`, same session):

| Set | OpenTLS sign / verify | OpenSSL sign / verify | ratio |
|---|---:|---:|---:|
| SHA2-128s | 17.1 / 15 265 | 6.5 / 6 331 | 2.6 / 2.4 |
| SHA2-128f | 323 / 4 927 | 137 / 2 199 | 2.4 / 2.2 |
| SHA2-192s | 9.2 / 7 601 | 2.6 / 2 866 | 3.5 / 2.7 |
| SHA2-192f | 195 / 3 007 | 65.0 / 1 236 | 3.0 / 2.4 |
| SHA2-256s | 9.6 / 5 138 | 2.6 / 2 081 | 3.7 / 2.5 |
| SHA2-256f | 89.1 / 2 779 | 31.0 / 1 142 | 2.9 / 2.4 |
| SHAKE-128s | 7.6 / 6 127 | 1.3 / 1 269 | 5.8 / 4.8 |
| SHAKE-128f | 146 / 2 390 | 26.2 / 448 | 5.6 / 5.3 |
| SHAKE-192s | 4.2 / 4 470 | 0.7 / 908 | 6.0 / 4.9 |
| SHAKE-192f | 88.7 / 1 578 | 16.5 / 302 | 5.4 / 5.2 |
| SHAKE-256s | 4.5 / 2 773 | 0.8 / 604 | 5.6 / 4.6 |
| SHAKE-256f | 41.6 / 1 447 | 8.0 / 300 | 5.2 / 4.8 |

## Batch signature verification (2026-12-26)

Decision §1.38 (`docs/specs/crypto-core.md` §3, `opentls-api.md` §6.6):
`crypto_core::curve25519::ed25519_verify_batch`,
`crypto_core::pqc::mldsa_verify_batch`, exposed as
`opentls::batch::verify_many` and `otls_verify_many`. Verdicts are those
of single verification, item by item.

Measurement: `cargo run --release -p crypto-core --example
batch_verify_speed`, pinned to one core (`taskset`), best of 7 rounds of
**on-CPU time** of the thread (`/proc/thread-self/schedstat`), because
other builds were running (load 0.4 to 10 during the runs): ratios between
columns of one row are reliable, absolute values less so (they are above
the quiet-machine figures of the tables above). µs per signature, 64-byte
messages, i7-11390H.

### Ed25519

| Batch | single | batch (default: shared) | gain | random linear combination |
|---|---:|---:|---:|---:|
| 8, one key | 33.6 | 27.3 | +23 % | 40.4 |
| 64, one key | 35.0 | 27.7 | +26 % | 33.6 |
| 256, one key | 36.0 | 28.2 | +27 % | 32.2 |
| 8, distinct keys | 34.0 | 30.7 | +11 % | 31.7 |
| 64, distinct keys | 35.1 | 31.2 | +12 % | 32.2 |
| 256, distinct keys | 36.0 | 32.2 | +12 % | 31.7 |

The default batch is one-by-one verification with shared work: each
distinct key decoded once (a square root, about 10 % of a verification),
and the final inversions merged into one by Montgomery's trick (another
inversion per item, about 10 %). The random linear combination is
implemented (Straus / Pippenger multi-scalar multiplication, 128-bit
coefficients, bisection) but slower: to keep OpenSSL's strict
cofactorless verdicts it must prove every `R` (and every key) free of
small torsion (`[L]R = O`, about 250 doublings per item), which costs
about what the combination saves; a plain batch equation would accept an
`R` with an order-2 component with probability 1/2. With distinct keys it
falls back to the shared method (a key torsion check per item would cost
more), hence the equal figures. Ed448: no batch path (same obstacle).

### ML-DSA (keys already expanded)

| Set | 8 items | 64 items | 256 items |
|---|---:|---:|---:|
| ML-DSA-44, one key | 23.6 → 19.9 (+19 %) | 22.6 → 19.7 (+14 %) | 23.2 → 20.6 (+13 %) |
| ML-DSA-44, 16 keys | 22.9 → 18.3 (+25 %) | 21.9 → 18.6 (+18 %) | 20.7 → 19.0 (+9 %) |
| ML-DSA-65, one key | 27.0 → 25.2 (+7 %) | 29.1 → 27.2 (+7 %) | 29.2 → 27.2 (+7 %) |
| ML-DSA-65, 16 keys | 29.1 → 27.2 (+7 %) | 29.1 → 27.2 (+7 %) | 29.1 → 27.2 (+7 %) |
| ML-DSA-87, one key | 38.8 → 34.9 (+11 %) | 38.9 → 34.9 (+11 %) | 36.9 → 35.0 (+5 %) |
| ML-DSA-87, 16 keys | 38.9 → 36.9 (+5 %) | 38.9 → 36.9 (+5 %) | 40.8 → 36.9 (+11 %) |

Gain from the hashes only (μ, SampleInBall, final hash 8 items per
Keccak ×8 permutation); the NTT part, most of the cost, is unchanged.
Items are processed in groups of 8 (decoding a whole large batch first
cost 4 % at 256 items: cache). **Cold keys** (a key object built from its
bytes for every item, as when keys arrive with the data; 64 items, one
key): the batch expands each distinct key once:

| Set | single (cold) | batch | gain |
|---|---:|---:|---:|
| ML-DSA-44 | 51.7 | 23.3 | ×2.2 |
| ML-DSA-65 | 77.7 | 27.2 | ×2.9 |
| ML-DSA-87 | 119.1 | 38.9 | ×3.1 |

Reference, OpenSSL 4.0.4 single verification in the same session
(`openssl speed -seconds 2`, pinned, wall-clock under load 10): Ed25519
8 995 /s (111 µs), ML-DSA-44 / 65 / 87 8 065 / 3 580 / 2 871 /s (124 /
279 / 348 µs). Quiet-machine single-verification ratios against OpenSSL
are in the tables at the top of this file.

Validation: verdicts identical to single verification (unit tests with
torsion components and non-canonical encodings, random batches, RFC 8032
and Wycheproof vectors through the batch, fuzz target `batch-verify`
differential, 60 s clean). `cargo bench -p crypto-core --bench primitives
-- batch64` gives the per-batch figure of 64 items, one key.

## AES round keys no longer left on the stack (2026-12-31)

The AES-NI and VAES kernels gathered the round keys in an array of vectors,
which the compiler placed on the stack and nothing wiped; one round key gives
back an AES-128 key. Now:

- each kernel loads the round keys from the context at each round, through a
  pointer made opaque at each iteration over the data (`aes_ni::fresh`):
  otherwise the compiler moves the loads out of the loop and saves the keys on
  the stack for lack of registers;
- the key schedule writes in place, and `Aes` keeps its keys on the heap:
  moving a context copies a pointer.

Validation: `cipher::aes::batch_tests::kernels_leave_no_round_key_on_the_stack`
(context, blocks, CTR32, CBC, CBC-MAC, GCM, KW, multi-key; AES-NI, 256-bit and
512-bit VAES; optimised builds).

Speed, old and new binaries alternated five times on one core (median
of the five ratios, new / old time): median over the 74 cases ×0.995. Every bulk
case lies between ×0.86 and ×1.05; AES-GCM sealing ×0.88 to ×0.91 at 64 bytes
and 1 KiB, ×0.95 to ×0.98 at 16 KiB. Creating and dropping a context costs
about 30 ns more (×1.3: heap allocation).
