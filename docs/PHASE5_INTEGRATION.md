# Python analyzer integration checks

The current comparison starts from published dev revision 08f3b73, including the four Django scrypt configuration sites. The original closed Phase 5 handoff and archived results predate that change. Preserve both histories separately. Use scoped development checkouts only. Supply actual scoped tree digests to the comparison tools.

## Compiler and memory

The caller still sends the scanner-owned program and a separate JSON request over stdin. The interpreter uses isolated mode, no site packages and the same process lifetime and limits. Only the trusted worker program is split. Compiling helper definitions first releases compiler memory before the compiler sees the large analyzer function. Both parts share the worker namespace. Leading blank lines preserve source line numbers. The split assumes an undecorated top-level analyze_flow and no future import that must propagate across compilation units. Recheck the boundary before changing these assumptions. The legacy single-compile fallback is used when there is no boundary.

On Windows use Python 3.11 or later from the candidate directory. Use a clean independent baseline and keep all outputs outside the source tree.

    python -I -B scripts/test-phase5-windows-peak.py --baseline ../baseline
    python -I -B scripts/test-phase5-python-oracle.py --baseline ../baseline --baseline-repeat ../baseline-copy --output ../oracle
    python -I -B scripts/test-phase5-seams.py --baseline ../baseline --output ../seams.jsonl
    python -I -B scripts/test-phase5-differential.py --baseline ../baseline --other . --baseline-tree BASE_DIGEST --other-tree CANDIDATE_DIGEST --output ../compare.jsonl
    python -I -B scripts/test-phase5-scale-performance.py --mode boundaries --baseline ../baseline --baseline-tree BASE_DIGEST --tree CANDIDATE_DIGEST --output ../boundaries.jsonl

The differential and boundary suites require jsonschema. Windows boundaries use installed tsx and psutil. The separate Windows peak test reads the kernel peak working set for each completed child and requires identical small-project worker output. It includes an unsplit control using the candidate program. On this machine the median of ten cold runs in KiB was 40210 baseline, 42746 unsplit, 35390 split on Python 3.11.9. On 3.13.9 the values were 43144, 46284 and 38582. These figures do not settle Linux ru_maxrss. Repeat the original Linux performance lane with --mode performance on a Linux host using the supplied offline parser runtime. Record wait4 and sampled RSS separately.

## Historical differences

Closure 47-09 expects a keyed HMAC-SHA512 operation for hmac.digest, while still requiring that the shadowed hashlib.sha1 is absent. The old plain SHA-512 expectation failed identically on the original and refactored analyzers. No detector change was used to reconcile it. Architecture 02-03 cross-checks the exact closure names against compiled code for the pinned original worker. CPython before 3.12 retains separate comprehension scopes. The baseline has 190 cells on 3.11 and 188 on 3.13.

Preservation does not imply detector accuracy. Report inherited misses and unknowns separately. No private filename should be inferred from a public ordinal.
