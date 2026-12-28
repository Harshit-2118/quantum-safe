# Phase 5 supplemental qualification

The development baseline is 67f65ed. Its historical 33/37 family run remains valid for its original assertions. The four corrections below change test expectations only. No scanner finding, confidence threshold or production path changed.

| Case | Historical expectation | Current contract and countercheck |
| --- | --- | --- |
| 04-08 | No namespace import | The project resolver accepts an implicit namespace. Require the unconditional SHA-1 call on line 2 and reject a local rebinding. |
| AD-NESTED-P | Resolve a captured formal | Retain the original input and require abstention per DEP-PY-N03 and CLOSURE-FORMAL-CELL. AD-NESTED-LOCAL requires the stable local closure on line 4. The authority suite separately requires explicit forwarding. |
| 07-05 | Sample code from the function name | Require unknown purpose and source context with purpose-not-established. Neighboring tests retain positive fixture, test and CLI evidence. |
| 49-24 | Emit an ambiguous Django TLS row | A dynamic mapping is outside the v1 row contract. Require partial coverage, framework-database-tls-unresolved, absence of the row and a privacy check. Keep the static provider and unknown provider tests. |

Run scripts/test-phase5-qualification.py with --source . --lane family --out pointing to a new external directory and --python pointing to a Python interpreter with PyYAML available under -I. The YAML parse and tag rejection cases must both run. Windows requires symlink support for the rooted configuration check.

## Installed CI checks

The private writer rejects aliased parents. The CLI smoke test obtains the canonical path for its own fresh temporary directory, including on Windows runners using short paths. Writer checks remain enabled.

The small five-file quality check now reports the original exact count alongside revision hmac-call-start-v2. The original manifest remains unchanged. The cookie receiver starts on line 19 and continues to createHmac on line 20. The OAuth sink is line 4 with a SHA-256 caller on line 96. Both are HMAC-SHA256. The revised check requires exact family, call start, static flow and the existing caller assertions. The two additional agreements reflect revised labels only. Neither count measures independent accuracy or changes V2/V3 benchmark results.

## Linux cold worker

Run python3 -I -B scripts/test-phase5-linux-peak.py PREVIOUS with PREVIOUS containing the two scanner source files at 08f3b73. The workflow checks out only the required files. It rotates three launches for 12 measured rounds after warm-up. Each uses the same inert small request. The kernel wait4 peak is in KiB per child. Every run needs an identical output digest, one module, non-empty calls and no limit. The split median must improve over single compilation and stay within 10% of the original. This is a cold-worker guard, not a CLI or project memory limit. Missing measurements fail the job.
