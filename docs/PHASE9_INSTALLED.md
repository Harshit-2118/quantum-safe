# Phase 9 installed integration

The offline submission used tree e29ab834 and the integration parent was 59cd5d0. Two substantive conflicts in javascript-flow.ts involved stored methods and ordered aliases. Local functions can be called through their verified owners. Only receiver-independent imported bindings may be detached into a local copy. A mutable callable snapshot is limited to a local immutable binding with audited uses. The integration retains the Phase 8 header, middleware and HMAC work.

## Measured behavior

| Generated challenge | Incoming replay | After integration |
| --- | ---: | ---: |
| Exact JS project positives | 183/320 | 315/320 |
| Exact TS project positives | 183/320 | 295/320 |
| Exact isolated positives | 224/640 | 424/640 |
| All case assertions passed | 750/1024 | 994/1024 |
| Unrelated control calls retained | 1024/1024 | 1024/1024 |

This was a post-exposure development repair. No previously exact project positive was lost. All 384 negative and uncertainty rows passed. A learned provider identity does not imply successful execution. The official all-case challenge gate remains failed. The reserved first look remains 24/40, below 85 percent. No retest can turn it into a fresh first look.

Twenty unresolved positives use TypeScript callbacks with a type query referring to the provider. The local use audit counts the extra reference conservatively. Ten more expect generic HMAC while the source proves a specific key digest. The separate key-origin diagnostic confirmed 10/10 project digests. Neither row class was relabeled. The historical strict real JS benchmark remains 0/123. The 185 development commands were accepted with no exact-site deltas in the six ordinary and source inventory comparisons or scale comparison. No unseen accuracy or precision is inferred.

## Boundaries and residuals

The source-only WebCrypto fallback is limited to a direct receiver. It follows closed local factory results, a single data field, awaited returns, direct callback transfer and one returned getter closure. It requires bounded use counts and refuses mutable, missing or escaping inputs. Escape evidence from the exact internal handoff is ignored only for that proved receiver. Other escape and mutation checks remain active. A direct optional call is inventory evidence only. Tests include 30 receiver and branch controls and 60 wrapper controls. An unkeyed hash object returned by a helper no longer generates a second digest observation at its caller.

The direct CJS bridge, routing and installed CLI controls passed. Two integration skeptic controls still expect a same-provider sentinel after namespace escape. The analyzer conservatively withheld that sentinel and both disputed target claims. The supplemental flow matrix recorded 109 passes and 51 partials. The library matrix recorded 167 passes and 25 partials. The original matrix and decision thresholds remain intact. ConfigProof is a regression comparison against previously recorded omissions. A green comparison is not complete detection.

## Installed verification

The initial focused run exposed three duplicated hash-constructor expectations. The corrected full focused run passed 33/33. Security passed 6/6, including Windows ACL checks. The installed consumer canaries passed. The final release run passed 171 checks, with zero skips and one timeout in roots-independent. A direct retry of the original command passed all 120 decisions and 18 mini-projects. The projectroots-receipts validator returned zero. This is a successful retry, not an uninterrupted 172-pass run. TypeScript, lint, browser and production build were included. The first depth run on the final code recorded 30 passes and one failed Java hardening check.

## Reproduce

Use an isolated scoped copy with installed dependencies, the Python, Java, Go, OpenSSL and browser paths configured, the pre-configuration baseline and private scratch directory. Set QS_PHASE7_INSTALLED, QS_PHASE8_INSTALLED and QS_PHASE9_INSTALLED to 1. Use fresh external outputs. Run each command independently and retain nonzero diagnostic exits.

    python -I -B scripts/run-unified-gates.py --lane all --out ../installed-results
    node --import tsx scripts/test-phase9-closed-web.mjs
    node --import tsx scripts/test-phase9-optional-receiver.mjs
    node --import tsx scripts/test-phase9-challenge.mjs . tests/xxl/phase9-challenge.json tests/xxl/phase9-challenge-seal.json ../challenge-results.jsonl
    node --import tsx scripts/test-phase9-challenge-key-origin.mjs . tests/xxl/phase9-challenge.json tests/xxl/phase9-challenge-seal.json ../key-results.jsonl
    python -I -B scripts/test-phase9-installed-performance.py --baseline ../phase8-installed --label small-ts

The benchmark requires trusted scanner copies and matched runtime dependencies. It checks normalized aggregate equivalence and reports sampled memory. Exclude deliberately incomplete graphs from throughput claims.

The first depth retry passed all 31 tests but failed its tree stability check while the release build was running. A separate isolated rerun passed all 31 checks and the stability check. ConfigProof passed the regression comparison. The historical first-look gate cannot be repaired by relabeling previously seen examples. Human review remains pending.

## Performance exception

The original offline measurement failed on small-ts. An installed comparison on Windows against the Phase 8 dev parent under the same locked dependencies reproduced the failure. Five equal-work pairs showed a 39.75 percent increase in median elapsed time. The seven-pair repeat increased by 21.34 percent with sampled memory down 0.49 percent. No performance waiver is applied. This targeted replay did not repeat all fifteen original workload groups. Treat the change as development-only until the timing and remaining semantic limits are resolved.
