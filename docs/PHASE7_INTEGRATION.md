# Phase 7 installed integration

This record covers development evidence against Phase 6 commit 62a6f198. The submitted tree began d4ae5887. Its original outcomes and first-look labels remain historical. Phase 8 is outside this comparison.

## Merge decisions

Seven files overlapped. javascript-project.ts already matched. The graph keeps all admitted filenames for resolution, including invalid siblings, without taking bindings from failed parses. It retains bounded CommonJS resolution. The five independent readers (advanced-jose, js-framework-inventory, recovery-authority, configproof-analyzer and recovery-javascript) check syntax on their own programs after bounding traversal. Installed parser controls cover typed syntax in JavaScript.

The scanner now traces ordered local copies of provider methods. Calling a proved Node alias before reassignment and calling it after replacement have opposite expected results. Escapes, shadowing, live conditional writes and detached WebCrypto receivers still require caution. The WebCrypto digest for HMAC comes from the key. Extra sign or verify dictionary fields alone cannot establish it. Four older test expectations now require generic HMAC there. The runtime control checks conflicting digest properties with ephemeral keys. Separate tests check precise key creation and import observations.

## Six submitted gate failures

| Outcome | Installed check | Evidence |
| --- | --- | --- |
| 40-11 | TypeScript | Installed compiler |
| 40-16 | Focused regressions | 33 successful suites |
| 40-20 | Focused comparison | All 33 suite names and exits identical to Phase 6 |
| 40-21 | Security | 6 successful suites |
| 40-26 | Depth | 31 passes |
| 40-31 | Release | See installed replay below |

## Dispute decisions

* CommonJS, TypeScript and flow. The binding matrix passed 480/480 and 82 boundary controls passed. The older ordinary binding challenge remains 225/264. Two of 33 legacy seam checks still fail.
* Node and WebCrypto. All 360 matrix rows passed, including a duplicate. Count 359 distinct cases. All 148 supplemental controls and eight HMAC report checks passed.
* Libraries and configuration. The library matrix has 346 passes and 54 partials. All 74 supplemental controls passed. The legacy family oracle retains 376 passes, 31 failures and one skip. Configuration regression passed against the preserved residual set of 72 misses. A successful comparison establishes stability only.
* Challenge and first look. After exposure, exact positives improved from 148 to 154 of 160. The remaining six involve property writes and two cyclic import cases in each language. The full replay has 368 passes, six failures and 26 partials. Safety has 46 passes and two partials. These are development results. Independent review remains pending.
* Regression, compatibility and schema. Nine direct installed checks and 37 additional Python suites passed. The 185 development commands were accepted by the replay harness. Acceptance alone does not establish complete analysis. No strict JS site gain was established. Source-only evidence cannot establish runtime use or public attribution. Precision remains unknown.

## Reproduction

On a scoped development copy with locked dependencies, set QS_PHASE7_INSTALLED=1. Use the toolchain and browser settings required by the unified runner. Supply a trusted pre-configuration comparison root. Use fresh output directories outside each copy. Run the workflow's Phase 7 checks with the installed tsx loader.

    python -I -B scripts/run-unified-gates.py --lane all --out ../phase7-installed
    python -I -B scripts/test-phase7-installed-performance.py --baseline ../phase6-installed

Use a separate trusted Phase 6 installation with matching dependencies. The performance script discards each warm-up, alternates order, checks fixture and aggregate equality and repeats any median increase above 10 percent. Sampled process memory can miss transient peaks. The 19-file deep graph deliberately exceeds the import limit. Both versions must report incomplete analysis and all 19 files partial. Count this separately from completed workloads.

## Installed replay and performance

The first Windows release run passed 170 of 172. Lint detected local identifiers and the flow test expected later reassignment to invalidate an earlier use. After renaming the identifiers, spelling out the conditional and testing both statement orders, the complete rerun passed 172/172 with zero skips or historical disagreements. This includes the Chrome checks and production build.

Concurrent timing was noisy. For the small module, wide graph and mixed Python workload the initial median time changes were +30.54%, +24.42% and +23.47%. Seven-pair repeats were +10.13%, +16.23% and -25.52%. The concurrent performance gate failed. After the release process exited, fresh five-pair comparisons measured +1.58%, -0.96% and +0.86% respectively. Corresponding sampled memory changes were +0.90%, +0.10% and +0.53%. The other four completed workloads stayed inside the threshold on the concurrent run. The deep graph produced the expected bounded refusal on both versions. This evidence covers these fixtures on one Windows machine. It does not establish general throughput or explain the concurrent variance.
