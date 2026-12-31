# Engineering plan and interpretation guide

## 1. Understand the system

QuantumSafe inventories source-level uses of cryptographic APIs, configuration and dependencies, then separates observations from deployment verification. This sprint focuses on defensible scanner evidence. It does not change TLS deployments, perform cryptanalysis, execute scanned applications, inspect secret stores, or authorize publication. The public branch is development/kdf-inventory. The scanner baseline is bf796645db5f9ec6bf03d2b48fbbf3118e7210ba. The ZIP is a scoped snapshot. Use its own tree hash for patches. Do not substitute the Phase 11 offline return, a later branch head or main.

Read docs/PHASE11_INSTALLED.md and docs/PHASE10_INSTALLED.md inside the restored scanner before opening implementation files. Follow a single command through scripts/cli.ts, src/lib/scanner.ts, the language analyzer, source context and report serialization. Search the scoped scanner for the exact reason code and its producers before changing a consumer. Inspect scripts/parity_runner.py for the approved invocations and scripts/scale-real-replay.py for scaled project behavior. The reference manifest in expansion.json provides the original file IDs, repository revisions and hashes. Use scripts/parity_matching.py for the historical endpoint without changes.

Maintain three independent questions per run. Was the command processed correctly? Did it cover all eligible input under the declared policy? Did it make the right cryptographic claim at the right operation? Parser availability, absence of findings and success of a process are separate measurements. A review record or matching display text cannot grant verified protection.

## 2. Establish the census

The historical installed reference accepted 185 commands. The ordinary grid has three command types times 31 isolated files plus six project groups per type. The scaled grid repeats two command types for 74 runs. Across both grids, 106 completed and 79 exited 2. Grouped across ordinary and scaled runs, the incomplete cells were:

| Command | Isolated | Project |
| --- | ---: | ---: |
| Explicit Python syntax | 37 | 10 |
| Default scan | 16 | 4 |
| Source inventory | 6 | 6 |

These are modes, not language labels. Inspect actual extensions before attributing a Python-mode miss to Python. A project can be represented in multiple rows. commands.json includes source digests, per-file status, coverage, reasons and prediction counts. incomplete.csv flattens only the unresolved subset. Join by the four-part key. Repository names contain slashes, so split at most three times. Verify input membership even when the reported file list is empty.

Create detail-causes.jsonl keyed to all 79 with first reason, subsystem, authoritative evidence, policy class, contributing files, reversible control, next action, owner and confidence. Distinguish skipped input, native limit, missing import, unavailable parser, intentional exclusion, privilege boundary, admission refusal, report truncation, aggregation drift and unknown. Use an explicit unknown bucket. Provide a histogram of the mutually exclusive first causes and a second overlapping histogram of contributing signals. Publish a waterfall of total, reproduced, reachable, changed, verified recovered, regressed and remaining. List changes in both directions.

## 3. Engineering sequence

1. Reproduce one command per high-volume group. Reduce to inert fixtures while retaining the original caller, algorithm, provider ambiguity and unrelated control. Capture raw reason codes before relying on a UI summary. Confirm what the command requests for unsupported extensions and when project scope affects siblings.
2. Inspect admission and accounting. Prove that files accepted, seen bytes, exclusions, parse results, unresolved links, truncation and final status reconcile. Add a test for mixed supported and unsupported inputs. Fix double-counting and propagation only when all requested work is genuinely covered. Keep the requested flags and CLI schema compatible. Emit bounded public reasons, never paths or source strings.
3. Inspect Python. Follow native worker selection, binding, decorators, branches, wrappers, imports and project roots. Locate repeated work before touching limits. Prefer bounded memoization scoped to one input and semantic context. Distinguish uncalled definitions from executed crypto, test aliases shadowed by parameters and check loop or recursion cutoffs. Cache invalidation must include source changes, options, dependency changes and unresolved inputs. Preserve operation uncertainty on opaque decorators and dynamic providers.
4. Inspect JS and TS. Trace module resolution across ESM, CommonJS, TS erasure, conditional reexports, object factories and imported namespaces. Check ordinary and optional inventory independently. Verify provider identity and role at the call anchor. Counterexamples must include unrelated names, duplicate files, sibling side effects, unavailable runtime dependencies, late writes, getters, callbacks, spread overrides and wrong-caller cases. A namespace edge alone cannot authenticate a runtime provider. Revisit the three incomplete-facade observations recorded in Phase 11, including a genuine direct-import control.
5. Inspect large graphs and limits. Preserve deterministic traversal, depth and work caps, support partial results with explicit uncertainty and prevent dropped components. Measure repeated subgraphs, alias fan-out, wide independent modules and one pathological component beside a small healthy component. Bound CPU, RSS, output and file counts. Never increase the maximum solely to make a case pass. A correctly refused graph remains incomplete.
6. Inspect source inventory and reporting. Preserve the separate optional channel, redaction, evidence tiers, identity, per-file attribution and public/private distinction. The same operation may appear through multiple access paths. Require a reason before merging or splitting events. Preserve source-only status for declarations and weak context. Protect request size limits, privacy controls and no-network behavior.
7. Run a project-level integration pass after each high-value change. Check all preexisting complete commands and compare the final raw facts before any projection or normalization. Record exact gains, missing anchors, duplicate changes, newly ambiguous calls and adverse claims. Revert unsafe changes before considering the next family.

## 4. Accuracy evidence

Use the immutable 315-site order from each ordinary source-inventory report. Record original site identity, provider, operation, file, anchor, evaluated status and comparison state. Never convert an unevaluable site to a true negative. Separate real product observations, projection corrections, label disputes and changes caused solely by environment or test instrumentation. Preserve the strict historical JS denominator of 123 even if zero matches persist. Verify the 130 exact optional matches previously observed per mode against the same-machine baseline. The prior real command count included no independently established precision claim.

Measure all newly emitted and removed real predictions. If adjudication is incomplete, provide counts by evidence tier with uncertainty. Only compute precision and recall on a named, fully adjudicated unit with TP, FP, FN, excluded and unknown totals. Do not average incompatible cohorts. If raw locations are private, bind an opaque ID to the evidence in a local-only table and return a redacted reason. In the handback include detail-real.jsonl, detail-sites.jsonl, detail-losses.jsonl and detail-adverse.jsonl or equivalent case-keyed records, without raw code.

## 5. Challenge and performance

The 576 transfer tasks cover three languages, six causal families, eight environments and four truth states. Build paired controls with fixed truth first. Separate code generation from implementation. Record pre-exposure hashes and first results before tuning. If combinations are semantically invalid, explain which precondition fails. Do not copy the same test into several IDs. A generated challenge is development evidence. The separate evaluation holdout remains unavailable.

Replay the original, later and Phase 11 context challenges on unchanged fixtures. Historical project positives were 630/640, 424/512 and 72/280. The newest exposed context challenge had zero wrong claims in 744 adverse cases and zero contextual exacts among eight. The 0/64 reserved result remains a failed first look even if later replay improves. Never report an exposed replay as blind.

Measure at least five alternating equivalent-work pairs for changed hot paths, including a small input, deep refusal, mixed JS/TS, Python imports and scaled components. Record medians, per-pair values, memory scope and actual counts. Repeat a slowdown above ten percent with seven pairs. Flag persistent regressions. Do not compare workloads when outputs, coverage, refusal or enabled features differ. Preserve timing failures and remaining memory uncertainty.

## 6. Verification and cost controls

Run one baseline per immutable combination of input, tools, options and environment. Share receipts read-only. During development rerun affected cases and a rotating negative sample. Never count a cache hit as a fresh replay. Use JSONL, short stable IDs, content digests and summaries in conversation. Store detailed logs locally. Use raw exit codes even when the aggregate regression comparison passes. A failing aggregate can only support a passing row if a distinct targeted invocation independently passed. Keep first failures and explain retries.

Final verification requires fresh before and after commands on the same hardware, ordinary and scaled replay, regression matrix, negative and privacy tests, a clean reconstruction and exact rollback. Run installed gates when dependencies exist. Record browser, Windows ACL, Java, Go and build limitations independently. For heavy lanes run sequentially when contention could affect timeouts. Do not claim a full release from the bundled parser alone. Compare the integrated candidate to any divergent parallel branch before proposing integration. Provide a short decision log, including at least one rejected approach when applicable, and the smallest remaining repro for every unresolved high-impact issue.
