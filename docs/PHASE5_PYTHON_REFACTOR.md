# Phase 5 — Python analyzer refactoring plan

**Decision pending Phase 4 integration.** The goal is to make the Python analyzer easier to change without changing what the scanner reports. Keep product improvements in separate changes. Use approved development fixtures and synthetic inputs only. Never use the sealed evaluation or private review data for this work.

## Starting point

At development revision 20e0757, `src/lib/python-flow.py` is 5,517 lines. Its `analyze_flow` spans lines 298–5059 with 132 nested functions. Before editing, regenerate an AST inventory of functions, free variables, nonlocals, mutable captures, recursion and call edges. Anchor changes by symbol and signature because line numbers will drift.

The Phase 3 installed development comparison covers 31 previously exposed files. Its six sets of site observations are regression evidence only. The default project scan has no evaluated sites on this cohort. Preserve that distinction when comparing before and after. File and project status, attribution, omissions and worker receipts matter even when match totals do not change.

## Entry conditions and change boundaries

1. Land or explicitly defer Phase 4. Identify the revision, language worker interface, graph planner, file ownership and budgets actually in use. Record their digests and run a clean baseline on that revision. Do not reuse the old Phase 3 handoff pin for changed code.
2. Establish a separate, reviewed development baseline for differential runs. Pin the prior scanner, fixture digests, command flags, runtime, limits, expected outcomes and normalized schema. Preserve historical oracles unmodified. Require the pack and verification tools to include every new runtime file.
3. Verify how the CLI, isolated worker, project worker and packaged builds locate Python code under isolated Python flags. Prefer module-level helpers in the existing file until a relocation test demonstrates that new modules load from trusted scanner-owned paths. Never add a target directory to the import path.
4. One integrator owns the core file. Reviewers may develop independent tests, the comparison tool and documentation in parallel. No parallel edits to the same closure. Each step below should be a separate reversible commit with its own differential receipt.

## Work sequence

| Step | Engineering work | Required evidence before proceeding |
|---|---|---|
| A · Characterization | Build a dual-run harness that feeds identical inert input to separate baseline and candidate processes. Capture structured worker output and public CLI JSON. | A second run of the unchanged baseline produces no unexplained differences. Deliberate changes to one binding, coordinate, confidence, omission and review identity are detected. |
| B · Pure helpers | Extract deterministic literal, path, span and classification helpers. Make read-only arguments explicit. Keep ordering stable. | Golden examples include non-BMP text, CRLF, decorators, dynamic attributes, same-name aliases and unsupported syntax. No target execution. |
| C · State ownership | Group analysis state by project, module and invocation. Separate budget counters, diagnostics and result collection. Avoid copying mutable maps unless required by existing fork semantics. | Reverse input order, repeat in one worker and use separate workers. No cross-project contamination, lost reasons or reset budget. |
| D · Binding resolution | Extract the lookup and merge logic around `resolve` (831–989). Make unknown, ambiguous and shadowed states observable in tests. | Include nested aliases, reassignment, imports, class attributes, inheritance, loop joins, circular imports and same basename in separate packages. |
| E · API classification | Isolate `inspect_call` (2403–2693) and then `aes_call` (2210–2401). Keep evidence generation distinct from state transitions. | Preserve all existing family-specific regressions and negative controls, including KDF options, JWT, nonce provenance, KMS and TLS. No new warnings, secret-bearing output or score changes. |
| F · Invocation | Refactor `invoke` (3173–3413) behind an explicit call context. Preserve recursion cutoffs, deferred functions, receiver identity and return merging. | Compare direct, aliased, decorated, inherited, recursive, asynchronous, factory and cross-module calls with decoy callees. |
| G · Control flow | Separate expression handling (3625–3952) and `run_block` (4663–4859) last. Keep joins, early exits, exceptional paths and traversal order intact. | Verify partially explored branches never promote a possible call into a definite one. Preserve depth, fuel and timeout behavior. |
| H · Packaging and review | Remove temporary bridges after all callers migrate. Document interfaces, update worker dependencies and release checks, and test fresh reconstruction. | Run all five unified lanes and the independent differential suite on the same candidate. Prove rollback to the prior revision. |

## Acceptance contract

- Compare ordered findings and multisets, file and invocation spans, evidence tier, provider, role, algorithm, flow, confidence, rule ID, stable ID, evidence hash, review status, recommendations, score, exit code, file status, project graph participation and every omission reason. Retain both raw and normalized hashes. Normalize only explicitly volatile fields such as measured elapsed time. Do not infer source identity from withheld rows.
- Use a predeclared set of single-file and multi-file synthetic fixtures, approved sources, and the Phase 4 boundary and decoy cases. Include 127/128/129 Python files and the actual new thresholds if different. Test each available Python version and both Windows and Linux. Missing environments remain pending.
- Require zero unexplained semantic changes. Document inherited disagreements separately. Fix newly discovered product bugs in a separate reviewed change with new expected results and a counterexample. Never amend the baseline just to make a diff disappear.
- Measure at least five alternating runs per representative workload on one machine. Report medians, ranges, peak-memory method, worker count and coverage. Proposed investigation threshold is a repeatable increase above 10% in median latency or peak memory at equal coverage. If measurement is noisy, repeat and retain raw samples.
- Confirm no untrusted imports, secret leakage, broader writes or loss of private permissions. Demonstrate the scanner can be relocated to a clean directory and run with the target directory as an untrusted working directory.
- Publish a short maintainability comparison with the largest function spans, closure counts, mutable capture counts and dependency diagram. Prefer understandable responsibilities to an arbitrary line-count target.

## Stop and rollback

Stop a step on any unexplained loss, new authority assertion, changed review identity, privacy breach, budget expansion or missing runtime dependency. Revert the smallest affected commit in a disposable copy and replay the failing fixture against both revisions. Preserve the first failing evidence and provide the failing ID, change owner, root cause and recovery check. A successful run of the prior revision must restore both behavior and the scoped file digest.

The final review bundle should include the commit sequence, change manifest, runtime and fixture identities, compact differential receipts, all unresolved IDs, performance samples, independent reviewer checklist and tested rollback commands. Human review remains a separate decision.
