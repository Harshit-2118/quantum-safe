# Benchmark V3: offline real-source reviewer guide

This is an internal development benchmark, not qualification of a live repository or an external holdout. Use the original handoff's immutable input archive, split map, source-only label ledger and coverage receipts. The source files remain external. No application/fixture code is executed. Keep source-only declarations and operations distinct from verified bound inventory and from runtime protection.

- Reconstruct original baseline and candidate with the supplied `tools/xxl.py` and verify their exact tree hashes.
- Use `scripts/benchmark-v3-provenance.py` to verify the 31 new source SHA-256/Git-blob identities, their license files, 35 historical indexed input hashes and the whole-repository split. Never infer omitted modules or install dependencies.
- `scripts/benchmark-v3-replay.py` executes the trusted scanner bridge once per phase for one split/mode, retaining raw scanner locations and exact opaque identities, then scores both. Use an empty directory outside both checkouts. Pass `--base`, `--candidate`, `--handoff`, `--split-map`, `--labels`, `--coverage`, `--split repair|replication`, `--mode project|isolated` and `--out`.
- Use `scripts/benchmark-v3-score.py` directly on sealed rows to regenerate scores without scanner execution. Strict point compatibility is exact operation start, not a fabricated call extent. Canonical anchor matching is reported separately. Source-only, bound-static, ambiguous, excluded and unknown claims are not interchangeable.
- Use `scripts/benchmark-v3-family-diagnostic.py` for explicitly post-look analysis of exact bound KDF API family spellings only; it does not affect the predeclared strict endpoint. A family spelling change is evaluator-side analysis, not detector improvement.
- Use `scripts/benchmark-v3-verify-receipt.py` for independent arithmetic and exact matching verification; it does not import the production scorer. The original handoff's `tools/recount.py` checks only paired population and arithmetic; neither verification certifies source labels.
- Inspect the final evidence's first-run and final scores, coverage, disagreements, and pending review. V2 is separate; the exposed historical 150-case plan has unavailable private truth and is not counted as newly scored accuracy.

The supplied parser kit is not a complete installed stack. Review all pending required gates and both sides of any discrepancy. Human review remains pending.
## Reading replay results

Use `--projection historical` (default) for the original adapter, `--projection canonical-v1` on both sides for detector comparisons, or `--projection compare` with identical scanner sources to isolate the adapter. Keep labels, split and scorer fixed. The canonical adapter retains raw provider and position evidence while mapping explicit KDF calls and hashlib selector positions.

On the exposed development data, adapter changes alone moved repair from 0 TP / 5 FP / 170 FN to 3 / 2 / 167. Replication stayed at 0 / 0 / 145. Two generic signature observations remain unmatched. This measures representation alignment only. Broad source coverage remains unresolved.
