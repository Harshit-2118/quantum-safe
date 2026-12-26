# Offline V3 scoring contract (schema version 1)

This evaluator reads only reference/prediction ledgers and optional verified source bytes. It never imports scanner modules, executes source code, or accesses a network. V2 results are separate. No reference labels are included in this implementation. The controls are synthetic.

## Input

Each input is UTF-8 JSONL: one object per nonblank line. Duplicate JSON properties, IDs, and manifest paths, nonfinite numbers, invalid coordinates, path traversal and cross-file references are rejected. Optional schemaVersion must equal integer 1.

Manifest row fields:

- id (opaque unique source ID), repo (opaque repository/group identifier), language (python/javascript/typescript/java/go), split (repair/replication/legacy/development/synthetic).
- path (canonical relative POSIX path under the supplied source root), sha256 (original source bytes), length (Unicode codepoint count including BOM, CR and LF).
- base and final (parsed/partial/unsupported/unavailable/rejected). No eligible prediction rows allowed when parsing was unsupported/unavailable/rejected; noneligible text observations may remain for coverage. References remain in total expected population. If no reference row exists for a file, zeroEligibleReason is required to distinguish a reviewed empty census from a missing row set.

Reference and prediction fields:

- id, file (manifest ID), start/end, anchorStart/anchorEnd: zero-based, end-exclusive Unicode codepoint offsets into the **original UTF-8 decoded source**, no Unicode normalization or newline conversion.
- locationKind is span by default. Predictions may use point when the scanner supplies only actual location: start=end. Their independent canonical point, anchorStart=anchorEnd, may differ from the actual point, or both anchor fields may be null when absent. The raw point may also be null/null when coordinate conversion fails; it earns no strict credit. This is not a fabricated extent. Reference rows always require nonempty spans with canonical anchor within actual span.
- operation, provider, family, role, evidenceTier, reachability, purpose, context, parameters (object of public facts or explicit unknown), consumer, inclusion (eligible/unknown/excluded/disputed), reason. Unknown, unavailable, disputed and excluded remain distinct. Case-sensitive symbolic identifiers; exact family/provider/evidence tier matching. See executable enums in the scorer. Noneligible inclusion requires a nonempty reason.
- Optional sha256, repo, language and phase are checked against the manifest and prediction phase where supplied. Reference rows do not carry a phase.
- Evidence tiers include bound-static, source-only, declaration and explicit unknown. These are not treated as interchangeable. Name-only/text rows cannot be eligible. A declaration file (.d.ts/.d.cts/.d.mts or manifest role declaration) cannot assert bound execution. Eligible references require known operation/provider/family/tier. Incomplete bound predictions may remain eligible but cannot match unknown required attributes, and are counted as unmatched conservative FP plus flagged unknown definite claims. Explicit unknown predictions are abstentions.
- Optional recommendation object has status (definite/conditional/none/unknown), warranted (reference), and runtimeAssumptionDisclosed (prediction; defaults false). Recommendation controls do not certify advice if source truth is absent.

Run the scorer with original source bytes to detect stale digest/length and path boundaries. Without source root, only declared bounds, manifest digests and optional repeated row digests can be validated; report sourceVerified is false. No source bytes are copied into score output. When raw.coordinateSystem is one-based-utf16 and a source root is verified, raw display/anchor points are independently recomputed; invented offsets and suppression of valid points are rejected.

## Replay

```sh
python3 -I -B scripts/benchmark-v3-score.py score \
  --manifest /path/to/files.jsonl --labels /path/to/labels.jsonl \
  --predictions /path/to/base-predictions.jsonl --phase base \
  --source-root /path/to/verified-handoff --out /tmp/v3-base.json
python3 -I -B scripts/benchmark-v3-score.py compare \
  --manifest /path/to/files.jsonl --labels /path/to/labels.jsonl \
  --base-predictions /path/to/base-predictions.jsonl \
  --final-predictions /path/to/final-predictions.jsonl \
  --source-root /path/to/verified-handoff --out /tmp/v3-compare.json
python3 -I -B scripts/test-benchmark-v3-score.py
```

Remove source-root only for a sealed-row arithmetic replay. CLI writes sorted compact JSON and exits 2 on invalid inputs. Input byte digests and order-invariant canonical row digests accompany outputs; score rows are deterministic for permutations of each input.

## Endpoints and denominators

- **Primary strict**: an eligible same-file prediction with exact actual site, operation/provider/family/tier. A span prediction must match both endpoints; a point must match the operation start. A point at canonical callee start alone does not earn strict credit.
- **Canonical**: exact anchor span or reported anchor point matching reference anchor start, and the same required attributes. No tolerance windows or normalization; absent anchor cannot match. This is a parallel endpoint, not a superset of strict.
- **Semantic**: deterministic one-to-one canonical-location match without the strict attribute gate. Ambiguous same-anchor associations are disclosed in semanticAmbiguities; opaque ID tie-breaking does not optimize against attribute truth. Known reference fields have separate denominators and both matched-only and total-known-population rates. A missed location cannot earn semantic attribute credit. Parameters compare known explicit top-level reference fields only; nested objects are exact values. Purpose/consumer/role are not strict dimensions.
- **Coverage**: conservative strict includes all expected eligible references, even on unavailable files. Parsed-population result is explicitly separate. Unknown/disputed/excluded references and prediction abstentions are not TP or silently counted as eligible. Exclusions are not known negatives. knownNegatives is null unless explicit source-labeled negativeControl true annotations exist; these require inclusion excluded. The report preserves every eligible matched/unmatched endpoint and separately lists excluded IDs; original ledgers remain required to retain noneligible raw facts.
- **Recommendation**: source labels explicitly permit or deny advice; conditional advice requires disclosed runtime assumption, and unsupported definite advice is flagged. Every prediction recommendation is checked, including noneligible text claims; wrong required attributes cannot warrant advice. Unknown reference advice is unverified, never positive credit.

One-to-one assignment is maximum-cardinality, sorted by candidate count and opaque IDs with deterministic augmentation. Matching is independent of detector order. Duplicate predictions remain unmatched false positives; strict counterpart reuse is impossible. Per-repo/language/family/role/split tables include precision/recall/F1, all undefined rates null. Macro rates are unweighted across defined group rates; groups with no defined rate are not treated as zero. Leave-one-repository-out uses the strict population. Waterfall retains strict-only and anchor-only pairs and unmatched causes; these are diagnostics, not causal proof. Comparison requires identical canonical reference and manifest digests. It reports lost and recovered correct label IDs, error delta, per-file admission transitions (coverageChanged/fileAdmissionChanged), separately claimCoverageChanged, and change in misleading definite advice. It cannot by itself prove why a scanner changed or that a label census is complete.

A zero-eligible source with an explicit reason is allowed. No cohort or missing reference census may masquerade as a perfect score. Synthetic tests are not real-source accuracy or independent human review.
