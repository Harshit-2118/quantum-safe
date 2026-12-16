# Label validation and reconciliation

`npm run evaluation:reconcile -- --input submission.json --output reconciliation.json`
reads JSON only. It does not fetch or read project source, scan repositories, amend
labels, mark independent review complete or issue accuracy metrics. The existing
freeze and reviewer handoff remain unchanged. Actual holdout review is pending.

The input contract is exported as `Submission` in `scripts/reconcile-labels.ts`:

- `freezeId`, `kind` (synthetic/holdout) and pinned `repositories`.
- `files`: repository, relative path, sourceSha256, byte length, inScope, reviewed
  and exclusionReason. Excluded files require a reason. Reviewed is a supplied
  declaration; it is not verified from source by this tool.
- `labels`: the existing reporter label fields, including UTF-8 byte start/end.
- `candidates`: unique id plus repository/path/sourceSha256/start/end. Preserve
  reference and unknown candidates, not only expected positives.
- `mappings`: candidateId, labelId, reviewer and rationale. Multiple rule candidates
  may map to one operation, but each candidate has at most one mapping. The source
  file/hash must match and identifying spans must overlap. This is a structural
  guard; a human must still adjudicate whether the mapping is correct.
- `disagreements`: id, labelId, open/resolved status, firstDecision, secondDecision,
  resolution and adjudicator. Resolved entries require both resolution and
  adjudicator. Preserve separate decisions; do not erase earlier disagreements.
- `fileListSha256`, `blindLabelsSha256`, `candidateArtifactSha256`: SHA-256 of each
  respective array serialized using the exported `canonical` function. Preserve
  array order. These bind the supplied snapshots; a caller can recompute hashes,
  so retain the original blind-label artifact and independently recorded timestamp
  or signed evidence outside this submission. They do not prove blindness by themselves.

Changed identities/hashes, duplicate records, invalid paths or byte bounds,
inconsistent source hashes, excluded-file labels, unknown families, overlapping
operation labels and mappings to missing/cross-file/non-overlapping spans fail.
Malformed inputs exit nonzero. Missing mappings, unreviewed files or open disputes
produce `reconciliation-pending`. A valid pending reconciliation exits zero and
lists blockers; callers must inspect status, not equate process success with completion.

Labels without candidates remain listed as possible misses, including unsupported
operations. Files without labels are visible; a reviewed file can legitimately
have no in-scope crypto. No automatically generated label is added to fill a gap.
`structurally-reconciled` means the supplied records join without structural
blockers, not that source coverage, reviewer independence or semantic decisions
have been independently established. Metrics remain null in all cases.

CSV handoff templates are human worksheets. Convert them explicitly to this JSON
contract; this version does not silently parse or guess CSV fields. Never edit the
committed blank handoff templates or original blind labels to force a match. Keep
versioned amendments and adjudication evidence separately, then assemble the
existing frozen reporter input after independent approval. This utility does not
change the frozen reporter or automatically authorize holdout access.

Tests use invented repositories, source identities and spans. They cover stale
hashes, spans, exclusions, overlaps, duplicate mappings, missing records, disputed
decisions and preservation of pending review. No holdout source is used.
