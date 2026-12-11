# Frozen evaluation protocol v1

This protocol covers source discovery and review routing for Python and JS/TS.
It does not establish runtime protection, successful encryption or application PQ
readiness. Independent review is pending and the reserved holdout remains unopened.

## Freeze and opening gate

`evaluation/freeze.json` pins an existing detector commit, every tracked detector
file under src/lib and schemas, CLI, package manifest and dependency lockfile using
SHA-256 over Git bytes. It also pins this protocol, reporter implementation and the
holdout metadata. Configuration fixes optional Python syntax analysis on, source
only, no target execution, and the recorded CLI exclusions. The detector must be
run from a clean checkout of that commit with the pinned lockfile and explicit
runtime versions recorded. Python and Node runtime versions are run evidence, not
inferred from the machine preparing a freeze. Unsupported operations remain in
scope. No dependency, network or TLS claims are evaluated here.

`npm run evaluation:freeze -- --check` verifies hashes without reading repository
holdout source. Recreate a freeze only as an explicitly new experiment. Before
opening, a different developer must accept the scope and label the pinned source
without seeing scan output. Freeze the exact file list and exclusions, licenses,
runtime/container identities and report artifact hashes in that experiment's run
record. The reservation contains 20 Python and 20 JS/TS projects. Repository counts are
reserved, not evaluated: full Q2 operation/negative quotas, family coverage and
independent labels remain pending. Shared owners/dependencies may correlate results;
repository count alone does not establish independent implementations.

## Labels and candidates

The JSON input to the reporter contains `kind` (synthetic or holdout), `freezeId`,
`detectorCommit`, `configurationSha256`, `run` (Node/Python versions, cleanCheckout,
artifactSha256), `repositories` (repository/commit), `coverage` (complete and
fileListSha256), `review` (status, independent, reviewer, evidence, labelsBeforeResults),
`labels` and `candidates`. All fields are validated; unknown candidate references,
duplicate IDs, changed hashes, missing spans and mismatched source revisions fail.

Labels have id, repository, path, sourceSha256, start/end UTF-8 byte offsets
(half-open), language (Python/JavaScript/TypeScript), family, kind (operation or
reference), expectedAction (replace/review/inventory/unknown), purpose and rationale.
Family identifiers must come from the freeze configuration
`canonicalFamilies` list. Unsupported families remain in scope under the fixed
other-symmetric/other-asymmetric/other-hash/unknown buckets; do not invent aliases
after seeing results. Each construction is one operation, regardless of overlapping rules. Include every
in-scope operation, negative context, and every emitted candidate. Do not label
comments/imports/diagnostics as operations. Invalid-input calls are attempts, not
proof of valid parameters. Distinguish fingerprints, signatures, key establishment,
test fixtures and unknown purpose. Labels are authored before results; mapping
candidate IDs to frozen label IDs occurs afterward without silently changing labels.
This tooling does not automate span adjudication or prove labeling completeness.

Candidates have unique id, labelId, family, resolution (resolved/unknown/unsupported)
and action (replace/review/inventory/unknown). Labels partition source operations;
do not create several labels for overlapping rules at one construction. A labelId
groups overlapping predictions once. Different same-line operations require
different spans. Overlapping operation spans are rejected to prevent double credit.

## Metrics and unknowns

An operation label is TP if at least one grouped candidate resolves the correct
family. A missed or unresolved/unsupported operation is FN. Every emitted reference
group is FP; an operation group with no correctly resolved family is also FP if it
was emitted. This conservative gate penalizes unresolved emitted claims while
retaining them in recall. Additional wrong-family claims in an otherwise correct
group are counted separately as family disagreements; they must be reviewed.

Precision = TP/(TP+FP), recall = TP/(TP+FN). Empty denominators yield null, not 100%.
Wilson 95% intervals, TP/FP/FN, unknown candidates, family disagreements and sample
counts are reported overall, per language and per family. JS and TS remain separate
breakdowns. Advice is separate: mismatched known actions, unknown actions, false
review warnings and false replacement recommendations are counted per label group.
Unknown expected actions remain unadjudicated and are not scored as false advice.
Wilson intervals describe labeled spans, not repository-cluster or population
uncertainty. No action metric certifies runtime safety or PQ migration correctness.

Pending review or incomplete coverage keeps precision/recall/advice metrics null.
Counts remain diagnostic. Synthetic completed fixtures may produce synthetic-only
metrics. Holdout metrics require declared completed independent review, reviewer
and evidence, labels-before-results attestation, complete coverage, clean checkout
and matching pinned commits. These are operator-supplied attestations, not proof
of reviewer independence or full coverage; the output says so. No 95% pass/fail
certification or aggregate readiness score is generated. Independent review of
the experiment is still required, including sample sizes and weakest-family results.

## Reproduction and contamination

Run `npm run evaluation:report -- --input run.json --output results.json`.
The reporter reads JSON only; it never fetches or scans source. Synthetic tests
use invented spans/repos, never holdout contents. Preserve original labels, output,
manifest, detector and lockfile identities, exclusions and disagreements. Any
holdout result used to tune a fix contaminates that repository: move it to
development, preserve the first result and reserve a fresh holdout before the next
untouched claim. Do not modify the reservation to pretend prior access did not occur.
