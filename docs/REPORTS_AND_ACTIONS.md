# Report contracts, action records and restricted exports

The CLI emits inventory schema 1.13. Committed Draft-07 contracts live in
`schemas/`, with synthetic positive fixtures and negative cases in
`tests/fixtures/contracts/`. The six contracts cover inventory, reviews, operator action records, restricted
redacted reports, Python snapshots and reference staging reports. Collector extension
objects remain extensible; validation does not establish that supplied facts
are true. Older inventory versions are not silently upgraded.

~~~sh
npm run scan -- /path/to/project --format json --output inventory.json --export-actions actions.json
npm run validate:report -- inventory inventory.json
npm run validate:report -- actions actions.json
npm run test:acceptance
~~~

Exports are validated before writing. Validation also checks finding/action
links, evidence hashes, occurrence totals and duplicate IDs in inventories.
The standalone validator exits 0 for a valid contract and 2 for invalid input.
It does not perform probes, attest runtime truth, or authorize a deployment.
Keep raw reports and templates within the application's access boundary.

## Operator workflow

Every source finding has a stable `qsa1` action derived from its `qs1` finding
identity. The default is `inventory-observation` or `review-required`.
Fill in an exported record's `requestedState`, `owner`, `reason`, `updatedBy`
and ISO timestamp `updatedAt`, then apply it with `--actions actions.json`.
Use a new filename for each `--export-actions`; existing files are protected.
Records are scoped to the canonical local project identity, matching reviews.

`migration-planned` and `change-implemented` require an assigned owner and a
complete plan: supported versions, prerequisites, proposed change, compatibility
tests, rollback, verification commands, sensitivity and retention assumptions.
`blocked` requires an explicit prerequisite in a plan. These are operator
declarations, not runtime verification. Default guidance uses unknowns and
`needs-operator-input`; placeholder guidance is not an accepted migration plan.

Changed evidence makes a saved declaration stale. Its previous contents remain
visible for review but no longer affect the current state. Unmatched records
are retained separately. Re-export preserves history; deliberately update the
record's evidence hash only after renewed review. A current explicit
`inventory-observation` can suppress a source severity gate, as can an existing
current dismissed review; planned, implemented and blocked states do not suppress
the gate. Stale records never suppress a finding.

An action file cannot request `verified-for-stated-scope`. The CLI reserves it
for an explicitly requested TLS probe that validates the certificate and
negotiates X25519MLKEM768. Its scope is one endpoint/time and hybrid key agreement.
It establishes neither PQ certificate authentication nor other application hops,
and it does not mean the scanner migrated the endpoint. The separate reference
staging command retains its before/after/rollback evidence format.

## Restricted sharing

~~~sh
npm run scan -- /path/to/project --format json --redact --output restricted.json
npm run validate:report -- redacted restricted.json
~~~

This creates a separate `quantumsafe-redacted` 1.0 format using an allowlist,
not string replacement. It retains bundled algorithm/category/severity labels,
counts, assessment/review/action enums, aggregate coverage and TLS outcome enums.
It removes source and paths, stable IDs and hashes, Git/project identity,
endpoints and addresses, timestamps, actors, reasons, plans, commands, raw TLS
logs, runtime identity, package values and dependency declarations. Findings have
report-local ordinals. Unknown fields are omitted by construction. Counts and
algorithm combinations can still identify a project: this minimizes data and
does not guarantee anonymity. Review the result before sharing.

`--redact` requires JSON and rejects simultaneous review/action/runtime template
exports. It does not change severity or incomplete-scan exit codes. A restricted
report cannot be imported as a review/action store. Raw text reports and browser
exports are outside this restricted CLI format. Keep them private unless reviewed.

## Independent reproduction gate

A different operator must follow `INSTALLATION.md` from a clean checkout on
Windows and Linux, run a small owned project scan and the commands above, and
record commit, platform, Node/npm/Python/OpenSSL versions, commands, exit codes,
schema results and any deviations. Include a source threshold exit 1 and an
invalid/missing input exit 2. Share only synthetic or reviewed restricted output.
Record who reproduced it and when in the acceptance ledger. CI and the original
implementer's testing do not satisfy this independent operator gate.


## Web scan coverage 1.0 (separate from CLI inventory)

The web POST result includes `coverage` conforming to
[the web coverage 1.0 schema](../schemas/web-scan-coverage-1.0.schema.json).
Completeness describes only the reported mode, not detection accuracy or protection.
Pastes use regex only; two or more multipart text values are rejected instead
of scanning only the first. Browser and CLI line limits count 2,000 UTF-16
units of logical content: LF and CRLF terminators do not count, and a bare
CR remains content. Multipart parsing may normalize text newlines without
changing that per-line limit. Uploaded syntax is bounded and a parser fallback or skipped
input makes the request partial. A fully omitted or unread input is not counted as
scanned. A null per-input omitted-line count means unknown; the aggregate is a
known lower bound. Reasons are fixed codes and coverage records do not contain
source text or file names. Existing raw findings are not redacted.

The scan's existing findings and summary fields are retained. Web clients must
allow `readiness: null` and render a score only for coverage version 1.0 with
status complete. If historical JSON has no coverage or an unrecognized version,
treat that coverage as unknown, do not infer it from finding counts or a saved
score, and rescan to obtain a current coverage record. JSON export carries
coverage and an explicit coverageStatus (including unknown for historical data).
CSV now has a record type and a coverage data row even when there are no findings;
finding rows repeat scope for row-based consumers. PDF (browser print) includes
the same visible coverage notice. SARIF 2.1.0 and CycloneDX 1.6 preserve their
standard versions and use custom coverage metadata; partial or unknown coverage
omits grade/score fields. SARIF marks an incomplete/unknown invocation as
unsuccessful; individual results remain present, although some importers may omit them.
Consumers of raw exports should still review privacy.

## Development TLS evidence 2.0

Inventory 1.13 and staging 1.0 remain enclosing archive formats. New TLS
records declare nested evidence 2.0. The probe uses bounded OpenSSL brief
diagnostics from the diagnostic stream; peer application output is not
evidence. An observed handshake signature scheme is distinct from a leaf
public key, the leaf certificate's issuer signature, or a presented chain.
Older brief output may identify a signature family but not an exact scheme.
The default probe does not collect certificates; these certificate-specific
fields stay unknown with fixed reasons. A separately supplied structured
metadata source is caller-asserted same-connection evidence, not independently
authenticated by the report validator, and cannot confer verification.

Current actions require a clean, unambiguous certificate and hostname
verification result for the canonical invocation target and negotiated hybrid
group. Capability-query errors and a readable list missing the local group
do not establish endpoint rejection. A custom CA file is reported as supplied,
not as proof that it was the exclusive trust anchor. Recorded key agreement
does not establish post-quantum certificate authentication or downstream
protection. Validation checks internal consistency, not external attestation.

Legacy reports remain readable. The old certificate signature field is
archival and ambiguous; it is not upgraded to trustworthy leaf evidence.
The validator warns about older records. Restricted projections label legacy
evidence and do not carry its verified flag forward. Redaction excludes raw
diagnostics, hostname, peer names, addresses, and certificate details.

## Web and CLI scan grammar

Both paths retain the 2,000 UTF-16-unit logical line limit and original
coordinates. Files with omitted lines or internal separators interpreted
differently by a syntax parser fall back to regex-only for that file and
remain visibly incomplete. Derived source metadata omits skipped long lines.
The browser exposes the coverage reason, allows cancelling the active
request, and never reuses stale findings after edits or export from a
superseded result. An inconsistent score or coverage record is not graded.

## Opt-in development identity

`development-candidate-identity.ts` is a standalone development
prototype, not called by the shipped inventory or frozen reporter. It
separates source-scoped observation identity (including operation and
statically resolved provider) from a material-evidence fingerprint. Exact
repeats are counted; conflicting variants remain visible. Old candidate
IDs can be linked as references only; splits, ambiguity, or changed material
evidence require renewed review and never transfer an approval. Current CLI
finding IDs and frozen evaluator/queue matching are unchanged. Keep the
189 historical reviews and the 192 development candidates separate.

Static TLS is a separate optional report section. See [Application TLS inventory](APPLICATION_TLS_INVENTORY.md) for coverage and disclosure.
