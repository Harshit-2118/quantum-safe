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
