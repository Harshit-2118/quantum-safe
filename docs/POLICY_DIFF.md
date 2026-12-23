# Compare the policy facts in two saved scans

`compare-reports.ts` still emits the existing v1 comparison by default. To opt
into the detailed v2 response, supply two existing local reports of the same
format:

```sh
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts before.json after.json --policy-diff --text
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts before.json after.json --policy-diff --output policy.json
```

No scans, source reads, prompts or network requests occur during comparison.
A successful exit means a validated comparison, not an improvement. Exit 2
means the command refused its input or could not write a complete new result.
Output files use a local path with exclusive creation semantics and cannot replace
an existing file. Mixed inventory and restricted formats are refused. Standard
output still works without a terminal. Private lookup remains terminal-only
and is a separate operation.

## How to read a result

| State | What it means |
| --- | --- |
| Observed distribution changed | Comparable covered bins have different populations; the total number of findings may stay the same. |
| Comparable distribution unchanged | The scoped aggregate is unchanged. Individual callers can still have swapped settings. |
| Coverage changed | The snapshots differ in available evidence; directional policy deltas are withheld. |
| Insufficient evidence | The scope or validated facts do not establish a comparable result. No directional change is asserted. |

Each distribution unit is one closed setting observation for an eligible
provider, operation, and context, not one unique finding, folder or algorithm.
One site can contribute several settings. For example, in the native Python
worker-to-projector replay of the synthetic API-client fixture, disabled
trust-chain observations fell from one to zero, enabled rose from one to two,
and the unknown count stayed at one when the declared setting changed. The
inventory count alone cannot describe that difference. The histogram reports
population changes, not an alignment of individual callers.

- **Source TLS:** static language scopes are independent of ordinary inventory.
  Keep named provider/configuration observations, caller-attributed observations,
  unknown and conditional evidence separate. A context or an Agent neither
  opens a connection nor demonstrates negotiation or certificate validation.
- **Inventory:** PyJWT signature and claim flags stay separate. Supported KDF
  parameters only come from existing effective projections, with their units
  and purpose; a named scrypt literal is not a known effective cost if aliases
  could conflict. The comparison reads only supported AES and PyNaCl provenance
  categories. Literal-to-unknown is loss of evidence, not remediation.
- **Identity:** if present, detailed site evidence is anonymous and requires
  eligible source-bound continuity. No ordinal, pseudonymous path, basename or
  position alone proves a match. Uncertain rename, coverage loss, incompatible
  scope and ambiguous duplicate observations cannot confirm site changes.
- **Restricted:** only the existing allowed aggregate inventory is returned.
  No policy rows can be reconstructed from absent values. This also means that
  equal counts between two restricted reports do not establish equal policies.

Keep raw inventory files private. The detailed output never copies source,
path names, tokens, private URLs, review text or decisions. Small aggregates
may still reveal operational context. No change in a chart confirms resolution,
readiness, successful deployment or runtime security.

## Two-minute inert demo

From the reconstructed checkout with the scanner's dependencies already installed:

```sh
python -I -S -B scripts/demo-policy-diff.py --output-dir ../policy-demo
```

The harness creates and scans a temporary JWT/HTTP client fixture with Unicode
and spaces in the path. It edits one explicit JWT setting, scans again, and then
adds a source file that cannot be parsed. It only writes the sanitized
`detailed.json`, `incomplete.json` and `restricted.json` comparisons to the
specified destination. The underlying private reports stay temporary. The
first report demonstrates a policy change without a count change. The second
cannot claim a disappearance when coverage is incomplete. The third has no
policy rows. The source files are never imported or executed. Delete the
output directory to undo the demo. No upload is required; an optional web viewer
was not added, so local CLI remains the only new consumer.

## Verification, compatibility and rollback

Use a disposable LF tree at `749c68003d97f42256fb91e54ab37416243e8936`, apply the
supplied `implementation-base.patch` once, verify its 206 target hashes, then
check and apply `policy.delta.patch` with `git apply --whitespace=error`.
Never stack older deltas. Use fresh output paths outside scanned trees:

```sh
python -I -S -B scripts/run-release-gates.py --fast
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ../policy-strict.json
python -I -S -B scripts/run-development-evidence.py --output-dir ../policy-registry --baseline-patch ../input/implementation-base.patch --baseline-manifest ../input/implementation-base.json --delta-patch ../result/policy.delta.patch --delivery-manifest ../result/manifest.json
node node_modules/tsx/dist/cli.mjs scripts/benchmark-policy-diff.ts
# From the pristine baseline root:
node node_modules/tsx/dist/cli.mjs ../candidate/scripts/benchmark-policy-diff.ts --baseline-v1
```

The strict installed gate requires TypeScript, tsx, Ajv and Next, plus lint,
typecheck and webpack when requested. A required missing runtime returns a skip
signal; its results cannot be borrowed from a prior run or a compatibility
adapter. Report any unmeasured families separately. The pure comparison
benchmark separates bounded lexical decoding, v1/v2 core computation, JSON
serialization and text; it does not time Ajv or scans. Host noise is not a
speedup. For rollback, reverse only `policy.delta.patch` in the disposable copy
(after `git apply --reverse --check --whitespace=error`), then reverify the
206 baseline hashes.

**Development decision:** CLI first; no viewer, migration action, analyzer
rule expansion or release metadata change. Human review remains pending.
