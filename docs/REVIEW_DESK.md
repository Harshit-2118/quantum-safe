# Review Desk — local PolicyDiff v2 viewer

Use only already generated PolicyDiff 2.0 JSON. No raw inventory, source packages, archives or private review records. The viewer runs offline with no server, account or persistence. It is a review aid, not migration or release approval.

## Build and open

Requires Node 22.15+ with native type stripping (Node 24 recommended). Run from the repository or use an absolute path to the build script. No dependency install is required for the viewer; scanner CLI generation separately requires the existing installed scanner stack.

```sh
node scripts/build-review-desk.mjs "/tmp/quantumsafe-review.html"
```

On Windows choose an unused destination path, such as `"$env:TEMP\quantumsafe review.html"`. Open the resulting HTML using your browser's file-open dialog. This is a single self-contained document; no server is started or needs shutdown. Do not place it on a public site. The build rejects existing output paths and unsupported source dependency syntax. Delete the generated HTML to remove the viewer. Revert the incremental patch to remove its source.

## Two-minute walkthrough

With the scanner installed, generate two inventory JSON reports via the existing scanner CLI workflow described in [REPORT_COMPARISON.md](REPORT_COMPARISON.md). Then run:

```sh
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts before.json after.json --policy-diff --output comparison.json
```

Open Review Desk and select the comparison or choose the labeled measured example. Notice the inventory count is one on both sides but JWT signature-check distribution differs. Select Python JWT, then changes only; disabled and enabled counts are separate population differences unless an explicit paired transition is available. Reset filters to see unavailable families. Try the synthetic coverage-loss and restricted examples: missing coverage blocks direction; restricted input omits details. Save the bounded summary with the explicit opt-in export action, and clear the session. Do not infer runtime enforcement, successful migration, certificate validity, or post-quantum readiness. Verify actual configured behavior manually in the appropriate test environment.

## Reproducible examples

`tests/review-desk/examples/jwt-measured.json` is byte-for-byte the supplied sanitized measured example. The six other examples are deterministic synthetic PolicyDiff contract cases, **not** measured scanner runs. Regenerate only the synthetic files and index/oracles:

```sh
node scripts/generate-review-desk-examples.mjs
```

The same-count caller-swap fixture has unchanged histograms and two explicit paired transitions; the aggregate TLS fixture has zero inventory observations but measured distribution rows. No fixture authorizes executing inspected source.

## Troubleshooting and boundaries

Choose a new filename for each build; unsupported Node versions need an existing compatible Node runtime. If an import fails, generate a detailed PolicyDiff v2 export instead of uploading raw reports, and check file size and UTF-8 encoding. Browser file-open permission may be managed by your organization. Clearing invalidates pending loads but does not guarantee secure memory erasure; exported summaries are ordinary files and should be handled accordingly. The document's hashed inline script/style CSP restricts network and external resources. No browser extensions or OS download/location policies are controlled by this tool.

## Verification commands

```sh
node --import ./scripts/review-desk-register.mjs scripts/test-review-desk-examples.mjs
node scripts/test-review-desk-build.mjs
node --import ./scripts/review-desk-register.mjs scripts/test-review-desk-examples.mjs --ajv
```

The first command exercises the shared reader and byte ingress, filter oracles, and bounded summary reader. The second reconstructs the self-contained page in a temporary directory, including a CRLF checkout control and a Unicode/spaced destination. These are native Node and static artifact checks, not a substituted browser interaction. The third additionally requires the project's installed Ajv version. Use the offline installed browser acceptance command from the release gate; absent browser/installed-stack checks remain unverified.

## Format and disclosure

| Input or output | Supported here? | Disclosure |
| --- | --- | --- |
| Existing CLI default comparison v1 (1.0) | No import; remains unchanged | Aggregate/site inventory accounting, comparison reason codes; no detailed policy rows |
| Detailed CLI PolicyDiff v2 (2.0) | Yes, after strict byte and shared object validation | Inventory counts and bounded scanner-controlled policy vocabulary, distributions, status, coverage, explicit paired transitions only |
| Detailed v2 from restricted input | Yes | Aggregate inventory and unavailable policy sections; no identifiers or details |
| Raw inventory, source, v1, review records, ZIP, or exported Review Desk summary | No | Rejected without rendering a partial report |
| Review Desk summary 1.0 (explicit export) | Output only; independently read back before download | Fixed format, inventory counts, closed reason codes, family/status/coverage, numbers of distribution and transition rows. Excludes settings, values, per-setting counts, files, paths, identifiers, timestamps and UI state |
| Local UI state | In memory only | Filters, loading/error status, current example label, expanded sections and pagination; no report-dependent persistent metadata |

Object validation is shared with the CLI, but byte admission is intentionally tighter. The standalone viewer requires strict UTF-8 JSON, unique decoded keys, no BOM, bounded depth (12), decoded string length (1,024), properties per object (16), array length (24,576), total JSON values (350,000), and input size (8 MiB). Numeric tokens must be exact representable integers (no fractional values rounded into integers). The shared wire contract separately enforces per-family distinct rows (16,384), combined distribution/transition rows (24,576), and policy count (3,000); inventory counts must be safe integers and reconcile. A CLI-valid object may be rejected by this intentionally bounded viewer byte envelope. Failed input cannot reveal the uploaded filename, raw error or any report content. The offline preview build normalizes LF and hashes the script/style for CSP; actual Windows and installed interactive browser verification remain pending in this run.
