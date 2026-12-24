# Accuracy closure: explicit declarations and scoped verification

This release candidate remains an offline static source inventory. Independent human
review is pending. Do not treat a configured minimum TLS version, algorithm name,
provider package, key reference, source call, or successful test as deployed
protection. No live endpoint is contacted.

## Ordered configuration declarations (opt-in)

The original advanced inventory commands and JSON report defaults remain unchanged.
The new `config` command consumes an explicit digest-checked v1 file manifest
containing **only inert supplied JSON, TOML or YAML configuration files**. It never
reads the host environment, follows includes, loads project plugins, resolves
external references, or opens a secret/key named in a declaration. YAML requires
the locally available PyYAML SafeLoader; anchors, tags, merges, duplicate keys,
multiple documents, ambiguous booleans and excessive nesting are rejected rather
than evaluated. Missing parser or scope is partial. Rejected higher-priority
input may obscure a lower-priority declaration.

Example synthetic manifest (compute the sha256 of each approved file first):

```json
{"version":1,"files":[{"path":"base.json","sha256":"<64 lowercase hex digits>"},{"path":"profile.toml","sha256":"<64 lowercase hex digits>"}]}
```

An explicit plan specifies services by ordinal and ordered layer provenance.
Scope paths are case-sensitive and never included in the restricted output.

```json
{"version":1,"services":[{"fields":["tls_minimum","verify_peer","key_reference"],"layers":[{"input":1,"scope":["app"],"precedence":"base"},{"input":2,"scope":["service","prod"],"precedence":"profile"}]}]}
```

```sh
python3 -I -B scripts/advanced-inventory.py config --manifest /absolute/manifest.json --data-root /absolute/inert-config --plan /absolute/plan.json --output /absolute/new-config-report.json
python3 -I -B scripts/advanced-inventory.py config-validate /absolute/new-config-report.json --output /absolute/new-validation.json
```

Precedence is base < profile < cli (all three are *declared layers*, not runtime
execution). Same-precedence conflicts withhold a value. Missing keys do not
invent defaults. Allowed fields: `tls_minimum`, `tls_maximum`, `verify_peer`,
`kdf_iterations`, `key_reference`. Explicit `{"env":"SYNTHETIC","default":"TLS1.2"}`
records a conditional default only, never actual environment resolution.
`{"secretRef":"SYNTHETIC"}` produces reference-only metadata, without the name or
value. Numeric/string types are not coerced. A conflicting TLS range stays unknown.
The closed v1 schema is `schemas/closure-config-v1.schema.json`; the Python typed
reader additionally verifies provenance ordinals and status consistency. Exit 0
means complete declaration coverage, 2 means partial, 1 malformed/unusable request.
This document is independent of the native CBOM; consumerBound is always false,
deploymentEvidence not-collected and humanReview pending. It cannot be used as
proof that a service actually consumes, selects, negotiates or enforces the policy.

## Bounded ordinary Python spill

With the existing `--python-syntax` option, the CLI still admits at most 128
files and 4 MiB for Python project analysis. Beyond that admission, the old
independent per-file context can now be processed in contiguous batches
(no more than 64 members, 2 MiB source, 4096 pattern findings). A single
oversize member keeps the legacy independent path. No cross-spill project
authority is inferred and project completeness remains partial. The TLS project
mode is unchanged. Native CLI paired tests compare complete local and restricted
reports after excluding generated timestamps only. The old entrypoint byte-oracle
is retained; a separately pinned v2 guard checks the authorized revision and
actual 130-file over-limit behavior.

## Scoped affected-test selector

`scripts/closure-affected.py` and its versioned map are a focused-development
selector, not a release gate. Use explicit disposable scanner roots only.
Snapshot includes approved supplied paths plus scanner-owned src/scripts/schemas/
docs/tests/xxl, exact package/tool fingerprints, runtime and explicit flags. Shared
source, unknown paths, changes to the map, deletion, compiler or environment
changes conservatively run all five mapped suites. Narrow isolated test/fixture
edits may select only their consumer. No final verification or private input is
cached. Stored receipts are checked for exact snapshot membership, suite exits and
named subtest states. The compare command detects changed full-run subtests missed
by the selected run; it does not attest authenticity or byte-identical raw output.

```sh
python3 -I -B scripts/closure-affected.py snapshot --root /absolute/scoped-tree --paths /absolute/admitted-paths.json > /absolute/before.json
# After an authorized isolated edit:
python3 -I -B scripts/closure-affected.py snapshot --root /absolute/scoped-tree --paths /absolute/admitted-paths.json > /absolute/after.json
python3 -I -B scripts/closure-affected.py select /absolute/before.json /absolute/after.json
# See --help for explicit full and focused comparison commands.
python3 -I -B scripts/test-closure-affected.py --checkout /absolute/scoped-tree --real
```

The sampled RSS tool observes only the scanner process's reachable descendants
at discrete intervals; it cannot establish exact aggregate peak or a hard memory
cap. Production full release gates always run uncached.

## Typed-only digest privacy correction

Independent late mixed-project testing exposed a pre-existing disclosure
mislabel: a legitimate source-bound SHA-384 or HMAC-SHA256/SHA512 inventory
finding could become generic AES API when the entire source scope was protected.
The closed projection now recognizes the canonical typed-only rules only when
a matching inventory-only source binding has a supported exact callee. It
does not disclose source text, private evidence traces, or new execution
claims. Unsupported/mismatched callees cannot retain these typed claims.
Browser projection uses the same limited canonical selection; no actual
browser runtime is claimed. Test `scripts/test-closure-private-digest.mjs`
preserves the first six failed controls and replays all eight distinct checks.
