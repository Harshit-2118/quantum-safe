# Advanced inventory and native CBOM (opt-in v1)

This is an offline, source-only inventory. It does not replace the normal scanner, modify the existing report schemas, grant readiness credit, verify an implementation, or establish deployed protection. The native schema is not a CycloneDX conformance claim. All identifiers are document-local sequential references derived from sorted component keys, never from key bytes, account identifiers, hostnames, credentials or source literals.

## CLI

Supply an absolute directory and explicit manifest of approved source files. The manifest has `{"version":1,"files":[{"path":"src/app.py","sha256":"<64 lowercase hex digits>"}]}`. Files are read-only, bounded, digest-checked, no-follow on supported systems, with reserved/unsafe names rejected before admission. No package installers, network, target code execution, build plugins or live services. Output must be a fresh absolute filename outside both scanner and input root.

~~~sh
python -I -S -B scripts/advanced-inventory.py scan --manifest /approved/manifest.json --data-root /approved/source --output /external/local.json --local
python -I -S -B scripts/advanced-inventory.py scan --manifest /approved/manifest.json --data-root /approved/source --output /external/cbom.json --cbom
python -I -S -B scripts/advanced-inventory.py export /external/local.json --output /external/restricted-cbom.json
python -I -S -B scripts/advanced-inventory.py compare /external/before.json /external/after.json --output /external/comparison.json
python -I -S -B scripts/advanced-inventory.py validate /external/cbom.json --output /external/validation.json
python -I -S -B scripts/advanced-inventory.py explain /external/cbom.json --output /external/explanation.json
~~~

Requires CPython and native Node loader with the actual installed TypeScript parser for JavaScript/TypeScript. Java source-only adapter optional. Go and unsupported inputs remain incomplete; no fake native support. Exit 0 complete admitted analysis, 2 partial, 1 invalid/unusable. Complete means bounded source lanes returned complete, not total provider coverage or a negative security finding. Unknown operations, policy and missing runtime are explicit.

## Report and comparison

`schemas/advanced-inventory-v1.schema.json` and `schemas/advanced-cbom-v1.schema.json` close the shape. `scripts/xxl/inventory_model.py` and typed `src/lib/advanced-inventory.ts` additionally validate relationship closure, unique IDs, source membership, evidence, version and lineage cycles. Local reports contain only ordinal and UTF16 source coordinates, not literal text, names or private paths. Restricted reports remove coordinates and explicit service ordinals, retain document-local opaque relationships and closed aggregate vocabulary. A reference, configuration or unknown record links with **records** / **references**, not a source invocation; bound and conditional calls remain distinct and not a deployed operation. No negotiation edge is accepted from source-only input. Key identity only follows an explicit admitted source handle; two identical descriptions are not merged merely due to family. Certificate subject key and signature family are separate.

The comparison is a count-bin comparison by language, operation, family/parameter, provider, context, evidence and supported policy values. Direction is withheld on incomparable coverage, and scope identity is unverified: the operator must confirm comparable project scope. It cannot infer a site's identity across independent documents, a security improvement, runtime configuration selection, or a deployed migration. Review is pending; no automatic approval transfer.

## Verify

`python -I -S -B scripts/xxl/test_inventory_model.py` exercises the actual model on synthetic graph examples. `python -I -S -B scripts/xxl/test_advanced_cli.py` exercises native source scan, local/restricted export, comparison, typed consumer and actual Ajv schema plus malformed and unavailable boundaries. Tests create only inert temporary source. The supplied parser kit is not a complete npm install.

## Additional source evidence

The opt-in scanner now combines actual native parser-backed classical/PQ, TLS
source policy, explicit `.qs-protocol.json` declaration records, Python key/KMS
and Java keystore observations. Unknown providers and absent runtime stay
unverified. Configured group order, certificate metadata and bounded classical
details are closed fields; synthetic negotiation evidence is not promoted to
deployment. Only exact proved source output sites get creates/produces-handle
edges. Metadata reads/reference selection do not imply access to key material.
The graph comparison also returns aggregate key/certificate/protocol/config/
relationship metadata changes at identical operation counts. It does not
match individual component IDs across documents.

The local inventory carries a digest of the whole admitted source-file digest
roster for review invalidation (not a hash of individual credentials, tokens,
key bytes, names, or endpoints); restricted output sets it to null. Record
matching requires an exact local admitted document identity. The reviewed
disposition is inventory-only, not authorization or human release approval.

`review-plan --local` lists source-only operations to review; `review-check`
consumes explicit owner/disposition records and an explicit date, and never
transfers acknowledgements across changed documents, ambiguous records or
metadata-only matches. The default export is restricted.

`scripts/build-advanced-inventory-viewer.mjs /external/viewer.html` builds an
offline static CBOM/inventory viewer. It validates the closed schema and typed
graph, restricts downloadable CBOMs, and includes keyboard-facing controls and
a bounded zoom control. Native build/DOM adapter tests are not actual browser
acceptance. All network connections are prohibited by the page policy.
