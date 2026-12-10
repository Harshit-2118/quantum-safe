# Crypto API coverage and review packet

December 10, 2026. This is a bounded Q3 scanner increment, not completion of the
independent Q2/Q4 quality gates in [SCANNER_QUALITY.md](SCANNER_QUALITY.md).

## Supported source evidence

| Language/provider | Added operations | Limits |
|---|---|---|
| Python `cryptography` | RSA/EC/Ed25519/X25519 key generation; AESGCM and ChaCha20Poly1305 construction and `generate_key` | Exact modeled provider paths, existing bounded aliases/flow; no general instance encrypt/sign method or key-object analysis |
| Node `crypto` | `generateKeyPair`/`generateKeyPairSync`; AES-GCM and ChaCha20-Poly1305 `createCipheriv`/`createDecipheriv`; `sign`/`verify`/`createSign`/`createVerify` | Existing bounded bindings, helpers and CLI relative ESM graph; signature key type remains unresolved; arbitrary providers/ciphers not modeled |

Analyzers are `python-crypto-api-9` and `typescript-crypto-api-5`. The catalog now
contains 133 entries: 127 pattern rules and six semantic-only rules. Semantic-only
rules never match names in comments, documentation or arbitrary string literals.

Report schema 1.13 gains optional `dataFlow.operation`, `algorithmStatus`,
`keySizeStatus` and `keySizeBits`. RSA sizes are recorded only from direct literal
configuration (Python positional/keyword size or Node direct options literal).
Propagated numeric values, spread options and runtime defaults remain unverified.
Literal configuration is not proof the call succeeded or the generated key has
that size. A family classification is not parameter validation.

Key generation for classical asymmetric families requires review of purpose and
consumers. AEAD configuration and generic signature APIs are inventory-only and
earn no protection credit. A digest supplied to `createSign` does not establish
RSA, EC or another signing key family. An unmodeled key type, including a literal
PQC name, earns no PQ protection credit. Tests and benchmarks are not automatically
production vulnerabilities; review their purpose before proposing any migration.
Existing literal-pattern findings outside resolved calls still require triage.

## Reproduction and observed result

```sh
npm run test:api
npm run evaluate:api -- --check --output api-coverage.json
```

Set `QS_TEST_PYTHON` to a Python 3 interpreter when `python` is unavailable.
No target source is executed. The runner verifies source and license Git blobs.
The [manifest](../tests/api-sources/manifest.json) pins three files from mitmproxy,
node-jsonwebtoken and Node.js. Their original notices are retained beside them.

At the pre-change baseline `e9a9927`, zero of 14 selected sites had the expected
bound API/operation evidence. The current detector resolves all 14, with matching
proposed review routing and key-size metadata. This measures added semantic API
evidence, not all prior keyword discovery. See the preserved
[baseline](../tests/api-sources/baseline.json) and
[current run](../tests/api-sources/current.json). The new regression suite includes
15 Node and 10 Python positive cases plus mutation, shadowing, ambiguous sizes,
comment handling, scoring, schema and CLI checks. Python AEAD coverage currently
has synthetic tests; the pinned Python source sample covers RSA only.

The labels were proposed by the implementing agent. Precision, independent
accuracy and false migration recommendations remain null. Additional unreviewed
findings are retained in the report; they are not automatically false positives.
The small development corpus is not an untouched holdout.

## Independent review handoff

Status: **pending**. Another developer must review the source before accepting
the proposed labels. Use the [record template](../tests/api-sources/REVIEW_TEMPLATE.md)
and submit the completed record with source spans and disagreements. Re-running
CI, or review by the implementing agent, does not fulfill this requirement.

Review every operation candidate in these files, including non-selected emitted
findings and missed operations. Separately label references, invalid calls,
test/benchmark purpose, security purpose, expected review action and uncertainty.
Do not equate recognizing an API with validating a recommendation. Preserve the
initial labels and document changes; do not silently overwrite disagreements.

Next, broaden crypto-family samples and establish the Q2 repository holdout before
tuning against it. Full application coverage still needs more libraries, key-object
and instance-method flow, dependency ecosystems, build/native artifacts and runtime
boundaries. Independent measured 95% precision/recall remains a future gate.
