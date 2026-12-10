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

## December 11 expanded source check

Added pinned PyCA AEAD tests and OAuth RSA-signature configuration to the API
corpus. The corpus now has 22 proposed labels across five files: 16 resolved,
six missed. All six misses are in Python classes rejected for unsupported method
decorators; their bodies are not assumed to execute unchanged. The added module-level
ChaCha constructor is resolved, as is OAuth signature configuration. Invalid-input
tests remain API attempts, not verified cryptography or production vulnerabilities.

The evaluator now permits only explicitly recorded unsupported misses whose reason
is also present in analyzer output. Unexpected misses still fail. Known misses stay
in the denominator and remain visible; a passing regression gate does not mean full
coverage. `expanded-before.json` preserves the initial 21-label run before the added
module-level control; `current.json` contains all 22. No detector resolution change
was justified by these cases. Decorated-class body inventory remains a follow-up,
requiring evidence distinct from modeled runtime dispatch. Independent review,
precision and recommendation accuracy remain pending/null.

PyCA source retains its license pointer plus both BSD and Apache license texts;
OAuth source retains its Apache license. Commits and Git blobs are in the manifest.

## December 11 declared-body inventory

`python-declared-body-10` inventories direct, statically bound calls in methods of
unsupported classes without accepting those classes for runtime method resolution.
Findings carry `python-declared-body-inventory` and `declared-body-only` evidence,
are conditional and inventory-only, and contain no runtime call chains. Parameters
and locally written names shadow module bindings. Helper invocation is disabled in
this path; receiver types, decorator results and execution are not inferred.

The six previously missed PyCA sites now have declared-body evidence: 22/22 selected
API sites are recognized, with zero proposed routing mismatches. Unsupported class
records remain present. This is source discovery, not proof of execution or valid
parameters. Historical before results remain preserved. Independent review and
precision/recommendation accuracy stay pending/null. Nested definitions and more
complex decorator effects remain outside the dispatch model.

## December 11 broader-family evaluation

Eight pinned files now provide 32 agent-proposed operation labels. Added Paramiko
RSA generation (LGPL-2.1-or-later upstream source; its header and license retained),
jose Node runtime generation (MIT), and PyCA X448 tests (dual BSD/Apache notices).
These copied sources remain under their upstream terms, separate from the root
license covering authored QuantumSafe code. Files are development fixtures, not
executed application dependencies. Source/license blobs and commits are pinned.

Before the X448 API model: 23/32 recognized, nine missed. After: 26/32 recognized,
six missed. Paramiko RSA retains declared-body provenance. Python now recognizes
bound `X448PrivateKey.generate` including aliases; sizes and runtime success remain
unverified. jose's promisified callback and switch-driven generation stays explicitly
unsupported. The six misses remain in the denominator; the check permits only
named deferred cases and rejects unexpected misses or silently changed resolution.
No blanket claim of Node, Python or whole-repository coverage follows from this.

`families-before.json` preserves the before run; `current.json` contains the after
run. Independent review remains pending; precision, independent accuracy and false
migration recommendation rates remain null. Next work includes safe promisify
binding semantics and more libraries/negative cases before any holdout claim.

## December 11 jose wrapper resolution

`typescript-promisify-6` recognizes a named (possibly aliased) `promisify` import
from `util` or `node:util` applied directly to a bound Node `generateKeyPair`.
Wrapper aliases reuse existing immutable-binding rules. A mutated/customized or
escaped callback invalidates this inference. Shadowed, reassigned and unrelated
wrappers are not accepted. Namespace/CommonJS util imports, custom promisifiers,
arbitrary callback APIs and runtime branch-value evaluation remain unsupported.

Switch/if branch calls are conditional source candidates, including calls inside
async function bodies. Async helpers and switch bodies are not modeled as runtime
function summaries; finding a literal key type does not prove invocation, success,
key size or production security purpose. Evidence includes `node-util-promisify`.

All six selected jose sites now resolve with conditional wrapper evidence: 32/32
selected API sites across eight pinned files, versus 26/32 before. The historical
before snapshots remain unchanged. Independent review stays pending; precision,
independent accuracy and recommendation accuracy remain null. This development
regression result is not a whole-language accuracy measurement.

## Evaluation handoff and negative-source gate

The current API evaluation includes 17 agent-proposed negative source spans across
all eight pinned files. These imports, provider bindings and references must not
acquire resolved-operation evidence. Source lines are checked against their pinned
text. Raw pattern references may remain visible; passing this gate does not mean
all raw findings are correct or recommendations are safe. These cases currently
have zero failures, alongside 32/32 selected operation matches.

Each run includes `manifestSha256`, `reviewStatus` and `reviewCandidates` for every
emitted finding (currently 189), not just selected positives. Each candidate has
source-blob/span identity, a linked source location, proposed assessment, context
and flow evidence. Reviewer, decision, purpose, action and rationale start null.
Candidates include legitimate references and overlapping rules; their count is
not an operation count or a false-positive count. IDs identify a source candidate
in this evaluation, not the CLI's stable finding identity contract.

Run `npm run evaluate:api -- --check --output review-packet.json`. Give another
developer the report, pinned source and existing REVIEW_TEMPLATE.md. They must
review all candidates, inspect source for missed operations and adjudicate scope,
purpose and recommendations. Preserve an untouched copy of the generated packet;
record independent decisions separately with reviewer/date/commit and disagreement
history. This development corpus cannot become an unseen holdout. Neither the
queue nor CI constitutes independent review; precision and accuracy remain null.

Regression tests inject an incorrect operation into a negative span to confirm the
gate fails, reject changed spans, check complete deterministic queue generation,
and ensure review decisions remain pending. CI runs these via `npm run test:api`.

## Implementation-team review checkpoint

[All 189 original candidates were reviewed](IMPLEMENTATION_REVIEW.md) in source
context: 39 review warnings now route to reference inventory and one incorrect
family match was removed. The 32 selected operation and 17 negative gates still
pass. Four disjoint repositories are reserved unopened as a starter holdout.
Independent review, full Q2 sample sizes and Q4 accuracy remain pending.
