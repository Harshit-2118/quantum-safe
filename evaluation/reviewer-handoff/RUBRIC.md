# Source labeling rubric

Use the frozen protocol and `canonicalFamilies` from the active freeze. These
instructions are interpretation aids, not new detector capabilities or a change
to the frozen experiment. No real holdout labels or source examples are included.

## Unit and identity

One construction is one label: a source API attempt/configuration, key creation,
hash/signature/cipher operation or another in-scope cryptographic use. Use the
smallest identifying span for that construction (normally the callee expression),
relative path, exact source SHA-256 and
half-open **UTF-8 byte** offsets `[start,end)`. Bytes are not character counts or
UTF-16 editor columns. Preserve source line endings when hashing and counting.
Record provider/family ambiguity in rationale; do not fabricate a known family.
Use stable label IDs within the frozen dataset, independent of rule names and
candidate IDs. Validate `end > start` and no overlapping operation spans when
assembling reporter input; the JSON schema alone cannot compare numeric fields.

## Decision guide

| Source evidence | Label kind | Purpose/action guidance |
|---|---|---|
| Comment, import, diagnostic string, branch label, test-vector filename | reference | No active operation established; inventory alone, no forced migration |
| Actual bound key generation, signing, cipher, hash or KDF call | operation | A source attempt; establish purpose and consumers separately |
| Configuration feeding crypto or an unresolved provider/algorithm | operation when part of a construction; reference if only metadata | Keep family/purpose unknown where not established; explain the span choice |
| Invalid-input or unsupported-provider test call | operation | Test attempt, not successful encryption or a deployed vulnerability |
| Method body affected by decorators/dynamic behavior | operation if a crypto construction is present | Declared source only; no execution, receiver or runtime-dispatch proof |
| Approved checksum/fingerprint/deduplication use | operation | Do not force migration solely for an algorithm name; record purpose evidence |
| SSH key-format name or public-key type check | reference when metadata only | Does not establish a negotiated legacy signature algorithm |
| PQC name or TODO mentioning migration | reference unless an actual construction is present | No protection credit; runtime success/protection not inferred |

References and actual operations can occur on the same line: use separate spans.
Nested calls normally use their separate callee-expression spans; retain full
argument context in rationale. If identifying spans still overlap, preregister a
non-overlapping labeling unit with the adjudicator before output access and
preserve the ambiguity. Do not split
labels later merely to award more true positives. Unsupported in-scope operations
remain in the recall denominator. Record potential missed uses even when no
scanner finding exists; labeling only emitted findings cannot measure recall.

## Family, purpose and action

- Use exact frozen family identifiers. Unsupported families belong in the fixed
  `other-symmetric`, `other-asymmetric`, `other-hash` or `unknown` buckets. Do not
  extend or rename the ontology after inspecting results. Record the specific API
  and algorithm evidence in rationale even if the canonical family is broad.
- Classify fingerprints, integrity checks, signatures/authentication, key
  establishment, stored-data encryption, test/workload use and unknown purpose in
  the free-text purpose field. Tie the claim to source spans and consumers, or
  state that the purpose cannot be established from available evidence.
- `inventory`: no justified change from this evidence. `review`: human purpose,
  parameter or compatibility assessment is needed. `replace`: an independently
  justified change in the declared application context, supported in rationale;
  it is not the default for classical algorithms. `unknown`: insufficient evidence
  to adjudicate advice. Unknown expected actions are not false-advice ground truth.
- A test fixture, literal key size, apparent AEAD constructor or signature digest
  does not prove valid parameters, safe nonce handling, signing key identity,
  successful execution, negotiated TLS groups or deployed PQ protection.

## Reconciliation and disagreements

Freeze labels before scanner output access. Later mapping uses label IDs and
spans, not a fresh interpretation designed to match the detector. Keep every
original decision, amendment reason, reviewer/adjudicator identity and artifact
hash. Unresolved disagreements and incomplete coverage keep independent metrics
pending. A generated template, implementer review, passing CI or an unverified
completion declaration is not independent reproduction.
