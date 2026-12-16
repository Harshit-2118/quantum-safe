# Facilitator notes - reveal after the first pass

`answer-key.json` contains 13 implementer-proposed discussion spans across the
eight original synthetic development cases. It is not independent ground truth,
an exhaustive annotation standard or a required count for reviewer submissions.
Additional references or reasoned alternative judgments can be recorded and
adjudicated. Do not grade to force agreement with the implementation team.

- p01: distinguish the historical MD5 comment from a SHA-256 cache fingerprint.
  The non-ASCII comment also exercises UTF-8 byte offsets.
- p02: RSA generation is a source operation; a short-key test fixture warrants
  purpose review, not an assertion of a deployed weakness or forced replacement.
- p03: decorators can alter execution and the key length is intentionally invalid.
  Inventory the declared AEAD attempt without granting protection credit.
- p04: vector paths and SSH key-format metadata do not establish cryptographic
  execution or negotiated SHA-1 signing.
- j01: aliases and string concatenation identify a hash family; they do not
  establish the application's security purpose.
- j02: a literal RSA family through Node's promisified API is a conditional
  generation attempt; options and runtime success remain unknown.
- t01: `A128CBC-HS256` is not the JWT HS256 signing identifier. A diagnostic X448
  string is a reference, not an operation.
- t02: the parameter named crypto has an unknown provider. The apparent hash call
  can be recorded as an ambiguous operation candidate with unknown family/action;
  a reasoned reference/unknown interpretation should be discussed. The separately
  bound AEAD setup establishes neither safe nonce handling nor execution.

Keep initial worksheet hashes, proposed answers, disagreement records and any
revised decisions separate. Use the existing reconciliation tooling for structural
practice if useful, with `kind: synthetic`. Do not fabricate missing reviewer
identity, access history, agreement, independence, results or completion evidence.
No real calibration session has happened and independent review remains pending.
