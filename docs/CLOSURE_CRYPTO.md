# Closure: source crypto evidence and inventory reader hardening

Scope: opt-in advanced inventory and policy evidence. Existing default scan
remains source-only. No target execution, provider service query, TLS probe,
certificate reads, credential handling or deployment claim.

## Lifecycle source request details

`scripts/advanced-inventory.py scan` accepts `--lifecycle-details` in addition
to its prior manifest, data-root, output and optional local/CBOM flags. The
advanced reader schema now recognizes a closed operation detail of kind
`key-lifecycle-request`:

- `request` = `rotation-policy` or `delete-request`, with `unit` = `days`.
- A bound literal within the scanner's 1..36500-day capture budget has
  `state: "literal"` and integer `days`. It is **not** an assertion the
  provider accepts that interval.
- An omitted or unresolved argument has state `omitted` / `unknown` and no
  `days` property. No default or effective policy is assumed.
- Every record has `effectiveState: "not-observed"`. The source call and
  its configured argument do not establish actual rotation, pending
  deletion, destruction, retention, success or deployed policy.
- Family KMS, exact request role and python-boto3-kms provider required.
  Python model and TypeScript/Ajv reader enforce the same detail contract.
  Restricted export retains bounded numeric settings, not identifiers,
  paths, account/alias names, keys or source bytes.

New detail kind is opt-in. Prior schema readers that don't know this new
detail kind should reject such reports; use normal scan defaults for old
report compatibility. Full current reader and schema updates ship together.
The source-only comparison exposes same-count request interval changes;
operator must still confirm scope and provider behavior.

## Reader boundaries

Source and related key/certificate positions returned by adapters must be
valid one-based UTF-16 code-point boundaries in the digest-admitted source.
Python line endings follow CR/LF semantics; JavaScript additionally treats
Unicode line/paragraph separators as newlines. Invalid row evidence is
withheld, unrelated rows preserved when member identity is sound. A malformed
envelope may not lend authority to its otherwise plausible PQ subreply.

Graph validation now checks that every nonservice evidence component has
an undirected logical path to an operation, local configuration associations
have matching source anchors (no cross-site inference in v1), and each
operation has at most one library and site-local config edge. Bound library
edges must agree with their source provider. Exact duplicate local components
are rejected by recursively canonicalizing nested attributes. Restricted
position-redacted sites can have equivalent public metadata and separate
opaque identities; global algorithm/provider/library/protocol components
remain unique after restriction. No imported cross-service policy or key
lineage is inferred by these checks.

KMS returns: explicit true/unknown DryRun is an unresolved request, not an
actual operation output. Recipient options cannot produce known plaintext
data-key origin from returned metadata; opaque ciphertext is not a usable
data key. Exact replica-key response metadata is a new opaque managed
source key handle, not proof of same regional key identity or supersession.

Policy declarations never declassify an already restricted graph. Malformed
Maven duplicate scalar dependency fields, out-of-scope Gradle literal
lookalikes, unsupported comment/conditional expressions, invalid lockfile
versions/paths and unbalanced go.mod declarations cannot be treated as
resolved dependency evidence. Version-unverified or contradictory operation
source reasons remain explicit review uncertainty.

## Replay

Run from an isolated copy with the supplied parser kit, CPython and Node:
```sh
python3 -I -B scripts/xxl/test_closure_crypto_graph.py
python3 -I -B scripts/xxl/test_closure_crypto_boundaries.py
python3 -I -B scripts/xxl/test_closure_crypto_consumer.py
python3 -I -B scripts/xxl/test_closure_lifecycle.py
python3 -I -B scripts/xxl/test_closure_policy_boundaries.py
```
All fixtures are inert synthetic source or deliberate malformed adapter
envelopes. The consumer suite retains the failing 66-25 historical-style
opaque scrypt spread expectation: an uninspectable spread can supply the
competing `cost` alias even when a literal `N` appears later. No definite
N is credited. The separate closed literal recovery control must be
evaluated independently. Existing 33-16, 33-24 classical expectations and
27-06 dormant async HTTPX request are retained unresolved. Go and
provider-runtime/hardware/installed-stack claims remain separately blocked.

No external holdout/freeze or independent human labels accessed.

## Key wrapping / unwrapping

Exact cryptography.hazmat.primitives.keywrap public source signatures
(aes_key_wrap, aes_key_wrap_with_padding, aes_key_unwrap,
aes_key_unwrap_with_padding) were verified against installed local
cryptography 50.0.0 signature declarations only. No cryptographic operation
was executed. Bound wrap calls record role wrap and an opaque target key
source provenance edge; the wrapping-key authority is not separately
asserted by the v1 single-key edge. Result bytes are modeled only as
ciphertext, never a known plaintext key. A bound unwrap source call has
role unwrap; its opaque returned value can be referenced by another
bound consumer without asserting successful unwrap or key creation. No
key values, lengths learned from secret material, or provider success
claims are emitted. Wrong receiver/arity, duplicate parameters and
known plaintext supplied as wrapped input stay unsupported/unknown.
Replay: python3 -I -B scripts/xxl/test_closure_keywrap.py.

### Integrated independent repair

The first integrated candidate allowed a known managed-service KeyId handle to
stand in for local AES key-wrap byte material. Independent synthetic challenges
also showed that a valid-looking child envelope with exit 2 could be consumed.
The final candidate rejects known non-byte handles, strings and environment
references at the wrap/unwrap boundary, retains unknown source-only invocation
where argument provenance is unproven, and requires successful child exit for
native, PQ and supplemental envelopes. Independently valid neighboring adapters
remain visible. No runtime key length, material, service access, or protection
claim is made. First failures and repair receipts are retained outside source.
