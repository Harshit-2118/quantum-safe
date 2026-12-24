# Advanced classical source-only detail v1

This optional projection consumes scanner-owned, parser-backed data-flow
findings only after the caller has validated their exact source anchor.
It does not run cryptographic APIs, decode tokens, read credentials, import
target libraries, contact JWKS endpoints, or establish deployment/protection.
No raw matched text, identifier, key bytes, token, endpoint, free-text warning,
or source path is copied into detail.

`projectAdvancedClassical(finding)` returns null or
`{family?, operation?, detail}`. Preserve the native raw finding and exact
site separately. Optional overrides are limited to already admitted HMAC
canonical families and exact source operation roles. Never rewrite old
evaluation scores or lexical ruleset IDs from these new projections.

* AES detail validates the full existing provider/role/callee/algorithm shape
  and preserves closed mode/direction, source-origin flags, observed byte/bit
  lengths, AAD/tag/authentication-attempt and ordering metadata. A verify
  attempt is not verified authentication; reuse requires observed operation
  evidence, not just creation of two contexts. ChaCha20-Poly1305 has a distinct
  family/direction declaration and unknown remaining parameters.
* KDF detail retains bounded literal parameter integers, known digest
  selection, salt-literal/length evidence and explicit missing parameters.
  HKDF is key expansion; password-based derivation is not necessarily
  password storage. Encoded bcrypt/Argon2 observations retain closed purpose,
  variant, work-factor/memory/lane/output and salt-origin values, not actual
  passwords or encoded hash bytes. Large or unmodeled numbers stay absent.
* Digest/MAC detail normalizes exact bound HMAC owner/callee and known WebCrypto
  algorithm plus key-provenance trace only. It differentiates MAC generation,
  signing, verification and digest use. Consumer purpose (cache key, content
  address, signature input, password storage, certificate fingerprint) stays
  unresolved absent proven consumer context; names alone do not confer it.
* PyJWT detail retains closed algorithm selections, known required-claim names,
  flag states and presence/null/unknown of issuer/audience/subject arguments.
  Actual values, custom claim names and unrecognized algorithms are withheld.
  An omitted flag remains omitted, never treated as a provider default. Explicit
  configuration remains visible even when actual selected key/algorithm is
  unresolved.
* `analyzeJoseDeclarations(files)` in `advanced-jose.mjs` is a separate native
  parser-backed adapter for admitted JS/TS files, returns per-ordinal
  status/reason/facts. Recognizes exact `jose` named/namespace imports and
  bounded const callable aliases; direct SignJWT/CompactSign/CompactEncrypt
  protected-header chains, jwtVerify/compactVerify/compactDecrypt, importJWK,
  createRemoteJWKSet/createLocalJWKSet source declarations. It does not resolve
  URLs, load keys, decode tokens or claim verification success. Optional
  algorithm and content-encryption allowlists are closed, key ID is presence
  only, remote/local resolver metadata and integer cache duration/clock
  tolerance are declared configuration only. Dynamic header spreads, local
  lookalikes, shadowed/mutable aliases, direct eval/mock substitution and
  unrecognized algorithms remain unknown/unsupported.
* Closed detail schema: `schemas/advanced-classical-detail-v1.schema.json`.
  `valid_detail` validates the schema using stdlib; `detail_family_ok` and the
  TypeScript `detailFamilyOk` (after shape validation) enforce that family,
  operation, purpose and kind match. Never attach JWT metadata to a digest,
  password metadata to AES or signing to a configuration declaration.

All accepted tests use native parser/worker on inert synthetic source or the
explicit approved cookie-signature/oauth-sign source files. Those exposed real
sources are evidence crosswalks, not a new truth population. Exact old OAuth
caller anchors remain two conditional HMAC operation selections at one source
site. A separate canonical projection records HMAC-SHA1 and HMAC-SHA256.

Run `node --import ./scripts/pq-test-register.mjs scripts/test-xxl-classical.mjs "$(command -v python)"`
with the offline kit. Additional suites `test-xxl-classical-detail.mjs`
and `test-xxl-classical-approved.mjs` enforce shape, semantic agreement and
approved-source identity. Known unresolved: AES helper per-call mode variants,
AES-CCM/key wrap, SHAKE/BLAKE2, application-purpose and consumer linkage,
bcrypt provider version, PyJWT leeway parameter, broad JOSE factory/delegation
and middleware enforcement. No installed runtime claims.
