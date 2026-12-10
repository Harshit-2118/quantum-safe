# Rule and asset provenance

The December 4, 2026 replacement authorship pass removed the inherited expressions
and advisor text generated from an unavailable upload.

## Current rule content

src/lib/rule-identifiers.json contains factual algorithm/API names and compatibility
taxonomy. src/lib/rule-content.ts contains the newly authored expressions and
guidance, licensed under the repository MIT license. Each exported rule includes
an authorship version, method, license, and primary technical reference links.

Guidance is purpose-dependent. Historical incident claims, social-media quotations,
unverified drop-in fixes, and universal policy dates have been removed. Field
names retained for API compatibility can contain evidence limits or reference
guidance. Those values are presented with appropriate labels in the guide UI.

Expressions were written for the documented algorithm/API spellings and exercised
against the regression corpus. The replacement changes the rule-set hash. Existing
review records become stale. Differences in overlap between general and API-specific
rules are expected and are covered by explicit fixture expectations. Regression
results describe the tested inputs and do not establish equivalent detection for
every possible expression in the previous implementation.

## Technical references

References are used to check concepts and applicability. Their wording, diagrams,
tables, and code components were not embedded in the new rule content.

- [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [NIST GCM publication](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [IETF MD5 considerations](https://www.rfc-editor.org/rfc/rfc6151.html)
- [IETF TLS recommendations](https://www.rfc-editor.org/rfc/rfc9325.html)
- [Python digest API](https://docs.python.org/3/library/hashlib.html)
- [OpenSSL TLS groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)

## Assets and distribution

The previous unused logo and PDF were removed from the current tree. No replacement
stock imagery or third-party PDF was introduced. Current browser printing generates
a report from the user's scan.

The previous extraction script was removed because its source upload was absent.
The demo guide now points to reproducible current commands. The private development
repository retains its history. This public repository begins with a new root
commit containing the current source tree. Third-party dependencies remain
subject to their own notices and distribution terms.

## Maintenance

The JS/TS cross-function increment adds one unmodified upstream evaluation input,
`request/oauth-sign` at `18a2513da6ba7a2c0cd8179170d7c296c7625137`, under
`tests/real-sources/oauth-sign`. Its Apache-2.0 license and source attribution
comments are preserved; no NOTICE file exists at that pinned repository path.
The manifest's source Git blob hash is checked, including the absence of a final
newline. It is scanned as data and is not executed or bundled into the application.

December 10 quality additions: the SHA-512 expression and inventory guidance were
independently authored for the documented digest spellings and Python API, with
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) and the Python digest
documentation as primary references. Its content version is `authored-2026-12-10`.
The new rule changes the ruleset hash; evidence-bound reviews must be refreshed.

The files under `tests/real-sources` are a deliberate exception to original project
authorship: unmodified upstream evaluation inputs with pinned commits/blob hashes,
BSD-3-Clause, Apache-2.0 or MIT licenses, and Requests' NOTICE preserved alongside
them. See their manifest and README. They are scanned as data, not imported or
executed. The project MIT license does not replace these upstream licenses.

New rule content must identify its primary references and authored changes. A
reference alone does not grant permission to copy an article or implementation.
Keep the metadata and regression corpus with the implementation. Update the
authorship version when the generation policy changes and preserve the documented
stale-review behavior.

## December 10 API development corpus

`tests/api-sources/manifest.json` pins source and license blobs from mitmproxy,
node-jsonwebtoken and Node.js. Unmodified source and upstream MIT notices are
retained in each directory; Node's full license includes its third-party notices.
The evaluator verifies both source and license bytes. Proposed labels and the
original detector/evaluation code are authored for QuantumSafe; independent label
review remains pending. See [coverage and review protocol](CRYPTO_API_COVERAGE.md).
