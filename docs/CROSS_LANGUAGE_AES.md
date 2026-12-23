# Cross-language AES inventory and review authority

This scanner classifies bounded source evidence. It does not run analyzed programs, determine whether a runtime check succeeded or establish a vulnerability or post-quantum protection. Python syntax is opt-in (`npm run scan -- project --python-syntax python3 --format json`). JS/TS uses supported syntax analysis when available. Browser paste remains regex-only, and Python uploads do not have semantic coverage. A coverage reason or an unknown field is not evidence of safety.

| Language | Scoped observations |
| --- | --- |
| Python cryptography and PyCryptodome | Prior AES configuration and payload coverage, plus exact matching CBC IV / CTR starting counter evidence, and bounded split GCM use ordering. |
| Node `crypto` / `node:crypto` | Bound cipher constructors and aliases, streaming updates, finalization, AAD and tag methods. Constructor cipher size is configured, not evidence of a real key length. `authTagLength` is in bytes. |
| Web Crypto | Bounded browser-global and Node Web Crypto `subtle` encrypt/decrypt, import/generate key and supported algorithm dictionaries. `counterLengthBits` and `tagLengthBits` use bits; AES key provenance is unknown when unbound. |

Provider references: [Node crypto](https://nodejs.org/api/crypto.html), [Node Web Crypto](https://nodejs.org/api/webcrypto.html), [Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/), [cryptography Cipher modes](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/) and [PyCryptodome AES](https://www.pycryptodome.org/src/cipher/aes). Configuration, AAD, finalization and tag calls do not add payload operations or readiness credit.

## Exact-start and authentication limits

Reuse evidence requires compatible modes, established shared key/input identity and separately initialized encryption contexts. Several updates to one context are not repeat initialization. For CTR, full initial blocks and supported prefix/initial-counter inputs are different representations; custom or dynamic states and wider counter range overlap are unknown. A missing observation is not proof of distinct starts.

Python split GCM can identify a direct handoff (such as return, write or a plain consumer call) before or after a same-context authentication attempt in a bounded straight-line region. Local buffering does not establish a handoff. Unsupported aliases or invocations, escaping contexts, branches and swallowed failures can leave order unknown. A matching attempt is not a successful check or proof that a consumer trusted the data. The report includes bounded coordinates, not source excerpts. JS/TS does not claim parity with Python ordering.

## Disclosure and review semantics

If an AES candidate is seen, the CLI withholds source excerpts, source-derived fingerprints and traces from the local mixed input scope, including potential helper files. This can affect otherwise unrelated optional details and source-bound reviews in the same scan; the scanner does not know the full material dependency boundary. The browser withholds source-derived names and snippets on sensitive or partial requests. Only allowlisted typed AES metadata survives the browser boundary. Restricted JSON additionally drops paths and operator identities. These precautions do not replace secret scanning or guarantee anonymization.

The metadata-only scope may preserve the same public evidence across a same-length material edit. `metadata-match` records that similarity, not source equality. Saved operator intent remains history but is not applied in that scope. `scope-unknown` does not confer authority. Legitimate source-bound review behavior outside the protected scope is retained when a fresh source-derived witness matches. Archived reports remain readable without the new properties; old strict schemas may reject new scope or authority fields.

Verify with `npm run test:cross-language` using the installed project toolchain. Inspect the verification manifest for tests that required adapters or could not be run. To roll back, reverse only the cross-language delta against the combined baseline and preserve operator history separately.
