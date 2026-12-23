# Node PQ API source inventory (static, opt-in)

## Offline provenance

The checked offline provider reference is the locally installed DefinitelyTyped
`@types/node` 25.9.5, `crypto.d.ts`, SHA-256
`aecbf1d9e6a18dab7d92ef8a89a1444b47e1eb6134cb2bb776a26d55ff58c29a`.
Its declaration generation tracks Node v25 API documentation. The available
Node executable reports 24.24.0. This is declaration evidence for static API
attribution only, not a version-specific runtime capability claim. The scanner
never invokes Node cryptographic operations or loads inspected source.

| Documented symbols | Declaration evidence | Static evidence |
|---|---|---|
| `node:crypto` / `crypto`, `generateKeyPairSync`, `generateKeyPair` | lines 517-530, 2559-2638, 2680-2755 | Exact ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA SHA2/SHAKE 128/192/256 s/f literal selects key-generation role. A classic name is not PQ. |
| `generateKeyPairSync` returned handle | lines 517-522 and 2559-2638 | Abstract public/private key role only for omitted or exactly empty encoding options. |
| `encapsulate`, `decapsulate` | lines 2865-2935, declaration specifies v24.7.0 | ML-KEM only with matching locally typed public/private abstract handle. |
| `sign`, `verify` | lines 2808-2863 | ML-DSA with explicit null selection and matching abstract key role. Other/generic keys remain unknown. |
| `createPublicKey`, `KeyObject.export` | lines 1291-1306, 649-659 | Public key derivation from typed private handle and direct export on typed receiver; never parse or handle key bytes. |

No provider contracts for third-party PQ packages were verified offline.
No arbitrary third-party provider is mapped by name or by matching method
spelling. Promotion requires authoritative offline declarations documenting
the exact module, symbol, accepted selector, resulting type and operation
contract. No runtime test, key generation, cryptography probe, TLS endpoint,
install or download was performed.

## Supported and intentionally bounded analysis

- Actual TypeScript compiler parser/binder, loaded lazily; no regex-based JS
  binding. Only explicit virtual source inputs are admitted. Missing parser
  returns a closed unavailable receipt, not an empty successful scan.
- ESM namespace/default/named import, literal CommonJS require/destructuring
  when not lexically shadowed, static aliases, and literal awaited import.
  Type-only imports, declarations and dormant function bodies do not produce
  observed operations.
- Narrow literal constants and plain options maps with exact field or
  destructuring access. Unknown spread invalidates preceding fields; later
  explicit overrides can recover their own field. Getters are never invoked;
  mutation and ambiguous dynamic lookup cut authority. Identical simple
  scalar branch assignments merge; conflicting branches stay unknown.
- Straight-line synchronous local factories and helpers, direct relative
  imports, named ESM re-exports and explicit CommonJS property assignment.
  Per-call arguments and abstract handles are isolated. Conflicting outcomes
  at the same helper syntax site collapse to ambiguous rather than adding
  multiple definite findings. Relative resolution is limited to supplied
  virtual files, with duplicate/ambiguous targets, cycles and unresolved
  module paths visibly limited; no node_modules resolution or project hooks.
- Limits: 64 admitted source files; 180,000 characters per file and 800,000
  total; 24,000 AST nodes; 8 nested evaluation/module levels; 2,048 facts;
  deterministic closed reasons and bounded traversal. No raw paths, key data,
  selector values or exception messages appear in facts.

Unsupported/not yet verified: full effect analysis, branch/loop execution,
wildcard or computed exports, property mutation and escaping receiver aliases,
complex factories, callbacks/promises, async generators, dynamic module paths,
package exports, arbitrary key imports, WebCrypto, SLH-DSA sign/verify, and
all third-party provider APIs. Unsupported operations cannot establish
algorithm-specific protection. A static operation is never evidence of a
runtime call, standard certification, TLS negotiation, deployment, readiness
or protection.

## Verification

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-pq-node.ts
```

In the current environment Typescript is not installed/resolvable.
The focused runner exercised the real unavailable envelope through the
native Node loader and explicitly skipped all 32 parser-semantic scenarios
(exit 2). No parser-semantic pass or native TypeScript parity is claimed.
Replay with the project-declared installed TypeScript dependency; continue
independent review of the mapping and flow before accepting any results.
