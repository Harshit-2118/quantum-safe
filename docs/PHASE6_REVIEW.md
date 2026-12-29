# Phase 6 JS/TS development review
Base: 08f3b73a3be6044a012dd0575c70254eb7c92240. Integrate only the changed JS/TS surfaces against that commit. The concurrent Phase 5 Python patch is intentionally absent; reconcile any future shared call-site changes separately. This patch does not establish release readiness, runtime provider authority, deployment evidence or PQC protection.

## Module ownership and change classification
| Owner lane | Production path | Change class and scope |
|---|---|---|
| Ordinary binding | src/lib/javascript-flow.ts | Parser-derived computed literal destructuring and closed top-level const own-callable data fields; TS-only erased instantiation syntax; fail-closed constructor, template substitution, yield, thrown/awaited values, opaque dynamic member mutations and indirect eval, including callback adaptation. |
| CommonJS graph | src/lib/javascript-project-graph.ts | Closed .cjs/.cts static module exports and require member/destructure edges. No package execution; no new .js module authority. |
| Ordinary WebCrypto | src/lib/javascript-aes-web.ts | Public node:crypto subtle aliases (known receiver); script-local globalThis shadow detection; conservative escape and dynamic eval/with refusal. Explicit .mjs require is not a supported provider lane. |
| Optional inventory | src/lib/recovery-javascript.mjs | Public RSA byte operations and closed key-generation selectors; generalized grouped ECDH/XDH derivation; withdraw unsupported hybrid-key import and detached receiver calls. |
| Optional authority syntax | src/lib/recovery-authority.mjs | Corresponding finite public method set. Source-only proof remains not-established runtime authority. |
| ConfigProof compatibility consumer | src/lib/configproof-analyzer.mjs | Translate only the two new recovery-only diagnostic reasons to existing closed ConfigProof categories, preserving legal sibling facts and old reason contract. Recovery raw diagnostic, configuration semantics, authority, score and schema remain unchanged. |

Five detector changes and one narrow ConfigProof consumer-compatibility change are bounded static-analysis improvements; no benchmark projection, matching, score, schema, release, CLI, Python or security-boundary edit. No new runtime dependency. Existing graph members resolve through the in-memory supplied graph, with cycles/missing exports/limits withheld. Flow and origin facts remain distinct; optional inventory source-only proof is not ordinary bound site attribution. Keep each tranche separately reversible together with its directly affected tests.

## Safe examples and nearest negatives
- `import * as c from "node:crypto"; const {["createHash"]:h}=c; h("sha256")`: a static literal may resolve. A computed unknown, lexical shadow, mutation or opaque constructor/tag/yield/throw/await escape or unresolved nested mutation or dynamic evaluation must not inherit provider identity.
- In .cjs/.cts, a statically closed literal export/require can link. Dynamic exports, missing modules, ambiguous edges, .mjs require or a shadowed require cannot establish the same proof.
- A closed local const own field pointing to a proven named import may carry a callable only while unchanged and unescaped. Never generalize to prototype, getter, spread, dynamic field or arbitrary exported aliases.
- Node `subtle.digest` on a supported receiver can be evidence of a requested algorithm. A detached method or local look-alike does not prove receiver; a constructor, arbitrary tag, yield, dynamic scope or unknown escape revokes the narrow proof.
- A grouped ECDH/XDH selector with unresolved family remains KDF API; only closed documented selectors narrow it. The name of an internal helper is not public authority. A hybrid public-key getter has no representable key-import role in the current taxonomy, so withhold instead of approximating.
- ConfigProof must retain existing closed reason vocabulary for detached methods and unsupported operation taxonomy; a conservative reason cannot silently drop an otherwise valid sibling configuration fact.
- RSA operation and key-generation selectors identify a source-level request, not key material, padding defaults, execution or successful results. A PQ key generation request is not PQ protection.

## Operator workflow
Preserve the original handoff and verify its checksums with the original tool. Review levels:
1. **Structural:** run original accuracy.py verify/review in a new directory; inspect changed path before/after hashes and rollback; review every nonpass and automatically selected sample. This never certifies behavior.
2. **Native and adapter:** extract only the supplied parser kit into disposable baseline and rebuilt candidate. Repeat test-phase6-binding-seams.mjs, test-phase6-web-origin.mjs, test-phase6-optional.mjs, binding and family first-look and adjudication, actual CLI tests and privacy controls. For the explicit writer adapter set QS_PHASE1_RUNTIME and QS_PHASE1_SOURCE_ROOT to the fresh checkout; run Node with `--import ./scripts/test-phase1-writer-loader.mjs`. The optional native recovery worker uses its own supplied parser; the PQ resolver uses `--import ./scripts/pq-test-register.mjs`. Adapter evidence is not installed-tsx evidence.
3. **Development replay:** run phase6-real-replay.py and phase6-real-compare.py with the pinned original approved development reference, stable staging and exact tree. Repeat the independent phase6-real-orthogonal.py recount. Use exact public source identity and geometry only. A graph participant is not a source-bound hit. Never reverse map an opaque record, even with a known fixture.

## API extension checklist
Use existing parser checker symbols and in-memory resolver; add a finite selector only for documented operation semantics in the closed schema; classify unknown separately. Before authorizing a new origin, independently test same-looking foreign provider, variable shadow, rebinding, unknown field, mutation and escape. Seal untouched fixtures and expected spans before edits; isolate post-exposure corrections. Do not execute input source or loader plugins. Recompute exact tree, re-run changed dependency closure, and reconstruct/rollback independently. Keep new unit tests under scripts or tests/xxl, source-free receipts separately. Reject any claimed authority promotion without independently authorized runtime evidence.

## Residual priority list
1. Evaluate true installed native stack (tsx, frontend/browser and full typecheck) in a supported offline environment; do not waive historical pins.
2. Resolve remaining sealed challenge negatives/unknowns and raw oracle-taxonomy disagreements without retuning its first look.
3. Extend conservative module edges and lexical escape audit only with separately presealed fixtures and reproducible cost bounds.
4. Evaluate public provider binding on independent approved development inputs rather than selected exposed real files; source-only tier differences remain.
5. Verify Windows-specific behavior and review integration with the parallel Python patch before release; human reviewer sign-off remains outstanding.
