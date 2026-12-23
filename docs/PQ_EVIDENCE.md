# PQ inventory support and decision log

**Static, opt-in source inventory only.** Use `npm --silent run pq-inventory -- scan EXPLICIT_SYNTHETIC_DIRECTORY --python-syntax ABSOLUTE_PYTHON --format json`. See [the command and offline viewer](pq-inventory.md). Plain npm run can echo its argv; use silent or the documented direct Node invocation. No inspected source, imported provider, key material, runtime connection or cryptographic primitive is executed or inspected as runtime evidence.

## Offline support matrix

| Provider / language | Inspected offline declaration | Static scope | Explicit boundary |
|---|---|---|---|
| Python cryptography | Local 50.0.0 `hazmat/primitives/asymmetric/mlkem.py`, SHA256 `c2f5647854fee287fe55c500111dbecc8ff98574faaf04c93cc090f2017d1930` | MLKEM768/1024 public/private declaration, abstract generation, supported import/export, public derivation, encapsulation/decapsulation | No ML-KEM-512 in these declarations; no runtime availability, key bytes, channel, certificate or standard-conformance claim |
| Python cryptography | Local 50.0.0 `hazmat/primitives/asymmetric/mldsa.py`, SHA256 `2c731a694d26eba12c4ab4a87567f87b691d99d0d14c41910b5cbe7c22b118ad` | MLDSA44/65/87 declared private/public handles; generation, serialization, sign/verify and declared prehash operation names | No Python SLH-DSA declared in this lane; no generic signature attribution without matching receiver |
| Node JS/TS | Local @types/node 25.9.5 `crypto.d.ts`, SHA256 `aecbf1d9e6a18dab7d92ef8a89a1444b47e1eb6134cb2bb776a26d55ff58c29a` | Exact ML-KEM, ML-DSA, SLH-DSA literals for documented generation role, narrow sync abstract handles, ML-KEM encapsulate/decapsulate and supported ML-DSA sign/verify | Node executable version differs from declaration; actual TypeScript parser unavailable here, so native JS/TS semantic coverage is unverified. Callback/promise and ambiguous project propagation remain limited. See [Node support](pq-node-support.md). |
| Experimental Python | Explicit inert `qs_pq_experimental` test contract only | Literal selection, controlled synthetic receiver and operation roles | Never a real library/support claim. `state:resolved` with `provenance:experimental` is synthetic resolution only, not counted in documented resolved totals. |
| Other providers and variants | No trustworthy matching offline declarations inspected | Text/unsupported/ambiguous evidence as available | Need reviewed exact module/symbol declarations, supported version and role semantics before promotion. No alias from draft/legacy/generic or hybrid labels to standard families by name alone. |

## Interpretation

- Weak text is a separate count of admitted files containing signals, not an operation. Import/reference is declared capability only. Configured intent is not an observed call. Documented resolved is static invocation with matching declaration, abstract algorithm and role — not runtime execution.
- Resolved operations, references and configurations can coexist at different sites; one repeated call counts once per site and operation dimension. Conflicted site facts degrade conservatively, and weak text never inherits bound confidence. Restricted export omits ordinals, local identities and arbitrary source/paths.
- Parser unavailable, failure/partial, omitted input and unverified algorithm are distinct from measured zero. Separate roots or changed parser coverage cannot establish site continuity or migration. No comparison score bonus. A classical and a PQ call in the same file is not a hybrid protocol.
- Existing readiness score arithmetic is unchanged; display labels and overclaiming prose now describe detected static risk patterns. Historical saved grade labels remain readable without granting deployment credit. Existing v1/v2 inventory and PolicyDiff remain unchanged, as does the ReviewPair viewer contract.
- The new local worksheet lists evidence questions and pending decisions. Check actual configuration and runtime enforcement independently; do not transfer earlier approval or blindly replace a named algorithm.

## Native development and verification

```sh
python -I -S -B scripts/test-python-pq-inventory.py
node --import ./scripts/review-desk-register.mjs scripts/test-pq-node.ts
node --import ./scripts/review-desk-register.mjs scripts/test-pq-inventory-report.ts
node --import ./scripts/pq-test-register.mjs scripts/test-pq-score.ts
python -I -S -B scripts/test-pq-independent.py
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ABSOLUTE_FRESH_EXTERNAL
```

The 96-case frozen internal oracle and 12 mini-projects are distinct from the 186 behavior registry, existing 101 workflow ledger and held-out evaluation. Report abstentions and unavailable lanes; don't add counts. Review the local results with `python -I -S -B scripts/review-explain.py intake --profile pq --result RESULT_ZIP --baseline TRUSTED_BASELINE_ZIP` using the separately reviewed trusted source. Intake checks consistency, not approval or execution. No browser credit from static build, no installed Ajv credit from closed reader, no Node parser credit from type stripping. Benchmark distinct contracts as cost observations, not speed claims. Rollback by reverting this delta in a disposable approved tree; keep the existing report and evidence freeze untouched.
