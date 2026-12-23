# Opt-in TypeScript virtual project audit

This standalone audit is separate from default JS/TS operation classification. It uses the actual locally supplied TypeScript compiler library; it does **not** execute, emit, import or compile a target application. Symbol/type facts are static lexical/type evidence, not an active crypto operation, runtime selection, deployment or protection assessment. It never supplies a readiness score. The legacy scanner is unchanged.

Run `node scripts/ts-virtual-inventory.mjs < request.json`. The input is strict JSON:

```json
{"version":1,"files":[{"path":"main.ts","source":"import {f} from './helper.js'; f();"},{"path":"helper.ts","source":"export function f() {}"}],"config":null,"generatedPairs":[]}
```

Inputs are a closed manifest of admitted relative virtual paths. No directory walks, target filesystem reads, package scripts or network resolution occur. The caller must supply a deadline/resource cap for the subprocess (e.g. timeout 30s and Node heap cap), check exit and response membership, and withhold claims from partial results. Exit 0 means bounded audit complete, 2 means partial/unavailable, 1 means rejected. Missing TypeScript returns closed `unavailable`. The source digest is local evidence. Do not disclose local digests to unauthorized/restricted consumers. Return data is limited to file ordinals, hashes, language, diagnostics code/count (not text), source anchors and closed fact/authority enums. No source snippets, import specifiers, raw keys, path text or compiler diagnostic text are returned.

## Supported bounds

- 64 total virtual entries, 16 configs, 256 KiB per entry, 2 MiB aggregate; AST/fact/resolution/diagnostic/library caps are constants in `typescript-virtual-project.mjs`. No cache is reused across requests. Fingerprint binds complete manifest bytes, config and explicit generated pair decisions. It is an input identity, not an execution receipt.
- Config is strict JSON, no duplicate keys, plugin/emit/typeRoots/custom resolver options or glob inclusion. Optional `files` is exact admitted paths. Relative `extends` and project reference graph are allowlisted and bounded, with escapes/cycles rejected. References are validated but **not built**, and remain partial. JSONC, package extends, runtime package exports, node_modules resolution and arbitrary paths are not supported. NodeNext and Bundler are resolved by TypeScript against the in-memory host. BaseUrl/path substitutions stay inside the virtual root; exact/wildcard precedence is delegated to the compiler.
- Default libraries are read only from the trusted installed compiler's own `lib.*.d.ts` files under an exact realpath boundary, with library byte/count budgets. Target ambient references outside manifest remain unresolved; options/global/semantic diagnostics keep the audit partial. Type-only imports/reexports, interface-only type shape, declaration-only symbols, unresolved bindings and diagnostics are not runtime authority. Overload signatures and source implementations are distinguished. Literal union is a type classification, not a chosen value. Enum/const enum references are tags, not runtime value resolution. Decorators are uncertain potential changes. Parameter-property/field initializers and TSX handler references are inventory, not invocation or interprocedural provider flow. Generic wrapper propagation and field-flow across receivers remain unsupported.
- Generated JS is suppressed only by a caller-supplied exact `.js`/`.ts` counterpart pair with matching stem, never inferred from text or name alone. Undeclared additional files are not admitted. JS, TS and declaration files are separate cohorts.

## Verification

`node scripts/test-ts-virtual-project.mjs` executes inert synthetic fixtures using native TypeScript 5.9.3. `node --max-old-space-size=128 --expose-gc scripts/test-ts-virtual-project-memory.mjs` repeats config budget controls under explicit V8 heap cap, reports sampled process RSS, not OS peak. Compare syntax and checker rows independently; malformed syntax never gains checker call facts. No test count is an unseen accuracy estimate. Bundled parser and Ajv availability are distinct from real tsx and full installed build/browser validation. Roll back by removing this standalone entrypoint, host and two test scripts plus this documentation; no existing scanner code is modified.
