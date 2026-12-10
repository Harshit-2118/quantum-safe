# JavaScript and TypeScript binding analysis

Analyzer `typescript-bindings-2` runs automatically for `.js`, `.jsx`, `.mjs`,
`.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files in the local CLI and uploaded web
files. It uses the installed TypeScript parser and lexical binding checker with
an in-memory, single-source host. It does not load project modules, read project
configuration, install packages or execute the scanned code. Pasted text without
a language/file extension retains pattern-only analysis.

## Supported subset

- Named, renamed, default and namespace imports from `crypto` or `node:crypto`.
- Literal CommonJS `require` with namespace or object-destructuring bindings.
  Unbound `require` is not resolved in explicit ESM `.mjs`/`.mts` files. Package
  module mode for ambiguous extensions is not inspected; runtime loading still needs verification.
- Single-initialization variable and function-alias chains, including `let` and
  `var` bindings with no writes anywhere in the file.
- Short string constants, literal templates, constant concatenation, member-name
  constants and TypeScript parentheses/assertion/satisfies wrappers.
- Node `createHash`, `hash` and `createHmac`. Hash families include MD5, SHA-1,
  SHA-224, SHA-256, SHA-512, SHA3-224 and RIPEMD-160. HMAC evidence covers MD5,
  SHA-1, SHA-256 and SHA-512; other digest/provider APIs remain unsupported.

```ts
import { createHash as digest } from "node:crypto";
const prefix = "m";
const algorithm = prefix + "d5";
const make = digest;
const result = make(algorithm);
```

The last line receives a discovered MD5 finding, with `node:crypto.createHash`
and import/binding/constant/call evidence, even though that line contains no
algorithm name. When the same rule already has a pattern match inside the call,
the analyzer enriches it instead of adding another finding. Calls receive
conditional evidence when they occur beneath conditionals/loops/short-circuit
expressions. This describes source structure, not execution or reachability.

SHA-256 and SHA-512 remain inventory-only; HMAC call evidence identifies the
callee without claiming that a digest match proves an insecure MAC. All advice
still needs application-purpose and runtime-provider review. Text mentioning PQC
does not gain protection credit.

## Conservative fallbacks and limits

Lexical symbols distinguish imported APIs from parameters, catch bindings,
shadowed locals and similarly named functions from other modules. Reassigned,
multiply declared or conditionally initialized bindings are not resolved, even
for earlier reads that might be safe. Unknown algorithm values are not guessed.
This pass does not interpret sequential reassignment or merge branch states.

Potential mutation or escape of the provider object invalidates provider binding
evidence throughout that file, including captured aliases. Covered cases include
member writes/deletion, assignments through provider aliases, object/array storage,
exports, returns and passing the provider to unknown calls. Direct `eval` and
`with` also invalidate this evidence. These conservative checks can suppress valid
resolutions. They cannot prove the absence of external or runtime monkey-patching.
Existing pattern findings remain available for review.

There is no cross-module call analysis, cross-function argument/return propagation,
arbitrary dynamic dispatch, Web Crypto, CryptoJS, native-addon/provider verification,
or comprehensive asymmetric/symmetric/TLS API coverage. Captured stable lexical
bindings inside functions can resolve; function invocation is not established.

Files over 1 MiB or with parser failures keep pattern findings. Flow is bounded
by 50,000 visited AST nodes, 2,000 call expressions, 100,000 resolution steps,
20 binding/value recursion levels, 256-character constant values and bounded
evidence trails. On an analysis budget limit, partial resolved evidence is discarded.
CLI reports parser/size/budget failures as incomplete and exits 2. Unknown/unsupported
calls do not themselves mean the file scan failed. `unresolvedCalls` includes
ordinary non-crypto calls and must not be interpreted as missed crypto operations.

## Evidence and validation

Inventory schema 1.13 already supports per-location `dataFlow` and per-file `flow`
counters, so its shape/version is unchanged. `resolvedCallee`, `algorithm`,
`evidence`, `conditional` and method `bounded-javascript-static-bindings` explain
each supported resolution. `interproceduralCalls` remains zero. The new analyzer
version and flow evidence change review hashes; existing IDs for retained pattern
findings remain stable, and prior reviews can become stale.

Run `npm run test:javascript-flow`. The regression suite includes renamed imports,
CommonJS, constant/alias chains, HMACs, scope and mutation negatives, invalid digest
spellings, deterministic evidence, conservative limits, the web handler and the CLI.

The pinned real-source benchmark resolves both hash constructions in `etag` and
the HMAC construction in `cookie-signature`: 3/3 selected JS/TS operations now
have flow evidence, compared with 0/3 at `bbb5bd3`. All 12 selected operations
across the four-source benchmark remain discoverable. Run `npm run evaluate:real
-- --check --output benchmark.json` (set `QS_TEST_PYTHON` as needed). The report
retains JS flow counters and all finding sites. Labels remain agent-proposed,
independent review is pending, and these three calls do not establish general
language precision or recall. See [the quality gates](SCANNER_QUALITY.md).
