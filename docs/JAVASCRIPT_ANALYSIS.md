# JavaScript and TypeScript binding analysis

Analyzer `typescript-modules-4` runs automatically for `.js`, `.jsx`, `.mjs`,
`.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files in the local CLI and uploaded web
files. It uses the installed TypeScript parser and lexical binding checker with
an in-memory, single-source host. It does not load project modules, read project
configuration, install packages or execute the scanned code. Pasted text without
a language/file extension retains pattern-only analysis.

## Supported subset

The CLI additionally supports a [bounded relative ES-module graph](JAVASCRIPT_MODULES.md).
The single-file behavior below remains available for web uploads and isolated scans.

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
- Bounded local function declarations, function expressions, arrows and function
  aliases. Known literal/callable arguments, omitted-argument defaults and supported
  return values propagate in isolated lexical contexts, including returned closures.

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

For example, `function digest(name) { return hash(name); } digest("md5");`
adds MD5 evidence at the inner `hash(name)` construction, linked to the caller.
Two callers selecting different algorithms produce distinct algorithm findings
at that shared site. Repeated same-algorithm contexts merge their caller chains.
Supplied unknown arguments do not fall back to parameter defaults. Missing,
ambiguous or reassigned values are not borrowed from other invocations.

Helpers support expression-bodied arrows and blocks containing variable/expression
statements, local function declarations and a top-level return. Helpers with
control-flow statements, async/generator semantics, destructured/rest parameters,
spread arguments, receiver/`arguments` dependence or recursive cycles are not used
to infer return values. Known source calls remain candidates; this does not establish
runtime execution, reachability or application purpose.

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

CommonJS/package/dynamic module graphs and object/class method dispatch remain unsupported;
the CLI's relative ES-module subset is described separately. There is no
arbitrary dynamic dispatch, Web Crypto, CryptoJS, native-addon/provider verification,
or comprehensive asymmetric/symmetric/TLS API coverage. Captured stable lexical
bindings inside functions can resolve; function invocation is not established.

Files over 1 MiB or with parser failures keep pattern findings. Flow is bounded
by 50,000 visited AST nodes, 2,000 call expressions, 100,000 resolution steps,
20 binding/value recursion levels, 32 nested call-value evaluations, eight active helper frames, 512 helper expansion
attempts, 32 caller chains per algorithm finding, 256-character constant values and bounded
evidence trails. On an analysis budget limit, partial resolved evidence is discarded.
CLI reports parser/size/budget failures as incomplete and exits 2. Unknown/unsupported
calls do not themselves mean the file scan failed. `unresolvedCalls` includes
ordinary non-crypto calls and repeated analysis attempts, and must not be interpreted
as unique missed crypto operations. Namespace objects passed as helper arguments
remain provider escapes; supported callable arguments avoid that assumption.

## Evidence and validation

Inventory schema 1.13 already supports per-location `dataFlow` and per-file `flow`
counters, so its shape/version is unchanged. `resolvedCallee`, `algorithm`,
`evidence`, `conditional` and method `bounded-javascript-static-bindings` explain
each direct resolution. Cross-function evidence uses method
`bounded-javascript-interprocedural-flow` with `callChains` (caller and function
definition lines). CLI cross-file evidence adds path fields, a project hash and
method `bounded-javascript-cross-module-flow`. `interproceduralCalls` counts supported static helper expansions,
not runtime invocations. The new analyzer
version and flow evidence change review hashes; existing IDs for retained pattern
findings remain stable, and prior reviews can become stale.

Run `npm run test:javascript-flow`. The regression suite includes renamed imports,
CommonJS, constant/alias chains, HMACs, scope and mutation negatives, invalid digest
spellings, deterministic evidence, conservative limits, the web handler and the CLI.

Run `npm run test:javascript-interprocedural` for helper arguments, aliases,
returns, defaults, closures, context isolation, recursion/depth/expansion limits,
conservative provider handling and shared CLI/web output.

The pinned real-source benchmark resolves both hash constructions in `etag` and
the HMAC construction in `cookie-signature`: 3/3 selected JS/TS operations now
have flow evidence, compared with 0/3 at `bbb5bd3`. All 12 selected operations
across the four-source benchmark remain discoverable. Run `npm run evaluate:real
-- --check --output benchmark.json` (set `QS_TEST_PYTHON` as needed). The report
retains JS flow counters and all finding sites. Labels remain agent-proposed,
independent review is pending, and these three calls do not establish general
language precision or recall. That four-file checkpoint is historical.

The expanded five-file corpus adds unmodified `request/oauth-sign` at
`18a2513da6ba7a2c0cd8179170d7c296c7625137` with its Apache-2.0 license. Its shared
`createHmac(algorithm, key)` construction at line 4 receives SHA-1 from the helper
call at line 86 and SHA-256 from line 96. Neither inner algorithm was discovered
by `5f36524`; both now have separate caller evidence. The selected benchmark grows
from 12/14 to 14/14 algorithm-site labels, including two algorithm contexts at one
physical construction. This is not 14 independently executed operations or general
accuracy. The additional RSA signing API remains outside these selected digest/HMAC
labels and this analyzer's supported APIs. Source integrity and expected caller
lines are checked by `evaluate:real -- --check`. See [the quality gates](SCANNER_QUALITY.md).
