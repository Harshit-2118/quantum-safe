# Bounded ES-module analysis

The local CLI now uses `typescript-modules-4` to link supported JS/TS helpers
between files included in the scan. Project code is parsed and bound as data:
imports never cause project modules to load or execute. The compiler host only
sees the captured sources; it cannot search the filesystem, resolve installed
packages or read a tsconfig. Existing exclusions and symbolic-link rules still apply.

## Supported source links

- Relative ES named, renamed, default and namespace imports.
- Named local exports, default functions/expressions, renamed re-exports, export
  stars and namespace re-exports, when the requested export is unambiguous.
- Exact paths, unambiguous extensionless/directory-index paths, and `.js`/`.mjs`/
  `.cjs` references to matching `.ts`/`.mts`/`.cts` sources when the JS file is absent.
- Previously supported Node digest helpers, parameters, return values, callable
  aliases and constants across these links. This is not broad crypto API coverage.

For example, `helper.ts` exports a function that calls `createHash(name)`;
`app.ts` imports it and supplies `"m" + "d5"`. The CLI can add an MD5 finding at
the construction in `helper.ts` even though that line has no algorithm literal.
Evidence includes both source paths and the caller/function definition lines.
Type-only imports/exports never become runtime call evidence.

Resolution is deliberately conservative. Ambiguous files or export stars, import
cycles, missing/excluded targets, broken exports and parse failures remain visible
as issues. Script globals are isolated per file; globals supplied through HTML or
runtime loading are not linked. Case-sensitive resolution avoids choosing different
targets on different platforms; case-colliding input paths are rejected.

Potential mutation/escape of an imported module namespace disables project import
inference and provider evidence conservatively and records an incomplete graph.
Known stable named/namespace helper uses can resolve; arbitrary objects, class
methods and mutable module containers are not inferred.

## Explicit gaps

CommonJS **relative** require/export graphs, package resolution, package export
conditions, tsconfig/path aliases, dynamic imports and bundler plugins are outside
this pass. Single-file literal `require("crypto")` behavior remains supported.
Relative CommonJS boundaries and dynamic imports are reported as unsupported.
Bare package imports remain out of scope; they are not treated as analyzed
dependencies. An inventory needs separate dependency/runtime evidence.

Browser uploads still use per-file analysis; they do not yet carry a trustworthy
project directory graph. The project linker is a CLI capability. Neither source
linkage nor exit 0 establishes runtime execution or post-quantum protection.

## Limits and report contract

Capture is bounded to 64 JS/TS files, 4 MiB total and 1 MiB per analyzed file.
Import traversal is bounded to 16 levels. Existing value/helper/trace limits remain;
project AST/call/resolution/helper-expansion budgets scale by the file count up to
four times the single-file budgets: at most 200,000 AST nodes, 8,000 call expressions,
400,000 resolution steps and 2,048 helper expansion attempts. Caller chains remain
bounded to 32 per algorithm finding. Issue details are capped at 256 plus a limit
marker. Budget failures do not retain partial project-resolved evidence.

CLI `summary.incomplete` and exit 2 cover graph issues, parse/size failures and
limits. Resolved source facts from independent valid portions can remain visible
when dependencies are missing; read the incomplete scope before reviewing them.
Capture-limit fallback retains per-file observations and explicitly omits linking.

Inventory schema 1.13 remains backward compatible. Its existing optional flow
metadata now validates `flow.project`: captured-source hash, module count, issues,
incomplete flag and project aggregate counters. Counters under each file's `flow`
remain per-file; `project.aggregate` is the shared total and must not be summed
once per file. Counter attempts can include ordinary calls and repeated expansions,
and are not a crypto-recall denominator.

Cross-file findings use method `bounded-javascript-cross-module-flow`, path-bearing
evidence/caller chains and a `projectHash`. Changing included source or exclusions
changes that hash and can stale a review even when the call's existing finding ID
stays the same. No code or deployment changes are made by scanning.

## Reproduction and evidence

Run `npm run test:javascript-modules` for import/export variants, scope isolation,
ambiguity, mutation, limits, excluded dependencies, stable IDs/stale hashes, report
validation, the execution canary and the actual CLI. Prior alias/helper suites
remain separate regression gates.

`npm run evaluate:javascript-project -- --output modules.json` compares per-file
mode with a bounded two-file graph over QuantumSafe's actual `cli-evidence.ts`
and `migration-actions.ts`. It finds one SHA-256 construction with cross-file
caller evidence, versus zero cross-file sites in per-file mode. This strengthens
evidence for an existing inventory item; it is not a newly discovered vulnerability.
Omitted local dependencies intentionally keep this selected graph incomplete.

The [recorded local report](evidence/js-modules-source-2026-12-10.json) includes
source hashes, Git provenance, graph issues and both analysis-mode labels. It
records a dirty development checkout and does not claim comparison of two released
scanner commits. CI also generates a fresh report artifact against its checked-out
commit. Labels are agent-proposed; independent accuracy remains unmeasured.
