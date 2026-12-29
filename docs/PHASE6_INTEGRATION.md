# Phase 6 integration and remaining disagreements

The submitted snapshot was based on 08f3b73. The original validator reproduced the 47-path manifest and tree 3cc28ca993773e8cd604ee557d8f4a277b4d079c42a7486239c07630d2900bda. All six existing production inputs matched the expected before hashes on 5b55815. Historical evidence is retained as submitted. New results describe a separate integration run.

## Parser contract

TypeScript may build a JavaScript AST containing type annotations or interfaces before reporting JS-specific syntax errors. The scanner requests syntactic diagnostics using a compiler host with no target file access, emit, default libraries or dependency resolution. The empty program is cached per TypeScript implementation. Input trees remain per scan. The virtual project uses its own existing program. This checks TypeScript's JS syntax diagnostics. It is not a general ECMAScript conformance test.

An invalid input must not establish bound calls. Ordinary scans can still present unbound text. A type-only sibling import is tested in TypeScript and rejected in JavaScript. ConfigProof relocation tests copy the helper alongside scanner modules. The dedicated suite exercises JS, JSX, MJS, CJS, TS, TSX, MTS and CTS as well as mixed projects and optional inventories.

## Reproduction

Use an installed development-only copy with Node 24, locked packages, Python and the matching Go, JDK, OpenSSL and Chromium tools. Write receipts outside the source tree. Run the unified lanes in separate unchanged copies. Security on Windows needs an owner-only private scratch directory. ConfigProof needs the designated pre-ConfigProof comparison tree. Do not run against an evaluation collection.

    node --import tsx scripts/test-phase6-syntax.ts
    python -I -B scripts/phase6-installed-checks.py
    python -I -B scripts/run-unified-gates.py --lane focused --out ../fresh-focused
    python -I -B scripts/run-unified-gates.py --lane depth --out ../fresh-depth
    python -I -B scripts/run-unified-gates.py --lane release --out ../fresh-release
    python -I -B scripts/test-phase6-installed-linux.py

The compact runner returns nonzero when challenge suites disagree. The Linux command runs only on Linux. It validates three installed mixed CLI runs using 72 generated files and requires observed Python children. Sampled RSS can miss short processes and is not proof of an absolute upper bound.

## Dispositions

| Submitted gate or outcome | Integration evidence and limits |
|---|---|
| Parser 37-03 | Reproduced the erroneous parsed status. The repaired test receives parse-error. All 55 native scale controls pass. |
| Typecheck 43-01 and strict 43-17 | Use installed typecheck and full release receipts. Never substitute offline adapter exits. |
| Schema | Eight installed controls, including both scale CLI checks. |
| CommonJS, TypeScript, binding, flow | 79/79 binding seams, 39/39 family skeptic and 22/22 late skeptic checks pass. The original binding challenge remains 204/264 with 60 partial. |
| Node, WebCrypto, libraries, configuration | Optional 48/48, origin 42/42, receiver 14/14, reviewed family 60/60 and cross-review 32/32. ConfigProof development compatibility retains 72 challenge misses. |
| Challenge and first-look | Retain 368 pass, 39 fail, one skip on the original 408 family assertions. Mismatches include 18 recovery, 16 configuration and five TLS cases. The separate 33-case challenge retains four missing exact positives and two partial negatives that emitted no facts. These negative cases require parsed status in the original test. Do not count them as passes. |
| Regression, compatibility, browser, security, focused, ConfigProof, depth | Use the installed lane receipts alongside their original raw exits. Receipt compatibility is distinct from challenge accuracy. |
| Performance | Child observability is checked separately on Linux. The submitted timing pairs were on different bytes. No broad speed or process-tree memory improvement is claimed here. |

All 111 ordinary and 74 scaled installed development invocations were accepted. The exact site counts for optional source inventory remained 130 of 258 evaluated out of 315 eligible per mode. Two predictions added and three removed in each optional mode, with no net change to strict-site matches. Precision remains unknown. These are exposed development inputs. Independent human review remains pending.

The integration snapshot packaged for Phase 7 preceded the shared helper refactor. Reapply incoming diffs by checking before hashes. Preserve the current javascript-syntax.mjs and its import sites when resolving overlaps. Never overwrite newly integrated parser checks with older full files.

The historical CJS conflict input contains a type annotation in helper.cjs. Both the rejected JS path and its valid CTS counterpart participate in ambiguity detection. The original test requires that specific parse error and zero linked calls. An additional valid-JS twin must parse completely while still withholding the ambiguous link.
