# Python flow ownership and refactoring review

Phase 5 works on the approved source-only scanner snapshot; no accuracy
claims or heuristic changes are intended. This document describes lifetime
and mutation constraints, not Python runtime execution or an exhaustive
alias proof. The detailed AST/symtable receipt can be regenerated with
`python3 -I -B scripts/python-flow-architecture.py --baseline ../p5-baseline --candidate . --summary`.
The measurement code parses scanner-owned source and does not import it.

## Baseline architecture

The baseline `python-flow.py` digest is
`7b5cc4018c829770c136ddf8248ca8adb6295c6d2b43e4180bbe0949bc17b083`.
It has 5,517 physical lines; the inclusive `analyze_flow` AST span is
4,762 lines (298–5059) and contains 132 nested function definitions.
CPython's symbol table identifies 188 closure cells in the parent and
757 free-symbol occurrences in the nested definitions. The six explicit
nonlocal declaration occurrences cover `digest_name_index`,
`cross_module_escaped_names`, `jwt_steps`, `aes_order_steps`,
`exception_shadowed` and the inner back-edge `budget`.
The baseline analyzer and its nested definitions have 51 default-argument
expressions, none with AST Name loads. The AST inventory counts 177
captured-name syntactic mutation witnesses over 55 names and 2,678
decision sites; the maximum single callable's control nesting is 16.
These counts are definitions/statements and direct-body decision sites,
not cyclomatic complexity or a complete effect analysis. In particular,
nested callable and comprehension bodies, dynamic dispatch, aliases
through arguments, and callback calls need manual interpretation.

The largest baseline functions below the parent are `expression` (328
lines), `inspect_call` (291), `invoke` (241), `run_block` (197),
`aes_call` (192), `resolve` (159) and `define_class` (150).
Static lexical call edges form a 14-member dispatch SCC rooted around
`block`, `run_block`, `expression` and `invoke`; a six-member resolution
SCC connects `resolve`, `member`, `digest_selector_subscript`,
`safe_kdf_use`, `safe_kdf_name` and `safe_kdf_factory`.
The returned-closure authority/consumer checks form another two-member
SCC. The detailed receipt enumerates direct lexical edges by AST
coordinate and separates free symbols from direct-body Name reads.
These are source-level dependencies, not a claim about runtime call order.

## Ownership diagram

```text
Trusted scanner bootstrap (isolated -I -S, source bytes passed as data)
  ├─ isolated analyze_flow(text, tree) -> fresh runtime
  └─ ProjectFlow(sources) -> shared runtime, ordered module loads
       │                    ├─ calls / unresolved / skipped / coverage
       │                    ├─ receiver identities, invalidation and KDF
       │                    ├─ stack, methodFrames, contextTraces, rootedCalls
       │                    └─ shared steps / invocation budget
       └─ module analyze_flow: one owner per loaded path
            ├─ borrowed runtime aliases (not copies)
            ├─ lexical AST indexes + module caches, definitions/defaults
            ├─ JWT lexical state (per-module frames/counter/hazards)
            └─ block: fresh local path env, frame and exit join
                 ├─ expression -> resolve / classify / invalidate / emit
                 ├─ invoke: fresh inner env; shared stack frames (finally)
                 └─ branch: fork shallow binding maps, join continuing exits
  flow_result: collapse only matching stable sites; preserve evidence order
```

### State inventory

| Owner | Collections and lifetime | Identity, mutation, and cleanup |
| --- | --- | --- |
| One isolated run / one `ProjectFlow` | `runtime.calls`, unresolved site set, skipped counters, file-scoped coverage; `classes`, `instances`, invalid provider/class/instance/closure sets; material/nonce/reuse state; KDF dictionaries/dependencies/factories; iterator facts; cross-module mutation state and dynamic/class/method/super records | All modules in a graph borrow the same runtime-owned maps via `setdefault`; never duplicate these maps or clear invalidation on a module return. `flow_result` coalesces matching source sites and intersects consumer markers across modeled alternatives; its deduplication is not mere sorting. |
| Project graph | `sources`, `index`, `states`, `loading`, `issues`, `edges`, namespace escapes/provider roots, invalidated flag and declared-digest authority | Sorted supplied paths; no filesystem or sys.path authority. `load` admits only supplied strings, guards cycles/depth and removes `loading` in a finally block including parse failure. Later baseline declarations execute as scanner analysis callbacks, not target execution. |
| Module analysis | `definitions`, `defaults`, `call_values`, expression/await/iterator/dictionary snapshots, lexical parent/adjacency/name-write indexes, namespace roots, per-module closure authority and parser caches, method cells/modes/classes | Definitions and snapshots survive while project callbacks can invoke that module. Snapshot keys use `(id(env), id(node))`; identity of held env is checked where existing code does so. Path env and binding value objects are not deep-cloned. Keep exception/digest/cross-module lazy cache commits at their original budget boundaries. |
| Path/block analysis | Env map, history, abrupt exits, JWT frame and AES order frame | Fork binding maps only where already modeled; conservative merge across continuing paths uses identity, not evidence text. JWT option map alias identity is owned per frame and poisons shared nested mappings; a child frame begins empty. Block finally removes JWT/AES frames before AES order finalization. |
| Invocation | Shared stack, rooted-KDF marker stack, context trace stack and method frame stack; fresh `inner` binding env, supplied parameters/defaults | Argument evaluation order, constructor identity, recursive guard and unsupported-signature invalidation are coupled. Four corresponding stack entries are pushed before block analysis and popped in the existing finally order. Never promote an ambiguous return summary or reset shared invocation counts on return. |
| AES/order, JWT and lexical budgets | Runtime flow steps (20,000), call depth (4), invocation count (128); JWT lexical steps (20,000/module), bounded JWT mapping work/depth; AES order steps (4,096/module), plus existing bounded fact caches | `limitReached` is runtime-wide, even when a module-local sub-budget exhausts. The AES order lane uses its own reason path. Do not consolidate these into one resettable counter or change first-failure charging order. |

The existing finally blocks also restore branch tokens, expression branch
state, constructor initialization/entry sets, declaration-only mode and the
checking-KDF-factory set. Those are independent cleanup obligations; replacing
them with a shared all-purpose state bag obscures precedence and failure
semantics.

## Refactored seams and explicit interfaces

All production helpers remain in `src/lib/python-flow.py`, loaded by the
existing scanner-owned worker concatenation path. No import from another
module, generated helper body, ambient global cache or fallback analyzer is
introduced. The sole production writer applied each tranche in isolation;
the detailed before/after receipt reports the measured final AST count/span,
free cells, mutation witnesses and the five widest new interfaces. The
largest remaining work is the expression interpreter, invocation control,
and statement traversal. Changing their dispatch order remains higher risk
than changing a narrow helper.

| Seam | New owner or interface | Preserved invariants |
| --- | --- | --- |
| Pure syntax and source sites | Module helpers plus `SourceSites(lines, filename)` and `StaticSyntax()` | Bounded byte/integer/string values, exact span conversion from CPython UTF-8 bytes to UTF-16 coordinates, BOM handling, literal checks and match uncertainty; one identity-only unknown sentinel per module. |
| Lexical authority | `LexicalAuthority(parents, digest_subscript_names, integer_writes, project, runtime)` | Borrow read-only AST indexes and project state, own digest/sequence/namespace memoization, charge the original shared step counter. Cache positive/negative results exactly as before; a returned false result remains conservative. |
| Receiver invalidation and joins | `ReceiverState(runtime, classes, iterator_facts)`, `BindingJoins(iterator_facts, provider_roots, skip)`, `FlowDiagnostics(runtime, skipped, filename)` | All mutable project maps borrowed by identity. Receiver invalidation visits reachable objects/iterator facts; preserve the existing seen-set logic. Joins shallow-copy only where required, compare binding identities and keep original evidence order, mutate destination env in place. Diagnostics own file-scoped reporting, not lexical authority. |
| Resolution | `ImportedFunctionEscapes(tree, parents, runtime, unsafe_factories)`, `provider_member`, `resolved_binary` | Imported-function escape index is module-local; mark already-observed unsafe factory before budget cutoff, publish cache only after complete scan. Keep provider invalidation and byte/integer literal bound precedence. |
| API classification | `classify_kdf_options`, `consumer_evidence`, `call_display`, `AesInputs`, `classify_aes_method` | Preserve exact duplicate/expanded argument handling, callback order (including absent value lookups), trace order and source selector geometry. AES method classifier mutates a caller-owned copied configuration snapshot; publication and invalidation remain controlled by the caller. |
| JWT and AES lexical ordering | `JWTLexicalState`, `AesOrder(parents, sites, skip)` | Dedicated per-module frame stacks/counters; shared map aliases and result row identity; no reset on child invocation. JWT callback receives resolver explicitly. AES owner records actual row objects for ordered evidence updates, bounded window and one-time 4097 step reason. |
| Invocation | `bind_invocation_arguments` plus `InvocationFrame` | Argument grammar uses already-resolved inputs (no evaluation movement), alias-preserving captured defaults, shared four-stack cleanup in exact pop order on return/exception. Root still controls recursion, budget admission and return merge. |

The larger helper interfaces deliberately expose callbacks and caller-owned
collections rather than capture the entire analyzer. In the architecture
report the qualified interface widths count positional, positional-only,
keyword-only and variadic parameters including `self`; they are not a
request to minimize explicit dependencies by wrapping them in an opaque state
object. A relocated worker probe uses the exact existing project bootstrap
with trusted scanner bytes and a deliberately adverse scratch cwd. Its
successful native result does not certify the separate installed JS bundle.

## How to extend safely

Example: to cover a future lexical JWT options behavior, add an inert paired
fixture for the exact dictionary expression and its nearest escaped alias
counterexample; check `JWTLexicalState.literal`, `prepare` and `finish`
against their direct helper tests. The state object borrows the lexical indexes
and shared runtime limit bit; only it owns `frames`, `steps` and
`lexical_hazards`. `prepare` receives the binding resolver explicitly so
authority stays in the flow engine rather than the JWT lane. Do not add caller
proof or pass the whole module environment as implicit persistent state.
Run `python3 -I -B scripts/test-python-jwt-state.py --baseline ../p5-baseline`
and `python3 -I -B scripts/test-python-flow-seam-order.py`
and the differential/real-source harness on unchanged scoring before any
separate behavior change. Never execute fixture programs.

Small inherited backlog, separate from the refactoring acceptance:
- Static HMAC-SHA384 via `hmac.digest(key, msg, "sha384")` remains unresolved
  in this worker despite provider recognition. Do not enlarge the HMAC
  family map as part of refactoring or infer runtime support.
- Dynamic digest algorithms and alias escapes remain conservative. A known
  provider namespace with an opaque digest selector does not prove an
  algorithm.
- Missing installed TypeScript/browser stacks and any historical gate
  failures are qualification limits, not an excuse to edit old evidence pins.

Suggested next reversible sequence: (1) retain this baseline and direct state
tests; (2) split the remaining widest resolution/invocation decision blocks
one at a time, giving each helper explicit input and narrowly defined
effects; (3) re-run first-look differential, family, mixed/scale and privacy
controls after every tranche; (4) address independently reproduced product
misses only in separate reviewed changes with new expected evidence;
(5) qualify real installed and Windows routes before a release decision.
Human review remains separate.
