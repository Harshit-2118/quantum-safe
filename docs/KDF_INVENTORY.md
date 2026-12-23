# Development key-derivation inventory

Reviewer recruitment is deferred while scanner development continues. This
increment lives on `development/kdf-inventory`; the independent-evaluation detector
remains frozen at `53c9027`. No holdout source was opened or used for tuning.
The local personalized reviewer shortlist is not included in this change.

The bounded binding analyzers now inventory these source API attempts:

| Provider | Supported calls |
|---|---|
| Node crypto | pbkdf2, pbkdf2Sync, scrypt, scryptSync, hkdf, hkdfSync |
| Python hashlib (optional CLI syntax analysis) | pbkdf2_hmac, scrypt |

Existing import aliases, provider shadowing/mutation checks and supported helper
flow apply. Findings use `operation: key-derivation`, known-family evidence and
unverified key size. Schema 1.13 gains this optional operation enum value. Analyzer
versions are `typescript-kdf-8` and `python-kdf-13`. The catalog is now 136 entries:
127 pattern rules and nine semantic-only rules, not 136 regex detectors.

KDF calls are inventory-only and earn no protection credit or automatic migration
recommendation. They require review of password/key purpose, entropy, salt, digest,
work/memory factors, output length, consumers and runtime support. The initial inventory increment did not extract parameters; the development
parameter-analysis increment below adds bounded literal evidence and conditional
review notes. Successful execution, output-key tracking and whole-application
strength classification remain unverified. Dynamic parameters remain unknown.
Python cryptography/PyCryptodome KDF classes, Web Crypto deriveKey/deriveBits,
Argon2, third-party wrappers and promisified KDF callbacks are not modeled here.
Separate raw digest-pattern candidates still require purpose review; they are not
automatically dismissed or treated as proven password vulnerabilities.

`npm run test:kdf` covers the Node and Python entry points, aliases/destructuring,
supported helper flow, shadowed/reassigned/mutated providers, references and no
readiness-score credit. The pinned Node development workload adds three selected
labels at lines 226, 236 and 262. Current evaluation recognizes all 35 selected API
sites with zero proposed-routing mismatches and 17 passing negative spans. These
are development labels, not an independent or representative accuracy estimate.
The new expanded KDF label set has no separately executed before-run benchmark;
historical snapshots are preserved rather than presented as that baseline.

The refreshed current queue contains 191 candidates; its three new KDF candidates
have not received the prior 189-candidate implementation review. Independent
precision, recommendation accuracy and review remain pending/null. The 40-project
reservation and frozen evaluation/handoff identities remain unchanged.

API references: [Node crypto](https://nodejs.org/docs/latest-v24.x/api/crypto.html)
and [Python hashlib key derivation](https://docs.python.org/3/library/hashlib.html#key-derivation).
Source API recognition is distinct from secure deployment evidence.

## Literal parameters and purpose-aware review notes

The development analyzers now attach `dataFlow.kdf` to supported calls and print
KDF review notes in CLI text output. JSON schema 1.13 adds this optional object.
Versions: `typescript-kdf-parameters-9`, `python-kdf-parameters-14` and parameter
policy `kdf-literals-1`. Source configurations remain inventory-only and earn no
readiness credit, even when a conditional warning is present.

Direct numeric/signed integer and string literals provide digest, iteration and
output-byte values. Python supports positional/keyword parameters and byte-string
salts. Node supports direct scrypt option objects including cost/blockSize/
parallelization aliases; duplicates, conflicting aliases, getters and spreads
leave affected costs unknown. Variables, arithmetic and inferred runtime defaults
are not evaluated. Missing Python dklen or Node options therefore stay unknown.

API role is recorded as password-based derivation or HKDF key expansion; actual
password-storage purpose is always unknown. Function names, password variable names,
comments and TODOs do not establish application purpose. Unknown parameter names
are explicit. Salt contents are omitted from the new metadata; only literal status
and byte length are recorded. Existing source excerpts can still contain literals;
use the existing redaction workflow before sharing source-derived reports.

Review notes cover nonpositive iterations, invalid scrypt N/r/p, negative output
lengths and literal salts. Cost notes are conditional on password storage. The
OWASP reference was checked on December 16, 2026: digest-specific PBKDF2 counts and
all five listed r=8 scrypt N/p alternatives are encoded in the policy. Scrypt r
values outside that comparison are not declared weak. Reaching a profile does not
prove safety, adequate entropy, feasible memory use or production compatibility.
Resource limits/maxmem and HKDF output bounds are not validated by this version.
HKDF is not given password-work-factor or mandatory random-salt warnings; its
input entropy and application consumers need review. See [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [HKDF guidance](https://www.rfc-editor.org/rfc/rfc5869).

The existing pinned Node workload now checks PBKDF2's literal count/digest/output,
scrypt's explicit cost tuple and HKDF's digest/output, as well as conditional
warning presence. The workload is not treated as deployed password storage.
Development discovery remains 35/35 selected sites with 17 passing negative spans;
independent accuracy and recommendation metrics remain null. No holdout source
was opened, and the frozen detector/handoff identities remain unchanged.

## Bounded constant propagation and arithmetic

The development version now carries safe integer values and bounded string
constants through existing bindings and supported helper call contexts. It also
tracks Python byte-salt constants up to 256 bytes. Salt contents remain absent
from parameter metadata. The two original files in `tests/kdf-development` check
five propagated API configurations; the separate pinned development corpus remains
35/35 selected API matches with 17 passing negative spans. These are development
checks, not independent accuracy measurements.

Versions: `typescript-kdf-constants-10`, `python-kdf-constants-15`, and parameter
analysis `kdf-constants-2`. The optional schema object's evidence tag is now
`bounded-constants-and-arithmetic`. Earlier direct-literal-only limitations in this
document describe the prior increment. The CLI prints extracted parameter values,
unknowns and conditional policy notes; source excerpts may still contain literals.

Supported integer operations are addition, subtraction, multiplication, remainder,
unary signs and nonnegative exponentiation up to exponent 53. Every intermediate
must fit the signed JavaScript safe-integer range. JS division must have zero
remainder; Python integer division uses `//` with Python semantics. Python `/`,
floats, bitwise operations, arbitrary function evaluation, general object flow, spreads
and inferred runtime defaults are unsupported. Existing recursion and work budgets
apply; limited/ambiguous analysis is not safety evidence.

JavaScript writes invalidate affected compiler bindings. Python KDF analysis
conservatively excludes names written repeatedly anywhere in the captured file,
global/nonlocal-mutated names and dependencies traced through those assignments.
This can lose evidence for otherwise unrelated scopes; it does not implement
complete Python control-flow or mutation analysis. Runtime or branch-dependent
values remain unknown. A stable alias or digest string can be propagated; an
unknown parameter is never replaced with a guessed default.

Caller-specific source evidence is preserved when a context-free pass has unknown
parameters. Conflicting modeled callers produce unknown aggregate parameters;
no single caller is silently chosen as representative. Original source/caller
traces remain available. This is source interpretation, not proof that a helper
executes or that password storage is the application's purpose. The policy checks,
readiness-credit behavior, frozen baseline and unopened holdout are unchanged.


### Bounded options objects and dictionaries (2026-12-16)

Node scrypt options now support private single-assignment `const` objects, simple
alias chains and shorthand fields (`{N,r,p}`). Numeric fields retain bounded
constant/arithmetic analysis. Python supports direct or single-assignment same-scope
dictionaries unpacked with `**` into hashlib KDF calls, including simple aliases.
In this initial increment, dictionary values were limited to expression-local
constants/arithmetic. The next checkpoint below adds captured named constants.
Explicit Python arguments continue to support the existing constant analysis.

Objects must be referenced only by their private alias chain and the one analyzed
call. Mutation, other calls, returns, exports, reassignment and branching are
conservatively unsupported. Cross-module objects, helper object arguments, getters,
computed JS keys, nested spreads and Python dictionary expansion stay unknown.
Duplicate Python keys/keywords invalidate dictionary extraction; duplicate Node
fields or conflicting option aliases leave that parameter unknown. No runtime
defaults are inferred. Evidence adds `kdf-options-object` or
`kdf-options-dictionary`; analyzer identities are `typescript-kdf-options-11` and
`python-kdf-dictionaries-16`. The parameter schema and readiness behavior are unchanged.

Development fixtures exercise both alias forms. Regression coverage includes
mutation through aliases, escapes, getters, spreads, duplicates and reassignment.
These are authored development cases, not independent accuracy measurements.
The 40-project holdout remains unopened and independent review remains pending.


### Python dictionary constant capture (2026-12-16)

Python hashlib KDF dictionaries now resolve stable integer, digest-string and
byte/string salt constants, aliases and the existing bounded arithmetic operations.
Values are captured while traversing each dictionary entry at construction time;
they are never looked up again in the environment at the later KDF call. Numeric
and string origins plus `kdf-dictionary-constant` remain in bounded source evidence.
Only salt length/literal status is reported, never salt or password contents in
KDF metadata. General source excerpts retain their existing behavior.

Each unknown or unsupported dictionary value leaves its own parameter unknown;
other known fields remain available. Whole-object safeguards still reject
mutation/escape, duplicate keys, spreads and conflicting keywords. Named object
aliases must be defined before use and share the supported statement scope.
Repeated writes anywhere in the file, global/nonlocal writes and unresolved
shadowed names remain conservative unknowns, even when a runtime snapshot might
be safe. Calls, property/subscript reads and assignment expressions inside values
are unsupported. Snapshots are isolated by analysis environment; helper caller
contexts merge conservatively and disagreeing values remain unknown. Environment
copies without a captured snapshot may lose evidence rather than guess a value.
Existing depth, safe-integer, 64-entry dictionary and work limits still apply.

Analyzer identity: `python-kdf-dictionary-constants-17`. Parameter schema, policy
thresholds and readiness credit are unchanged. Regression tests cover creation
order, later bindings, scope shadowing, branches, reassignment, helper contexts,
redaction, invalid types, overflow and mutation. The development Python scrypt
fixture now uses named `N` and `LENGTH` inside an aliased dictionary; a CLI module
fixture exercises a captured imported constant. No target source is executed.
The frozen baseline stays unchanged, the 40-project holdout remains unopened,
and independent review remains pending.


### Bounded object spread and dictionary unpacking (2026-12-16)

Node scrypt options support resolved object-literal spreads (`{...base,p:5}`),
including the existing private const alias chains, shorthand and bounded constants.
Python hashlib KDF dictionaries support resolved dictionary-literal unpacking
(`{**base,"p":5}`), with construction-time captured values. Nested resolved copies
are supported. These extend the earlier spread limitations described above.

Copies merge left to right: a later known property or unpacked mapping overwrites
the same key. Conflicting Node option aliases (`N` and `cost`, etc.) remain unknown.
Repeated explicit keys within one literal remain conservative unknowns under the
existing duplicate-key policy. Python function-call `**` arguments have different
semantics: duplicate keywords across call arguments remain invalid/unknown; they
are never merged as dictionary overwrites.

An unresolved spread/unpack source makes the whole options mapping unknown, even
if a later field could overwrite some keys. Mutation, escapes, dynamic keys,
accessors, unsupported source expressions and cross-module object flow stay
unsupported. Node rejects prototype setters and accepts source bindings only along
the analyzed private alias/spread path; extra uses can conservatively lose evidence.
Python allows scalar dictionary copies while retaining the existing mutation and
escape guards. No target code or getters are executed. Copies retain source value
provenance and no runtime defaults or protection credit are inferred.

Expanded mappings are capped at 64 keys. Node also caps literal/spread recursion at
20; alias and overall work budgets remain active. Python uses bounded snapshots,
alias depth and its overall work limit. Analyzer identities:
`typescript-kdf-spreads-12` / `python-kdf-unpacking-18`. Parameter schema unchanged.

Regression tests cover overwrite order, nested copies, constants, aliases,
mutations/escapes, unknown sources, duplicate call keywords, cycles and limits.
Both authored development scrypt fixtures now use a spread/unpack plus aliases.
The 40-project holdout remains unopened and independent review remains pending;
the frozen evaluation baseline is unchanged.


### Cross-function options inputs and forwarding (2026-12-16)

Supported source helper calls now carry Node scrypt options objects and Python
hashlib KDF dictionaries into named parameters, through simple aliases and onward
helper calls. Helpers can use the captured mapping directly or copy it with the
supported spread/unpacking forms. Python explicit named helper arguments are also
supported. Mapping values retain bounded scalar evidence from construction/capture;
call chains connect caller configuration with the KDF site. No target code runs.

Static reference checks reject mapping mutation, property writes, unknown calls,
unsafe aliases and other escapes, including a mutation/escape after the KDF call.
The existing helper signature/control-flow/recursion guards still apply. An
unresolved actual caller or disagreeing modeled callers leaves aggregate
parameters unknown. Context-free body inventories and helper expansions rooted in
unbound parameters do not override evidence from modeled source callers. Internal
context state is removed from the public Python worker result.

This increment covers helper **inputs and forwarding**. Factory-returned objects
and dictionaries remain unknown: safe return summaries need additional escape and
lifetime analysis. General container reads/writes, destructuring, dynamic dispatch,
unmodeled signatures and general cross-module mutable object flow are not covered.
Python name/reference checks are file-wide and can conservatively lose evidence
when separate scopes reuse names. Existing call budgets (JS depth 8 / Python depth
4), alias/object limits and overall work limits remain active. Unknown is never a
runtime default, purpose inference or protection credit.

Analyzer identities: `typescript-kdf-helper-options-13` and
`python-kdf-helper-dictionaries-19`; parameter schema unchanged. Regression tests
cover direct inputs, forwarding, keyword arguments, aliases/copies, conflicting and
unknown callers, mutation/escapes, caller provenance and unsupported factory
returns. Both authored development scrypt fixtures now forward options into a
helper and contain a source-only caller that scanner tests never execute.
The frozen baseline stays unchanged, the 40-project holdout remains unopened,
and independent review remains pending.


### Factory-returned KDF mappings (2026-12-16)

Supported local factories can now return Node scrypt options objects or Python
hashlib KDF dictionaries. Literal returns, simple local mapping returns, captured
constant arguments, aliases, nested factory wrappers and spread/unpacking copies
are resolved within the existing helper model. Factories can feed KDF calls
directly or feed the helper-input/forwarding path. The earlier factory-return
limitation above describes the prior checkpoint.

Return summaries require supported uses of the factory and its call results.
Static checks reject unknown consumers, callable aliases, mutation of returned
values or aliases, escapes inside the factory, recursion and unsupported return
control flow. This is deliberately conservative: one unsupported consumer can
make every source use of that factory unknown. JavaScript exported factories are
excluded. Python factory summaries are restricted to direct calls of undecorated,
synchronous module-level functions; method factories and nested definitions stay
unknown. General runtime reflection, external callers and mutable cross-module
object lifetimes are not verified by this analysis.

Construction-time scalar evidence and `kdf-factory-return` connect returned values
to factory callers. JS retains bounded factory call chains; Python retains bounded
return-call/source evidence. Evidence limits preserve dictionary construction and
factory-return markers where these are combined. Conflicting/unknown caller
configurations remain unknown; no default, purpose or protection credit is inferred.
The existing safe-integer, 64-key mapping, alias, recursion and work budgets apply.
Analyzer identities: `typescript-kdf-factories-14` / `python-kdf-factories-20`.
The report schema and policy thresholds are unchanged.

Both authored development scrypt fixtures now use factory → alias → helper paths.
Regression tests include return forms, constant inputs, copies, wrappers, caller
conflicts, mutations/escapes, getters, decorators, callable aliases, unknown inputs
and recursion. Scanner tests parse these files and never execute target code.
The frozen baseline stays unchanged, the 40-project holdout remains unopened,
and independent review remains pending.


### Cross-module KDF mappings (2026-12-16)

The existing captured local-module graphs now carry supported Node scrypt options
objects and Python hashlib dictionaries across files. This includes named imports,
renamed imports, namespace member access, supported re-exports, imported helper
inputs and factory-returned mappings. Source constants, aliases, spread/unpacking
and caller reconciliation retain their existing bounds. Authored six-file
fixtures in `tests/kdf-module-development` exercise mapping and factory → caller →
helper paths in both languages. No target modules are imported or executed.

JS validates source bindings and captured importer aliases together, including
namespace members and named re-exports. Writes, unknown consumers and escaping
aliases in another captured file invalidate mapping evidence. Exported mappings
and named factories can now participate in a resolved project graph; single-file
export restrictions remain conservative. Computed/dynamic namespace paths and
unsupported module forms can lose evidence rather than guess a target.

Python uses project-shared mapping identities, copy dependencies and factory
origins. An unsafe importer discovered after an earlier call invalidates the
relevant mapping-derived parameters in final reporting. Source export references
and destination helper parameters are checked in their owning modules. Internal
identity/dependency fields are removed from emitted worker results. Namespace
escapes, mutated exports and unsupported factory consumers remain unknown.
If the captured Python graph has import issues or module invalidation, mapping-
derived KDF parameters are conservatively discarded; explicit fields at that call
may also become unknown. Independently resolved positional-only KDF calls are not
reclassified by this mapping gate.

Scope remains supplied source, not arbitrary external/runtime consumers.
CommonJS module boundaries, unsupported path aliases/dynamic imports, missing or
excluded dependencies, ambiguous exports and cycles do not gain trusted mapping
summaries. Python methods/decorators and general mutable object lifetimes remain
outside this factory model. Existing graph-size, recursion, alias, safe-integer,
64-key mapping and work limits apply. Unknowns never grant protection credit or
supply runtime defaults/purpose. Analyzer identities: `typescript-kdf-modules-15`
and `python-kdf-modules-21`; report schema and policy thresholds unchanged.

Regressions cover both source languages, namespace and named imports, aliases,
re-exports/packages, factories, helper forwarding, provenance, late mutation and
escape in another importer, graph ambiguity, missing modules, type-only imports
and cycles. The frozen baseline stays unchanged, the 40-project holdout remains
unopened and independent review remains pending.

### CommonJS KDF options (2026-12-17)

Project scans follow literal relative require calls to local data modules with
optional const declarations and a single final module.exports, exports.name or
module.exports.name assignment. Direct use, const bindings, named members and
renamed destructuring are supported. The kdf-commonjs-import trace connects
the call to the defining file. Scans never execute the module.

This support is limited to static configuration. Dynamic loaders, mixed ESM consumers, ambiguous resolution and unsafe uses can leave
parameters unknown. Use explicit .cjs extensions. Only captured consumers are
checked. No readiness credit is added. The development fixture includes a
CommonJS pair alongside the Python and TypeScript examples. Independent review
remains pending and the reserved holdout remains unopened.

### CommonJS scrypt factories (2026-12-17)

Local literal require calls can now link a direct or named factory export to
a synchronous function or arrow. Supported factories return a fresh object
literal directly or via local const bindings. The scanner follows scalar
arguments and bounded arithmetic and records the return site and caller.
Named destructuring with renaming and passing the result to a supported helper
are covered. Analysis uses captured source only.

The module must have a single final export assignment. Shared returns,
conditional returns, async factories, calls inside the factory, getters,
mutation and unknown consumers can leave configuration unknown. An unsupported
use in another captured importer can suppress the entire module summary.
No readiness credit is added. Independent review remains pending.

## Bounded Python control-flow coverage

The CLI inventory contract remains 1.13. If optional Python analysis indicates an
unresolved provider binding at a continuing control-flow join, the existing
`skippedCalls` map carries the bounded reason `control-flow-binding-join`.
When an unsupported compound exit prevents safe continuation, the map instead
carries `control-flow-unmodeled-exit`. When bounded loop paths cannot justify a
modeled provider binding the map can carry `control-flow-loop-state`. A bounded
homogeneous iterable of justified provider aliases can retain one bound operation
site; mixed/unsupported iterable targets that lose modeled evidence carry
`control-flow-iterator-target`. No iteration count or execution is inferred. Any of
these reasons makes the CLI use its existing
incomplete coverage status and exit 2. It does not
turn a regex-only finding into a resolved operation, and old analyzer reports
are not retroactively relabeled.

Ambiguous general helper/class/module bindings can be reported as
`control-flow-unresolved-binding` without by themselves making the CLI
incomplete. These are outside the trusted provider binding summary; neither
the absence of an operation nor a regex-only match proves runtime behavior.
The analyzer version changes; existing Python reviews may need renewal on rerun.
