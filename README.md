# QuantumSafe Scanner 🔬

**Post-Quantum Cryptography (PQC) Risk Scanner & Migration Advisor**

[Run a local example without cloning or npm](docs/phase12/FIRST_RUN.md) · Python 3.11+ and Node 24 · seven development files

**New contributor or coding agent?** [Read the engineering map](docs/ENGINEERING_START.md). [Start with the Phase 12 handoff](docs/phase12/README.md) for the complete development kit, reproducible 185-command baseline, known gaps, work order and review protocol.


Scan source code and configuration files for weak, quantum-vulnerable cryptographic algorithms and get actionable, NIST-aligned migration guidance — including a multi-factor **Quantum Readiness Score**.

Built with **Next.js 16 · TypeScript · Tailwind CSS 4 · shadcn/ui · Recharts**.

[Installation](docs/INSTALLATION.md) · [Contributing](CONTRIBUTING.md) ·
[Security reporting](SECURITY.md) · [License review](docs/LICENSE_REVIEW.md)

[Platform validation results](docs/VALIDATION.md)

### Development branch

The integrated scanner through Phase 11 and the Phase 12 engineering handoff are on
[development/kdf-inventory](https://github.com/Harshit-2118/quantum-safe/tree/development/kdf-inventory).
GitHub opens main by default. For an existing clean clone, switch branches before installing dependencies.

~~~sh
git switch development/kdf-inventory
npm ci --legacy-peer-deps
npm run scan -- tests/kdf-development --python-syntax python
~~~

The CLI tracks supported PyCryptodome calls, [PyNaCl key and nonce sources](docs/SCANNER_QUALITY.md#pynacl-key-and-nonce-sources), [bcrypt and Argon2
parameters](docs/SCANNER_QUALITY.md#password-hashing-parameters), and [PyJWT configuration](docs/PYJWT.md). The
[KDF inventory](docs/KDF_INVENTORY.md) covers selected Python and Node APIs.
[Cross-language AES inventory](docs/CROSS_LANGUAGE_AES.md) describes bounded Python, Node and Web Crypto evidence and review-authority limits.
These are static observations. Independent accuracy review remains pending.

Current priority: [scanner quality and language coverage](docs/SCANNER_QUALITY.md),
starting with Python and JavaScript/TypeScript. See the
[two-minute walkthrough](docs/SCANNER_DEMO.md) and reproducible pinned-source benchmark.
The [Depth inventory](docs/DEPTH_PROGRAM.md) adds a separate, opt-in Java
source parser and Python settings analysis. The default scanner still uses
pattern coverage for other languages. The Go adapter is experimental.
See the [integration notes](docs/FIELDPROOF_INTEGRATION.md) for verification
commands, evidence boundaries and known gaps.
The earlier [MVP acceptance ledger](docs/MVP_ACCEPTANCE.md) remains historical evidence. CLI inventory
schema 1.13 adds [migration action records, contract validation and restricted
redacted exports](docs/REPORTS_AND_ACTIONS.md). Independent reproduction and a
real deployed PQ migration remain explicit gates. The
[live pilot checkpoint](docs/PILOT_ACCEPTANCE.md) records deployed logging and
[verified live URL/no-store fixes](docs/LIVE_PRIVACY_ACCEPTANCE.md), with observed
runtime and scoped Chrome/API compatibility. The Render HTTP ingress and final
application-image digest remain blocked; full client/retention acceptance is open.

---

## Local project inventory

Run from this repository after installing dependencies. The CLI scans files locally.

```powershell
npm run scan -- "C:\path\to\your-project"
npm run scan -- "C:\path\to\your-project" --format json --output inventory.json
npm run scan -- "C:\path\to\your-project" --exclude tests --exclude fixtures --fail-on high
npm run scan -- --help
npm run test:cli
```

Each inventory entry includes the matched algorithm rule, severity, reason, suggested
replacement, example, and relative file locations. JSON output includes PQC mentions
and coverage details. The text report lists suggested changes and their locations.

Exit codes are 0 for completion, 1 for the requested severity threshold, and 2 for
errors or incomplete coverage. Empty projects, unreadable paths, oversized files,
binary or invalid UTF-8 inputs, and omitted long lines produce incomplete coverage.
The default file limit is 2 MiB, configurable up to 32 with `--max-file-mb`.

The CLI scans recognized source and configuration extensions. Dependency folders,
build output, VCS folders, lockfiles, credential configuration, and symbolic links
are skipped. Every skipped path is listed in the report. `--exclude` accepts a name
or relative path and can be repeated. Git ignore files are not interpreted.

The inventory reflects the bundled regex rules and requires review of each use.
PQC mentions require confirmation of active use. Python dependency and runtime
inventory, explicit TLS probes, and the OpenSSL staging recipe are available below.

Findings carry an assessment and a reason. SHA-256/SHA-512 mentions and literal loopback
or reserved test HTTP destinations are inventory observations. Dynamic HTTP hosts
and other rule matches require review. Private network HTTP still requires review.
The fail-on threshold considers findings requiring review. Inventory observations
remain in reports and are excluded from the readiness score. Severity reflects
rule metadata, while the assessment describes whether the match needs review.

## Provenance and review records

### Python syntax context

```powershell
npm run scan -- "C:\path\to\project" --python-syntax "C:\path\to\python.exe" --format json --output inventory.json
```

```sh
npm run scan -- /path/to/project --python-syntax python3 --format json --output inventory.json
```

Python syntax annotation is explicit and independent of runtime-package collection.
The selected interpreter runs a fixed AST and tokenization worker with isolation
and site initialization disabled. Source travels through a local pipe and is never
executed or imported. No Python interpreter is launched by a default source scan.

Schema 1.5 adds Python analyzer metadata and per-location syntax context. Parsed
comments, true module/class/function docstrings, and ordinary imports remain
inventory observations. Aliased imports retain their existing review assessment.
Calls, call arguments, executable string literals, and other code also retain their
existing assessment. Context identifies syntax and requires purpose review. Alias
resolution is supplemented by the bounded analysis described below.

Python AST byte columns and tokenizer character columns are converted to the
report's one-based UTF-16 columns. The parser version appears in each annotated
finding and its review evidence hash. Finding IDs retain the existing algorithm.

Files over 1 MiB, syntax errors, parser exceptions, interpreter failures, or the
five-second per-file timeout preserve regex findings. Requested Python analysis
with any such fallback produces incomplete coverage and exit code 2. The per-file
syntaxAnalysis status explains the fallback. Use a Python version compatible with
the scanned source. Run npm run test:python-context with QS_TEST_PYTHON set to the
interpreter path to exercise the Python fixtures.

### Python aliases and bounded value flow

With --python-syntax, schema 1.12 also records resolved-call evidence for supported
hashlib constructors, hashlib.new, and legacy MD5/SHA-1 digest selection in
hmac.new. Module imports, imported callables, and callable aliases are tracked.
Scalar string assignments, copies, and literal concatenation can identify a digest
argument at a later call, including name and digestmod keyword arguments.

Resolved calls include a canonical callee, algorithm, source location, bounded
import/assignment evidence, and a conditional-path flag. Calls hidden behind an
alias can add findings even when the call contains no literal algorithm name.
Existing overlapping regex findings receive the flow evidence to avoid duplicate
primary findings. Review evidence hashes include the new flow metadata.

Tracking is bounded and syntax-based. Parameters and local rebinding shadow
imports. Reassignment, deletion, unsupported mutation, and conflicting branch values
invalidate bindings. Equal values across both branches can be retained. Loop and
exception handling conservatively invalidate written names. Module-level function
bodies use stable module bindings and are reported as potential execution paths.

Nested closures, unsupported class protocols, comprehensions, lambdas, reflective imports, arbitrary
function returns, mutation through external functions, and invocation ordering require further
analysis. Import resolution follows source spelling, so provider identity still
needs runtime verification. Per-file flow counts report resolved calls and unresolved
algorithm selection on recognized providers. Other unknown calls are outside those
counts. Ordinary regex evidence is preserved throughout. A static inference requires
review of actual security purpose and runtime behavior.

Set QS_TEST_PYTHON and run npm run test:python-flow for alias and value-flow fixtures.

### Cross-function Python flow

The same option follows synchronous module-level functions within each Python file.
Supported inputs include positional and keyword arguments, positional-only and
keyword-only parameters, defaults captured at definition time, function aliases,
provider/callable parameters, and simple returned strings or callable aliases.
Nested calls can carry these values into supported hash/HMAC operations. No scanned
code is executed. This is value propagation for crypto inventory, not general taint
analysis of user input or secrets.

Calls at the same source location and algorithm are combined. Each finding's
dataFlow.callChains records caller and function-definition lines for contextual
invocations. Bounded evidence also records argument, return, and return-call lines.
Findings receive stable IDs. Review evidence hashes include the flow metadata.

Equal return values from both sides of a branch can form a summary. Partial early
returns, conflicting values, complex loop/exception returns, recursion, decorated
or async functions, generators, closures, variadic signatures, expanded arguments,
and functions with global/nonlocal or attribute/subscript writes do not supply
return summaries. Known provider or module mutation conservatively invalidates
affected bindings. Independent function-body observations remain
potential execution paths and do not prove a function was called.

The standalone file analyzer is limited to four active calls, 128 helper invocations,
and 20,000 visited statements, within the isolated-worker timeout and source limits.
Per-file flow metadata includes interproceduralCalls, skippedCalls by reason, and
limitReached. An exhausted budget marks the CLI report incomplete and returns exit
2. Skipped unsupported calls report a coverage limitation without discarding regex
evidence. Methods, runtime dispatch, and external side effects
require separate review. Run npm run test:python-interprocedural for regressions.

### Cross-module Python flow

The CLI also follows supported local imports between accepted Python source files.
It maps module.py, package/__init__.py, and namespace directories relative to the
scan root. Module aliases, imported function aliases, relative imports, package
re-exports, and supported exported string/provider/callable values can propagate
arguments and returns across files. Functions keep their defining module's globals.
The worker receives source strings from the existing scanner traversal. It never
imports application modules or reads additional files. Excluded files, symlinks,
and files outside the scan root cannot become import targets.

Cross-file findings remain at the actual crypto call. Evidence and call-chain edges
include source paths, caller lines, and function-definition paths. The report's
syntaxAnalysis.pythonProject records module count, import edges, resolved operations,
helper invocations, skipped-call reasons, and import coverage issues. Per-file flow
metadata records the operations and invocations attributed to that file. Skipped-call
reasons are aggregated in the project summary.

Flow evidence includes a projectHash of all supplied Python paths and normalized
source. Changing a caller, imported helper, or another supplied Python file makes
affected flow-backed review records stale, while unchanged sink identities remain
stable. This intentionally favors re-review when a dependency changes.

The project pass accepts at most 128 files, 1 MiB per file, and 4 MiB of JSON-encoded
source. It shares budgets of four active helper calls, 128 helper invocations,
20,000 statements, and sixteen nested import loads across the module graph. The
project worker has a ten-second timeout. A failed or oversized project pass falls
back to file analysis. Budget exhaustion, invalid paths, parse failures, cycles,
ambiguous module/export names, imports escaping the root, and known module mutation
mark the CLI report incomplete and return exit 2. Existing regex observations remain.

External or missing modules, unsupported exports, and wildcard imports are reported
as coverage limitations. Installed libraries, src-layout search-path configuration,
module __getattr__, runtime monkey-patching, and arbitrary import
side effects require separate review. This pass models source-declared imports from
the chosen root and does not establish runtime provider identity. It does not verify
end-to-end post-quantum protection. Run npm run test:python-modules for regressions.

### Python dynamic imports

With --python-syntax, the same bounded analysis recognizes importlib.import_module
and the built-in __import__, including imported aliases, callable copies, and the
builtins.__import__ spelling. Names can come from supported string assignments,
concatenation, arguments, or helper returns. Local modules use the existing accepted
source map. hashlib, hmac, importlib, and builtins have source-spelled provider
bindings when no supplied local module shadows them. No target module is executed
or imported by the scanner.

import_module supports absolute names and relative names with a known package
argument. __package__ is derived from each module's location under the scan root,
subject to normal shadowing and rebinding. Absolute __import__ calls support the
default globals/locals context, literal level=0, and literal list/tuple fromlist
arguments containing identifiers. An empty fromlist returns the top-level package; a nonempty fromlist
returns the requested module. This follows the documented
[import_module](https://docs.python.org/3/library/importlib.html#importlib.import_module)
and [__import__](https://docs.python.org/3/library/functions.html#import__)
return conventions.

The project summary and per-file flow metadata include dynamicImports entries with
the source path, line/column, importer, resolved module, status, and unresolved reason.
Text output also lists these entries. Findings carry bounded dynamic-import evidence
through supported calls and return values. Existing project hashes make saved review
evidence stale when a supplied loader or target module changes. A call analyzed with
different inputs may have both resolved and unresolved entries.

Unknown names, conflicting branch values, invalid argument combinations, expanded
arguments, unknown or wildcard fromlist values, custom globals/locals, relative __import__ levels,
and unavailable modules remain unresolved. Aliases shadowed by parameters, assignments,
or known importer mutation cannot establish an import. Names must use dotted Python
identifiers. Arbitrary object dispatch, importlib.util/spec loaders, custom import hooks,
sys.modules/sys.path manipulation, and installed plugin discovery require separate
review. An unresolved dynamic import is a coverage limitation and does not by itself
change the exit status. Cycles, graph ambiguity, known module/importer mutation, and
resource exhaustion continue to mark the report incomplete.

At most 256 distinct dynamic-import records are retained per analysis. Exceeding this
limit marks the report incomplete and returns exit 2. Existing file, graph, call-depth,
statement, timeout, and output limits still apply. The trusted worker program and
source data travel as separate fields on stdin to avoid Windows command-line limits.
Only the scanner-owned program is executed. Source strings remain AST input.
Run npm run test:python-dynamic for positive and negative fixtures.

### Python getattr dispatch

The source-only pass also resolves built-in getattr calls on supported module
bindings. It follows direct calls, builtins.getattr, imported aliases, callable
copies, known attribute-name strings and concatenation, and supported helper
arguments/returns. Combining getattr with a resolved dynamic import can identify
the actual crypto call across files. Looking up an attribute alone does not create
a crypto-operation finding.

For hashlib, the supported attribute set contains new and named digest constructors.
The hmac namespace supports new, importlib supports import_module, and builtins
supports __import__, getattr, setattr, and delattr. Local module lookups use supported
stable exports, which can include strings, provider/module bindings, and functions.
getattr does not import a child module merely because its source file exists.
Concrete class/instance bindings described below are also supported. Arbitrary
instances, descriptors, module __getattr__, and reflective magic attributes remain
outside this scope. Source spelling still requires runtime
provider verification.

Only two or three positional arguments are supported, consistent with the
[getattr API](https://docs.python.org/3/library/functions.html#getattr). A third
argument is ignored only when the requested attribute has a supported binding.
Otherwise the lookup remains unresolved. An absent entry in the scanner's partial
export map cannot establish that a runtime attribute is missing, so it never chooses
the default as an inferred callable. Unknown or conflicting names, unsupported
targets, keywords, expanded arguments, and non-identifier names also remain unresolved.

The project summary and per-file flow metadata now expose dynamicDispatch records
with source coordinates, target, attribute, status/reason, resolved value kind,
and whether a default was supplied. Text reports list these records too. Evidence
at supported crypto calls includes bounded getattr-dispatch steps and existing
cross-file call chains. Stable IDs and project-dependent review invalidation keep
the same conventions as other flow findings.

Parameters and local assignments can shadow getattr and its aliases. Known direct
attribute writes and built-in setattr/delattr calls invalidate tracked namespace
bindings and captured aliases conservatively. This also applies through supported
helpers. Known project/module/provider mutation marks the project report incomplete.
Unknown external mutation APIs, including custom monkey-patching helpers, still
require review. No object attribute access or scanned code is actually executed.

At most 256 distinct getattr-dispatch records are retained per analysis. Exceeding
the cap marks coverage incomplete and returns exit 2. Other file, project, call,
statement, worker, and output limits remain unchanged. Unresolved dispatch by itself
is a reported coverage limitation. Run npm run test:python-getattr for regressions.

### Python classes and instances

The same source-only pass now resolves concrete module-level Python classes and
instances. It supports ordinary bound methods, explicit unbound calls through the
class, staticmethod/classmethod decorators and their known aliases, class constants,
and stored method aliases. Imported, re-exported, dynamically imported, and getattr-
selected class/method bindings can cross files. Methods use their defining module's
globals and retain their lexical __class__ binding. No type is inferred solely from
an annotation or an unknown factory's return value.

Construction supports a default no-argument initializer or a straight-line __init__
with supported assignments, defaults, and positional/keyword arguments. Direct
assignments to the receiver's fields carry supported values into read-only methods.
Separate constructed instances have separate field state; aliases share receiver
identity. Unknown assigned fields shadow class methods/attributes instead of falling
back to a guessed class value. Unanalyzed receiver escapes during initialization,
complex control flow, receiver attribute chains/subscripts, and uncertain descriptor
writes do not establish a usable constructed instance.

Ordinary instance methods receive the instance automatically; class methods receive
the class; static methods receive no extra argument. Explicit class access to an
ordinary method remains unbound. These conventions follow Python's
[method data model](https://docs.python.org/3/reference/datamodel.html#instance-methods).
Only recognized built-in decorators establish these bindings. Properties remain
opaque and are never evaluated. Metaclasses,
class decorators (including dataclass), custom attribute/construction hooks, nested
classes, dynamic class-body statements, and arbitrary descriptors remain unsupported.

Non-constructor attribute writes, setattr/delattr, and escapes to unknown calls
conservatively invalidate known receiver state. Mutating methods do not supply
return summaries. Opaque descriptor reads and unknown getattr names that might select
one also invalidate receiver state. Known plain-class isinstance/issubclass guards do not themselves
invalidate receivers, but no branch type narrowing is inferred. External/global
side effects and runtime monkey-patching require separate verification.

JSON schema 1.11 adds classDefinitions with support reasons and methodResolution with
caller coordinates, class-definition paths/lines, attribute names, receiver modes,
and resolution status/reason. The text report lists member resolution too. These are
binding observations, not proof that a method ran or performed cryptography. Actual
supported crypto calls retain sink locations and bounded class-definition,
instance-construction, method-binding, field-initialization, and instance-field
evidence. Independent method-body observations remain potential execution paths.
Existing stable IDs and project-dependent review invalidation apply.

Each analysis retains at most 256 class definitions, 256 constructed instances, and
256 member-resolution records. Exceeding a cap marks the report incomplete and exits
2. Existing import, helper-call, depth, statement, worker, and output limits still
apply. Unsupported class/receiver behavior is exposed as a coverage limitation,
with regex observations preserved. Run npm run test:python-classes for regressions.

### Python inheritance and super

Known source-defined bases now participate in a bounded
[C3 method-resolution order](https://docs.python.org/3/howto/mro.html), including
multiple inheritance and diamonds. Inherited constants, constructors, and ordinary,
static, and class methods use the first definition in that order. An unknown or
opaque override blocks fallback to a known parent value. Inherited class methods
retain the concrete derived class as cls; method globals and lexical __class__
remain attached to the defining class/module. No class is created or imported by
the analyzer.

Both zero-argument super() and explicit super(Type, receiver) are supported when the
anchor and concrete receiver can be established. Lookup continues after the anchor
in the receiver's MRO, following the documented
[super semantics](https://docs.python.org/3/library/functions.html#super).
It does not read the instance dictionary. Known aliases and getattr-selected super
bindings can participate. Zero-argument calls require the method's lexical class
cell and current first argument; unrelated helper functions cannot borrow a caller's
frame. A one-argument unbound super, unknown/non-subtype receivers, shadowed super,
invalid call shapes, and reflective proxy attributes remain unresolved.

Inherited straight-line initializers and direct cooperative super().__init__ chains
can initialize the same tracked instance, including across modules and diamonds.
Every visited initializer is checked for supported writes and control flow. The
object.__init__ terminator is modeled with its binding-dependent argument count.
Branching expressions, unknown callbacks, expanded arguments, indirect initializer
callbacks through ordinary helpers, and complex initializer bodies cannot establish
complete receiver state. Unknown or incomplete initialization never restores stale
field values. Existing descriptor, receiver escape, and mutation guards still apply.

Schema 1.12 extends classDefinitions with source-qualified bases and MRO entries,
and methodResolution with the defining class as well as the concrete receiver class.
New superResolution records expose source coordinates, anchor, receiver, status,
and unresolved reason in both the project and per-file metadata. Text output lists
super resolutions too. Findings retain the crypto sink location, bounded
inherited-member/super-proxy/super-binding evidence, and existing call chains.
Changing a supplied base or overriding class invalidates review evidence through
the project hash. Mutation of a base invalidates dependent hierarchy lookups.

Unknown/unsupported bases, duplicate bases, inconsistent MROs, metaclasses, class
decorators, custom object hooks, and dynamic base replacement remain coverage
limitations. Unsupported classes retain explicit reasons and no claimed usable MRO.
The pass permits at most sixteen direct bases and 32 MRO entries including object.
At most 256 distinct super-resolution records are retained per analysis. Exceeding
these limits marks the report incomplete and exits 2. Existing class, instance,
member, import, helper-depth, statement, timeout, and output limits remain in force.
Run npm run test:python-inheritance for the regression suite.

### JavaScript and TypeScript aliases and value flow

The CLI and uploaded web files use `typescript-crypto-api-5` for
supported Node crypto digest calls and [selected crypto APIs](docs/CRYPTO_API_COVERAGE.md). Named/default/namespace imports, literal
CommonJS require, destructuring, callable aliases and basic string constants or
concatenation can add call-site findings beyond regex matches. Supported local
functions, arrows, function aliases and returned helpers propagate known arguments
and values with caller-chain evidence. Shadowed, reassigned
and uncertain provider bindings remain unresolved. See [supported APIs, examples,
limits and real-source evidence](docs/JAVASCRIPT_ANALYSIS.md).
Run `npm run test:javascript-flow` and `npm run test:javascript-interprocedural`
for the regression suites.

The CLI also links supported helpers/constants across captured relative ES modules.
Named/default/namespace imports and unambiguous re-exports gain path-bearing caller
evidence and project-bound review hashes. Missing, excluded, cyclic, ambiguous or
unsupported local module edges keep the graph incomplete (exit 2). CommonJS module
graphs, packages, aliases and dynamic imports remain unresolved. See
[limits and real production-source evidence](docs/JAVASCRIPT_MODULES.md).
Run `npm run test:javascript-modules` for the module suite.

The CLI annotates supported JavaScript and TypeScript files using the installed
TypeScript parser, without executing scanned code. JSON schema 1.4 includes
per-file syntax-analysis status and per-location context with a one-based UTF-16
column. Parsed comments and import declarations remain visible as inventory
observations. String values, call arguments, and other code retain their review
assessment. A call argument identifies syntax and requires confirmation of its
actual cryptographic purpose and provider.

Files with parser errors or more than 1 MiB of UTF-8 source retain the regex findings.
Unsupported languages also retain their existing assessments. The syntaxAnalysis
section records these fallback states. JS/TS parser/size failures and flow budget
limits make CLI coverage incomplete (exit 2). Uploaded web files share source
analysis; pasted text retains the shared pattern engine.

Finding IDs retain their existing algorithm. Review evidence hashes incorporate
syntax context and parser version when present, so previous JavaScript and
TypeScript decisions can become stale. Languages without annotations keep their
existing evidence hash inputs. Run npm run test:context for the syntax fixtures.

JSON schema 1.1 adds tool version, a SHA-256 fingerprint of the full rule set,
scan options, Git commit and dirty status before and after scanning, and hashes
of the scanned UTF-8 contents after CRLF normalization. Git failures are reported
as unknown. Files are read sequentially, so the report describes collected evidence
and does not provide an atomic filesystem snapshot.

Finding IDs use the qs1 algorithm. SHA-256 hashes the relative path, rule name,
matched text, normalized source line hash, and duplicate occurrence number. IDs
survive unrelated file additions and line insertions. Renaming a file, editing the
matched line, or reordering identical duplicates can change their identity.

```powershell
npm run scan -- "C:\path\to\project" --format json --export-reviews reviews.json --output inventory.json
npm run scan -- "C:\path\to\project" --format json --reviews reviews.json --output reviewed.json
```

Edit the separate review JSON to set decision to accepted or dismissed, with a
reviewer, reason, and ISO reviewedAt timestamp. Accepted means the finding applies
and keeps it actionable. Dismissed removes a current finding from the CLI failure
threshold while retaining its evidence. Unreviewed is the default. These are local
reviewer assertions, with no cryptographic authentication or verified migration claim.

Review stores are tied to the canonical local project path through a hashed
identity. Moving a checkout requires a new store. A whole-file evidence hash and
rule-set hash guard each decision. Changes make decisions stale and actionable
again. Unmatched records remain available for review. To renew a stale decision,
compare the new evidence, update its evidenceHash from the current report, and
record the new rationale and timestamp. Exporting reviews preserves old evidence
hashes so stale decisions cannot silently become current.

Review input is read-only. Review export creates a new file and refuses to overwrite
one that exists. Use a new export path to retain existing and unmatched records.
Malformed, duplicate, or foreign-project records fail with exit code 2. Review and
report paths are excluded from scanning. The review file can contain sensitive
reviewer information, so choose its storage and sharing deliberately.

## Python dependency and runtime inventory

Schema 1.2 adds Python declarations and optional runtime evidence. Scanning finds
requirements*.txt files, follows local requirement and constraint includes, and
records manifest paths, line numbers, hashes, normalized names, extras, version
constraints, and environment markers. Markers are retained without evaluation.
Constraints remain distinct from requirements. Include cycles, paths outside the
project, excluded includes, unsupported syntax, and unreadable manifests appear
as issues and produce incomplete coverage with exit code 2. Remote includes and
editable or direct URL dependencies require manual review. pyproject.toml and
lockfile dependency resolution are future capabilities.

```powershell
npm run scan -- "C:\path\to\project" --format json --python "C:\path\to\python.exe" --environment-id my-local-env --export-python-snapshot local-python.json --output inventory.json
npm run scan -- "C:\path\to\project" --format json --python-snapshot local-python.json --output imported.json
npm run test:python
```

Runtime collection is explicit. It starts the chosen interpreter with isolation
and site initialization disabled, runs a fixed metadata collector from a temporary
directory, and reads installed distribution metadata from that interpreter's
standard installation paths. It does not install packages or import application
packages. Custom site paths and editable installations can be absent. The snapshot
includes Python version, linked OpenSSL version, collection time, environment label,
all discovered exact package versions, and collection errors. Collection has a
15-second timeout. Runtime failures yield an incomplete report.

Collected snapshots have local origin. To import evidence collected in a container
build or deployment, use the same schema with origin image-build or deployed and
an accurate environmentId and collectedAt. The optional imageDigest must be a full
sha256 digest. These labels are user-supplied assertions. Import preserves them
without claiming deployment verification. Dependency versions from an imported
snapshot remain separate from source constraints. Transitive packages are retained
as supplied, without reconstructing the dependency graph.

Dockerfile FROM references are declarations. A floating tag does not establish the
resolved image digest. Unknown deployed runtime and image identities remain explicit.
Flask, Gunicorn, and PyYAML presence alone produces no PQC replacement advice.
Snapshot export creates a new file and refuses overwrite. No runtime collection or
network request occurs during a default source and dependency scan.

## TLS probes and connection map

Schema 1.3 includes source URL references, explicitly probed public endpoints,
and provider hops inferred from supported configuration. URLs are reduced to origins
so source query parameters are omitted. Tests, examples, disabled features, and
dynamic destinations still require human review. Each map entry records its evidence
status and known or unknown configuration owner and data types. A Render services
declaration adds the documented HTTP edge-to-application hop as an inference,
with a provider documentation link. It does not establish the deployed topology.

```powershell
npm run scan -- "C:\path\to\project" --tls https://example.com --openssl "C:\path\to\openssl.exe" --ca-file "C:\path\to\ca-bundle.pem" --format json --output tls-inventory.json
$env:QS_TEST_OPENSSL="C:\path\to\openssl.exe"
npm run test:tls
```

Only explicit TLS targets are contacted. The CLI accepts HTTPS origins, up to eight
targets, with no credentials, paths, query strings, or fragments. Probes run
sequentially. Each command defaults to a 10-second timeout, configurable from 1 to
30 seconds using --tls-timeout-ms. Captured command output is limited to 128 KiB.
No repository scripts or server configuration are executed by the probe.

OpenSSL first reports its version and supported TLS 1.3 groups. The normal handshake
uses the client's compatible defaults. A separate TLS 1.3 handshake offers only
X25519MLKEM768 when the client lists support. Certificate chain and hostname or IP
verification are required in both handshakes. Supply a CA bundle when the client's
default trust store is insufficient. Certificate validation is retained throughout.

Results distinguish validated negotiation, certificate failure, unsupported client
groups, network failure, timeout, protocol rejection, and unclassified failures.
Raw output, timestamp, connected address, client version, protocol, cipher,
negotiated group, and reported certificate signature algorithm are retained when
available. Missing fields remain null. A probe failure or unsupported client produces
incomplete coverage and exit code 2. A protocol rejection is a completed negative
observation. The source severity threshold remains independent of TLS results.

Verified hybrid key exchange requires a successful process, certificate validation,
TLS 1.3, and the actual X25519MLKEM768 negotiated group. This status describes that
connection's key exchange. Post-quantum certificate authentication and protection
of other hops require their own evidence. A single rejected handshake cannot
establish that a provider never supports PQC. The raw evidence and probe location
can vary between runs. The CLI does not infer deployment association from a URL.

The TLS tests always run parser and target-validation fixtures. With QS_TEST_OPENSSL
set to OpenSSL 3.5 or newer, they also start temporary local classical and hybrid
servers and verify successful trust, wrong-hostname rejection, untrusted certificate
rejection, and expiry rejection using a controlled verification time.

## Hybrid TLS migration staging

The first supported recipe uses OpenSSL 3.5.x on loopback staging. It captures
before and after TLS evidence, checks a classical-only client and HTTPS response,
restores the original configuration, and verifies rollback. An intentional failure
exercise tests the rollback path. Read the [recipe and runbook](docs/recipes/openssl35-hybrid.md)
for supported versions, scope, commands, and acceptance gates.

## Browser features

| Feature | Description |
|---|---|
| **141 catalog entries** | 127 pattern rules plus 14 semantic-only API rules; see [coverage and limits](docs/CRYPTO_API_COVERAGE.md) |
| **Quantum Readiness Score v2.1** | 5-factor heuristic (see below) with grade A–F, factor breakdown, HNDL exposure and deadline urgency; unverified PQC text earns no credit |
| **Migration Guide** | Per-finding modal with Overview / Fix / Threat Intel / Compliance tabs: original review guidance, evidence limits, technical references, and policy applicability |
| **Knowledge Base** | Browse all 141 catalog entries with live search, category & severity filters |
| **Language coverage** | Python has bounded digest and selected cryptography API flow; JS/TS have Node digest/API flow and bounded CLI relative ESM analysis; Java, Go, C#, PHP, Ruby, Rust and C/C++ have literal pattern coverage. See [coverage limits](docs/SCANNER_QUALITY.md) |
| **Exports** | JSON, CSV, SARIF, CycloneDX CBOM, and printable reports |
| **Finding triage** | Built-in offline analysis, with opt-in sharing to a configured model endpoint |
| **Test suites** | `npm test` — 62 assertions (rule integrity, multi-language detection, false-positive regressions, precision/recall/F1) · `npm run stress` — depth, size ladder up to 16 MB, hostile shapes, 1000-file batch, throughput benchmarks |

## 🚀 Quick start

**Prerequisite:** Node.js 20.9 or newer. [nodejs.org](https://nodejs.org)

```bash
npm ci --legacy-peer-deps
npm run dev
```

Open **http://localhost:3000**, paste code or drop files, hit **Scan for Weak Crypto**.

<details>
<summary>Other package managers</summary>

```bash
# pnpm
pnpm install && pnpm dev

# bun
bun install && bun dev
```
</details>

### Production build

```bash
npm run build
npm start          # serves on port 3000
```

### Run the test & stress suites

```bash
npm run lint          # ESLint
npm test              # correctness: 62 assertions (rules, accuracy, false positives, score)
npm run stress        # stress: 20 checks (depth, 256 KB → 4 MB ladder, hostile shapes, 300-file batch)
npm run stress -- --full   # adds the 16 MB / 352k-line monster file + 1000-file batch
```

`npm test` validates *detection quality* — precision / recall / F1 on a labeled corpus plus a lines/sec benchmark.

`scripts/stress-benchmark.ts` validates *depth, scale and speed* in 5 sections:

| Section | What it proves |
|---|---|
| **A · Depth** | 8 realistic multi-vuln files (Java/Python/Node/Go/C#/nginx/SSH/PHP) — every seeded vuln must be found, zero stray rules |
| **B · Size ladder** | Generated files 256 KB → 16 MB with a planted vuln every 100 lines — 100% recall, 0 false positives, throughput measured |
| **C · Hostile shapes** | 2 MB minified single-line bundle (skipped safely), 512 KB binary blob (no crash), 88-match dense line, unicode file |
| **D · Batch volume** | 300–1000 file batch through the full scan → aggregate → score pipeline |
| **E · Verdict** | Capacity statement + pass/fail thresholds — non-zero exit code on failure (CI-friendly) |

Run the stress suite on your target machine to record current performance and coverage.

## Source-code handling

The browser sends scanned text and files to the scanner server. Run the server locally to keep scans on your machine. The analyst offers offline triage on that same server. If an administrator configures `AI_BASE_URL`, `AI_API_KEY`, and `AI_MODEL`, selecting **Send to configured provider** sends the file name, matched text, and surrounding snippet to that endpoint. See `.env.example` for configuration.

## 🧮 Quantum Readiness Score v2.1

The score (0–100, grade A–F) is a weighted composite of five factors:

| Factor | Weight | What it measures |
|---|---|---|
| **Algorithmic Risk** | 35% | Severity-weighted deduction per unique vulnerable algorithm, amplified (capped) by usage frequency |
| **HNDL Exposure** | 20% | Share of weighted risk in *harvest-now-decrypt-later* exposed paths: key exchange, asymmetric crypto, transport protocols |
| **Migration Urgency** | 20% | Proximity of the earliest date stored in the matched rule metadata |
| **Crypto-Agility** | 15% | Fixed baseline: 40 with scored findings, 100 without them. Text references never raise it or establish runtime agility. |
| **Remediation Effort** | 10% | Migration surface breadth: unique algorithms × affected files |

**Grades:** `A` ≥ 85 Low Detected Risk · `B` ≥ 70 Prepared · `C` ≥ 55 Transitioning · `D` ≥ 40 At Risk · `F` < 40 Quantum-Vulnerable

A completed web scan with no scored findings can score 100/A **within its reported mode only**. It is not an all-clear. Partial or coverage-unknown web scans do not get a grade. Dependencies, runtime configuration, and network paths require separate evidence. See [report contracts and web coverage](docs/REPORTS_AND_ACTIONS.md).

In v2.1, PQC mentions—including comments, TODOs, documentation, strings and
executable-looking source—remain unverified inventory metadata and earn **no
readiness credit**. The same scored findings receive the same numeric score and
grade with or without those references. The five factor weights, reference-free
baselines and report fields are retained; scores that previously received a text
bonus may decrease. A 100/A result means no scored matches in the inspected input,
not verified post-quantum protection. Runtime/TLS verification remains separate.
Run `npm run test:scoring` for the direct, web API and CLI regression checks;
`npm test` includes them too.

## 🗂 Project structure

```
├── src/
│   ├── app/
│   │   ├── page.tsx                # Scanner UI + score dashboard + exports
│   │   ├── layout.tsx              # Root layout (offline-safe system fonts)
│   │   ├── globals.css             # Tailwind 4 theme
│   │   └── api/route.ts            # POST /api — scan endpoint (multipart: files[] / text)
│   ├── components/
│   │   ├── knowledge-base.tsx      # 141-entry browser (search/filter)
│   │   ├── migration-guide-dialog.tsx
│   │   └── ui/                     # shadcn/ui primitives
│   └── lib/
│       ├── crypto-rules.ts         # 141 catalog entries + types
│       ├── scanner.ts              # Regex engine (pre-compiled, line-level)
│       └── quantum-score.ts        # Score v2 engine
├── scripts/
│   ├── test-scanner.ts             # 62-test correctness suite (npm test)
│   ├── stress-benchmark.ts         # Stress & scale suite (npm run stress)
│   └── migrate-staging.ts          # Verified local migration and rollback
├── components.json                 # shadcn/ui config
└── package.json
```

## 🔌 API

```bash
curl -X POST http://localhost:3000/api \
  -F "files=@server.js" \
  -F "files=@nginx.conf"
```

Response: `{ findings[], summary{}, readiness{} }` — findings include the matched rule with `recommendation`, `fixedExample`, `realWorldAttack`, `migrationDeadline`, `businessRisk` and more.

## 🧠 Scope & disclaimer

The scanner flags **known weak / quantum-vulnerable** cryptography based on NIST SP 800-131A r3, NIST IR 8547, FIPS 140-3 / 203 / 204 / 205, CNSA 2.0, BSI TR-02102, IETF RFCs and community consensus. It is a *static pattern* analyzer: it reduces risk review effort but does not replace a full security audit.

## 📄 License

MIT — see [LICENSE](./LICENSE).

The independent evaluation detector stays frozen at `53c9027`.

For opt-in, source-only TLS configuration and the local privacy lookup, see
[Application TLS inventory](docs/APPLICATION_TLS_INVENTORY.md).

For opt-in cross-file TLS source evidence, run `npm run scan -- ./app --source-tls --source-tls-project --python-syntax python3`. See the [local multi-file example](docs/APPLICATION_TLS_INVENTORY.md#two-minute-inert-example).

For a local before/after review of saved reports, see [report comparison](docs/REPORT_COMPARISON.md) and [offline development verification](docs/IMPLEMENTATION_DEVELOPMENT.md).

For a local, opt-in explanation of equal-count changes in two saved reports, see [PolicyDiff](docs/POLICY_DIFF.md).
