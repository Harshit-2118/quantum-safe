# Scanner quality and coverage

Updated December 10, 2026. Scanner quality is the active priority, starting with
Python and JavaScript/TypeScript. Further Hex Quirky application fixes and the
next deployed PQ migration are deferred while this work progresses. Existing
provider, image identity, client and independent reproduction gates remain open.

## What is supported today?

| Surface | Current evidence and implementation | Important missing coverage |
|---|---|---|
| Python source, optional `--python-syntax` | AST classification and bounded import/alias/value/function/module/class/inheritance analysis, supported digest APIs and selected cryptography key-generation/AEAD APIs; project code is never executed | Broad semantic coverage of cryptography/PyCryptodome asymmetric, symmetric, X.509 and TLS APIs; arbitrary dynamic behavior; complete call graphs and purpose inference |
| JavaScript/TypeScript source | Parsed context, aliases/constants and local helper flow; CLI adds bounded relative ES-module imports/exports with project hashes; selected Node key-generation/AEAD/signature APIs | CommonJS/package/dynamic module graphs, sequential reassignment/branch merging, object/class methods, comprehensive Node crypto and Web Crypto operations; web uploads remain per-file |
| Java, Go, C#, C/C++, Rust, PHP, Ruby | Literal patterns demonstrated by short regression examples | Language-specific parsers, symbols/types, dependency resolution, flow and independently measured repository accuracy |
| Other accepted source/config extensions | File discovery and matching patterns where applicable | Acceptance of an extension does not establish semantic language support; framework/config interpretation is incomplete |
| Dependencies and runtime | Python declared requirements, supplied snapshots and explicit runtime inventory | Comparable resolved/transitive crypto inventories for npm, JVM, Go, .NET, Rust and other ecosystems |
| Deployed TLS | Explicit endpoint probes with certificate validation and negotiated-group evidence where supported | Full application path discovery, every client/provider hop and certificate-signature migration; source text cannot prove negotiated protection |

Python analysis is opt-in in the CLI and requires an explicitly selected interpreter.
The web handler does not run the Python analyzer. Pasted text has no declared
language and retains conservative pattern results. JS/TS parse failures retain
findings; this does not make the parse complete. The web surface still needs the
CLI's full coverage/omission reporting. No-findings and score 100 are not evidence
that all cryptography was discovered or that an application is PQ-protected.

## Reproducible real-source starter benchmark

The initial starter used four unmodified, pinned source files (921 lines) from Django, Requests, etag and
cookie-signature supply 12 selected digest-construction labels. Upstream commits,
Git blob hashes, source locations, license files and Requests' NOTICE are retained
in [the manifest](../tests/real-sources/manifest.json). The runner verifies source
bytes against the upstream Git blob before scanning and collapses overlapping
generic/API rules at the same algorithm and line. This starter uses one labeled
construction per algorithm/line; it does not evaluate multiple same-line calls.

| Run | Python operations | JS/TS operations | Total discovered | Missed |
|---|---|---|---|---|
| Baseline scanner `a443284` | 8/9 | 3/3 | 11/12 | SHA-512 construction in Requests |
| After SHA-512 inventory fix | 9/9 | 3/3 | 12/12 | None among these selected labels |

The baseline and current JSON reports preserve all finding sites and non-operation
references. The current report also includes Python's unresolved/skipped flow
counters and limit flags; these count more than cryptographic operations and are
not an accuracy denominator. Zero unresolved counters do not establish complete
traversal: Requests has zero flow-resolved calls in this run, while its five
labeled constructions are discovered through patterns. The reports make no precision or false-recommendation claim. The labels were
proposed by the implementing agent; **independent label review is pending**.
This is a development set selected after inspecting the code, with no holdout.
12/12 is not 100% language accuracy, an independent evaluation, or a 95% product gate.
The existing 20-sample synthetic accuracy corpus remains a separate regression
check. Neither sample establishes accuracy on arbitrary repositories.

The next JS/TS increment, `typescript-bindings-2`, adds lexical binding and constant
evidence to the two etag hash constructions and cookie-signature's HMAC construction:
3/3 selected JS/TS operations now have resolved evidence, versus 0/3 at `bbb5bd3`.
Total discovery remains 12/12; this is stronger source evidence, not a new broad
accuracy measurement. Current reports include separate JS flow counters. See
[the supported subset and limitations](JAVASCRIPT_ANALYSIS.md).

`typescript-interprocedural-3` expands the development corpus to five source files
(1,067 lines). OAuth-sign adds two algorithm contexts at one shared HMAC construction.
On this expanded set, `5f36524` discovers 12/14 algorithm-site labels; the new analyzer
discovers 14/14, with expected SHA-1/SHA-256 caller lines verified. Three original
JS/TS labels and both new labels have binding/flow evidence. The extra fixture is
Apache-2.0 with its source commit/blob hash and license preserved; it is never
executed. The prior baseline stays intact, while `interprocedural-baseline.json`
records the expanded before run and `current.json` records the after run.
This remains an agent-proposed development set with no independent accuracy claim.

`typescript-modules-4` adds a separate [production-source module check](JAVASCRIPT_MODULES.md):
one existing SHA-256 construction gains callers from another real QuantumSafe file,
versus zero cross-file sites in per-file mode. The two-file graph deliberately
reports omitted dependencies as incomplete. It does not alter the 14 selected
algorithm-site labels or establish broader precision/recall. Synthetic module
regressions cover new discovery through imported helper arguments and constants.

The baseline exposed a missed inventory item, now fixed by an authored SHA-512
rule and Python alias/factory resolution. SHA-512 stays inventory-only and earns
no protection credit; its presence alone does not justify replacement. Django
cache hashes and Requests HTTP Digest operations both use `usedforsecurity=False`.
That flag is not a reliable purpose classifier. Their MD5/SHA-1 operations remain
reviewable; automatic purpose classification and recommendation accuracy are open.

After installation, with Python 3 available:

```sh
npm run evaluate:real -- --output benchmark.json
npm run test:quality
```

The runner defaults to `python`. Set `QS_TEST_PYTHON` to the chosen interpreter
(`$env:QS_TEST_PYTHON='C:\path\python.exe'` in PowerShell, or
`QS_TEST_PYTHON=python3 npm run test:quality` on Linux). No target code is executed
and the benchmark makes no network requests. `--check` fails if a labeled operation
is missed; unknown/new findings remain visible and are not silently scored as false
positives. Python parser failures and altered source bytes fail the run.

## Path toward a credible 95% target

This is a new quality track following the earlier frozen MVP checkpoint. It does
not reopen claims that the pilot's privacy fixes completed a deployed PQ migration.

| Checkpoint | Work | Acceptance gate |
|---|---|---|
| Q1: truthful baseline | Preserve scoring regressions; pin real source/license provenance; publish every selected miss and untriaged reference; document language maturity | Current starter and regression checks pass; independent accuracy explicitly unknown. Engineering work delivered, independent labels pending |
| Q2: independent evaluation | Agree on inventory and review labels before tuning; have a different developer review labels and disagreements; reserve entire repositories as unseen holdout | At least 20 distinct projects, 200 positive operation sites and 100 negative/context cases **per priority language** across common crypto families; provenance, reviewer identities and exclusions published. Minimums are planning gates, not statistical proof |
| Q3: deepen Python + JS/TS | JS/TS imports, aliases, immutable constants, shadowing/mutation and bounded flow; Python crypto library operations beyond digests; classify operation purpose conservatively | Tests include aliases, wrappers, generated/unsupported input, monkey-patching and ambiguous values. Every unsupported/limited analysis is visible; recommendations require purpose evidence |
| Q4: measured quality | Evaluate frozen detectors against the untouched repository holdout; count overlapping rules once per labeled operation span; publish language and crypto-family breakdowns | At least 95% discovery precision **and** recall per priority language on the declared holdout; show TP/FP/FN, sample counts and 95% confidence intervals. Report review routing separately, including false migration recommendations and unknowns. No aggregate can conceal a weak language/family |
| Q5: adoption evidence | Clean-install walkthrough, useful redacted inventory/decision report and independent operator reproduction; then a pilot with controllable TLS termination | Different developer reproduces commands/results. Deployed migration has before/after measurements, relevant-client compatibility and a demonstrated rollback; blocked/unknown connections remain explicit |

For Q4, unknown or unsupported in-scope operations remain in the recall
denominator. Precision requires reviewing **all emitted operation candidates** in
the evaluation scope, not only checking known positives. References (comments,
imports, documentation) and actual operations need separate labels. Assess advice
against adjudicated purpose/action labels; publish false forced migrations and
unknown recommendations separately. Zero forced replacements of ordinary approved
fingerprints and zero protection claims from failed/unverified TLS evidence remain
hard regression gates. If holdout cases inform a fix, move them to development and
use a fresh holdout for the next independent claim.

Whole-application discovery also requires symmetric/key-generation/signature/TLS
APIs, dependencies, build artifacts and runtime boundaries. Add languages after
their own evaluation gate. Universal 100% static detection is not a defensible
target: runtime-loaded code, external services, native extensions and omitted
artifacts require additional evidence. The practical target is high measured
coverage within a declared scope, with honest unknowns outside it.

## Independent review record

The [crypto API increment](CRYPTO_API_COVERAGE.md) expands Q3 beyond digest/HMAC
recognition. Three pinned development files provide 14 agent-proposed API labels
(0/14 bound operation sites before, 14/14 after). This adds a review handoff and
regression gate; it does not fulfill Q2 independent evaluation or Q4 accuracy.

Status: pending. A reviewer should annotate each selected construction's source
span, canonical operation/algorithm, security purpose, expected review action and
confidence; add missed operations and classify non-operation sites. Record their
name/handle, date, commit, disagreements and resolution in a PR. Until that exists,
leave independent accuracy, precision and false-recommendation fields null.
CI, repeat Codex runs and these proposed labels are not another developer's review.

## December 11 expanded source check

Added pinned PyCA AEAD tests and OAuth RSA-signature configuration to the API
corpus. The corpus now has 22 proposed labels across five files: 16 resolved,
six missed. All six misses are in Python classes rejected for unsupported method
decorators; their bodies are not assumed to execute unchanged. The added module-level
ChaCha constructor is resolved, as is OAuth signature configuration. Invalid-input
tests remain API attempts, not verified cryptography or production vulnerabilities.

The evaluator now permits only explicitly recorded unsupported misses whose reason
is also present in analyzer output. Unexpected misses still fail. Known misses stay
in the denominator and remain visible; a passing regression gate does not mean full
coverage. `expanded-before.json` preserves the initial 21-label run before the added
module-level control; `current.json` contains all 22. No detector resolution change
was justified by these cases. Decorated-class body inventory remains a follow-up,
requiring evidence distinct from modeled runtime dispatch. Independent review,
precision and recommendation accuracy remain pending/null.

PyCA source retains its license pointer plus both BSD and Apache license texts;
OAuth source retains its Apache license. Commits and Git blobs are in the manifest.

## December 11 declared-body inventory

`python-declared-body-10` inventories direct, statically bound calls in methods of
unsupported classes without accepting those classes for runtime method resolution.
Findings carry `python-declared-body-inventory` and `declared-body-only` evidence,
are conditional and inventory-only, and contain no runtime call chains. Parameters
and locally written names shadow module bindings. Helper invocation is disabled in
this path; receiver types, decorator results and execution are not inferred.

The six previously missed PyCA sites now have declared-body evidence: 22/22 selected
API sites are recognized, with zero proposed routing mismatches. Unsupported class
records remain present. This is source discovery, not proof of execution or valid
parameters. Historical before results remain preserved. Independent review and
precision/recommendation accuracy stay pending/null. Nested definitions and more
complex decorator effects remain outside the dispatch model.

## December 11 broader-family evaluation

Eight pinned files now provide 32 agent-proposed operation labels. Added Paramiko
RSA generation (LGPL-2.1-or-later upstream source; its header and license retained),
jose Node runtime generation (MIT), and PyCA X448 tests (dual BSD/Apache notices).
These copied sources remain under their upstream terms, separate from the root
license covering authored QuantumSafe code. Files are development fixtures, not
executed application dependencies. Source/license blobs and commits are pinned.

Before the X448 API model: 23/32 recognized, nine missed. After: 26/32 recognized,
six missed. Paramiko RSA retains declared-body provenance. Python now recognizes
bound `X448PrivateKey.generate` including aliases; sizes and runtime success remain
unverified. jose's promisified callback and switch-driven generation stays explicitly
unsupported. The six misses remain in the denominator; the check permits only
named deferred cases and rejects unexpected misses or silently changed resolution.
No blanket claim of Node, Python or whole-repository coverage follows from this.

`families-before.json` preserves the before run; `current.json` contains the after
run. Independent review remains pending; precision, independent accuracy and false
migration recommendation rates remain null. Next work includes safe promisify
binding semantics and more libraries/negative cases before any holdout claim.

## December 11 jose wrapper resolution

`typescript-promisify-6` recognizes a named (possibly aliased) `promisify` import
from `util` or `node:util` applied directly to a bound Node `generateKeyPair`.
Wrapper aliases reuse existing immutable-binding rules. A mutated/customized or
escaped callback invalidates this inference. Shadowed, reassigned and unrelated
wrappers are not accepted. Namespace/CommonJS util imports, custom promisifiers,
arbitrary callback APIs and runtime branch-value evaluation remain unsupported.

Switch/if branch calls are conditional source candidates, including calls inside
async function bodies. Async helpers and switch bodies are not modeled as runtime
function summaries; finding a literal key type does not prove invocation, success,
key size or production security purpose. Evidence includes `node-util-promisify`.

All six selected jose sites now resolve with conditional wrapper evidence: 32/32
selected API sites across eight pinned files, versus 26/32 before. The historical
before snapshots remain unchanged. Independent review stays pending; precision,
independent accuracy and recommendation accuracy remain null. This development
regression result is not a whole-language accuracy measurement.

## Evaluation handoff and negative-source gate

The current API evaluation includes 17 agent-proposed negative source spans across
all eight pinned files. These imports, provider bindings and references must not
acquire resolved-operation evidence. Source lines are checked against their pinned
text. Raw pattern references may remain visible; passing this gate does not mean
all raw findings are correct or recommendations are safe. These cases currently
have zero failures, alongside 32/32 selected operation matches.

Each run includes `manifestSha256`, `reviewStatus` and `reviewCandidates` for every
emitted finding (currently 189), not just selected positives. Each candidate has
source-blob/span identity, a linked source location, proposed assessment, context
and flow evidence. Reviewer, decision, purpose, action and rationale start null.
Candidates include legitimate references and overlapping rules; their count is
not an operation count or a false-positive count. IDs identify a source candidate
in this evaluation, not the CLI's stable finding identity contract.

Run `npm run evaluate:api -- --check --output review-packet.json`. Give another
developer the report, pinned source and existing REVIEW_TEMPLATE.md. They must
review all candidates, inspect source for missed operations and adjudicate scope,
purpose and recommendations. Preserve an untouched copy of the generated packet;
record independent decisions separately with reviewer/date/commit and disagreement
history. This development corpus cannot become an unseen holdout. Neither the
queue nor CI constitutes independent review; precision and accuracy remain null.

Regression tests inject an incorrect operation into a negative span to confirm the
gate fails, reject changed spans, check complete deterministic queue generation,
and ensure review decisions remain pending. CI runs these via `npm run test:api`.

## Implementation-team review checkpoint

[All 189 original candidates were reviewed](IMPLEMENTATION_REVIEW.md) in source
context: 39 review warnings now route to reference inventory and one incorrect
family match was removed. The 32 selected operation and 17 negative gates still
pass. Four disjoint repositories are reserved unopened as a starter holdout.
Independent review, full Q2 sample sizes and Q4 accuracy remain pending.

## Frozen source-evaluation tooling

The [evaluation protocol](EVALUATION_PROTOCOL.md) and versioned freeze manifest
now pin detector commit `53c9027`, Git-byte source/lock hashes, source-only settings,
reporter and protocol identities, and holdout metadata. JSON-only reporting has
synthetic tests for counts, intervals, unknowns, advice and pending-review gates.
This ships tooling, not independent results. The holdout remains unopened; full
Q2/Q4 evaluation, sample targets and independent review remain pending.

## Expanded unopened reservation — December 11

The active holdout now reserves 20 Python and 20 JS/TS repository commits
(40 unique names), using public commit-list metadata only. Original four pins
are unchanged; the prior protocol/manifest/freeze are archived under
`evaluation/archives/reservation-01/`. The detector stays frozen at `53c9027`;
the expanded reservation has a new freeze identity. Independent review stays
pending and no source has been fetched, inspected, scanned or labeled.
Repository count is reserved, not an evaluated quality gate: operation/context
quotas, source languages/families, licenses and correlated dependencies still
require independent evaluation. See [the reservation protocol](../tests/holdout/README.md).

## Independent reviewer handoff prepared

The [40-project handoff](../evaluation/reviewer-handoff/README.md) provides pinned
project entries, blank reviewer intake and labeling templates, completed-row
structural schema, blind-labeling rubric, file inventory, access/disagreement logs
and candidate mapping instructions. Metadata-only generation and synthetic tests
check the packet against the existing freeze without changing that experiment.
No reviewer is assigned or contacted; no access/independence/completion attestation
is prefilled. The holdout remains unopened and independent review remains pending.

## Label validation and reconciliation tooling

[JSON-only reconciliation](LABEL_RECONCILIATION.md) validates supplied inventories,
blind-label/candidate hashes, byte spans, exclusions and mappings. Missing mappings,
unreviewed files and open disputes remain explicit blockers; possible misses are
retained. Structural reconciliation never completes independent review or issues
metrics. Synthetic regressions exercise the contract and CLI. The holdout remains
unopened; its labels/results and independent review remain pending.

## Development-only reviewer calibration prepared

An [eight-case calibration exercise](../evaluation/calibration/README.md) adds
four Python, two JavaScript and two TypeScript original synthetic snippets, a blank
worksheet and a separate implementer-proposed discussion key. Integrity/schema/span
tests and syntax parsing use development material only. No reviewer has completed
the exercise; independent review stays pending and the 40-project holdout remains
unopened. This exercise is not an independent accuracy result or opening approval.

## Calibration outreach drafts prepared

[Outreach templates](REVIEWER_OUTREACH.md) cover direct contact, community posting,
academic/practitioner introduction and an optional follow-up. They request a bounded
voluntary development exercise, disclose the public proposed key and pending
evaluation, and exclude holdout access. No messages were sent and no reviewer is
assigned. Independent review remains pending; the holdout remains unopened.

## Scanner development resumed

Reviewer outreach is deferred. The development branch adds [bounded KDF inventory](KDF_INVENTORY.md)
for Node crypto and Python hashlib, with regressions and development-source checks.
Parameter strength and unsupported providers remain unknown. Independent review and
holdout opening stay pending; the frozen baseline is preserved.

## KDF parameter analysis on the development branch

[Literal parameter evidence and conditional purpose-aware notes](KDF_INVENTORY.md)
now cover supported Node/Python KDF calls. They preserve unknown password-storage
purpose, do not grant protection credit, and do not certify parameter strength.
Regression and pinned development-source checks cover extraction and warnings.
Independent review remains pending; the holdout is unopened and the freeze is preserved.

## Development KDF constants and arithmetic

[KDF parameter evidence](KDF_INVENTORY.md) now supports bounded constants and safe
integer arithmetic, with unknowns for ambiguity and unsupported expressions.
Regressions cover mutation, branches, caller conflicts, overflow and division.
Original development fixtures exercise five propagated configurations; the pinned
API check stays 35/35. Independent review is pending and the holdout remains unopened.


### Development checkpoint: KDF options resolution (2026-12-16)

Added bounded Node scrypt options-object aliases/shorthand and Python hashlib
`**` dictionary aliases, with source evidence and conservative mutation/escape
rejection. Regression tests and the authored KDF development fixtures cover known
and unknown configurations. See [KDF inventory](KDF_INVENTORY.md) for exact limits.
This expands supported source forms without granting protection credit or claiming
independent accuracy. Frozen evaluation identities stay unchanged; the 40 reserved
repositories remain unopened and independent review remains pending.

Validation: KDF regressions and CLI development scan (five KDF locations),
Python/JS binding, cross-function and cross-module suites, type checking and
targeted lint passed. Pinned development API evaluation remains 35/35 selected
sites with 0/17 negative-span failures (191 total candidates, independently
reviewed accuracy unknown). Freeze/handoff checks passed without opening source.


### Development checkpoint: Python KDF dictionary constants (2026-12-16)

Capture supported constant bindings/arithmetic at dictionary construction, with
bounded provenance and per-field unknowns. Later bindings, shadowing, mutations,
escapes and conflicting helper contexts cannot supply guessed parameters.
See [KDF inventory](KDF_INVENTORY.md) for limits and the construction-time model.
Development regressions and CLI fixtures cover named dictionary values, including
an imported constant. No readiness credit is added. The frozen baseline and
40-project unopened holdout remain unchanged; independent review remains pending.

Validation: KDF and CLI regressions, Python binding/cross-function/module/class/
inheritance suites, types and targeted lint passed. The development CLI scan
returned five KDF locations; Python scrypt resolved `N=16384, r=8, p=5` and
`outputBytes=32` through named dictionary constants, with purpose unknown.
Pinned API evaluation remains 35/35 selected sites and 0/17 negative-span failures;
191 candidates are not an independently reviewed accuracy result. Freeze and
reviewer-handoff checks passed without accessing holdout source.


### Development checkpoint: KDF spread/unpacking (2026-12-16)

Added bounded Node scrypt options-object spread and Python hashlib dictionary
unpacking, including aliases, constants, nested copies and ordered overwrites.
Unknown sources, mutations/escapes, ambiguous aliases and invalid duplicate call
keywords remain unknown. See [KDF inventory](KDF_INVENTORY.md) for precise limits.
Authored development fixtures exercise both languages. No protection credit or
independent accuracy claim is added. The frozen baseline and unopened 40-project
holdout remain unchanged; independent review remains pending.

Validation: KDF regressions, Python/JS binding/cross-function/module suites, CLI
integration, type checking and targeted lint passed. Development CLI scan: five
KDF locations; both scrypt copies resolve `N=16384, r=8, p=5, outputBytes=32`,
with purpose unknown. Pinned API evaluation: 35/35 selected sites, 0/17 negative
span failures, 191 candidates; independent accuracy remains unknown. Frozen
manifest and reviewer handoff checks passed without opening holdout source.


### Development checkpoint: cross-function KDF options (2026-12-16)

Added bounded helper inputs and forwarding for Node scrypt options objects and
Python hashlib dictionaries, including aliases and spread/unpacking copies.
Static mutation/escape guards and caller-context reconciliation preserve unknowns
for ambiguous actual callers. Factory-returned mappings remain unsupported; see
[KDF inventory](KDF_INVENTORY.md) for exact scope and budgets. Regression cases and
authored development source exercise both languages without executing targets.
No protection credit or independent accuracy claim is added. The frozen baseline
and unopened 40-project holdout remain unchanged; independent review stays pending.

Validation: KDF regression suite, Python binding/cross-function/module/class/
inheritance suites, JS binding/cross-function/module suites, CLI integration,
type checking and targeted lint passed. The CLI development scan emitted five
KDF locations; both scrypt helper paths resolve `N=16384, r=8, p=5` and 32-byte
output, with caller traces and purpose unknown. Pinned API evaluation remains
35/35 selected sites, 0/17 negative-span failures and 191 total candidates;
independent accuracy remains unknown. Freeze/handoff checks passed without
accessing holdout source.


### Development checkpoint: factory-returned KDF mappings (2026-12-16)

Added bounded JS/TS options-object and Python dictionary return summaries for
supported local factories, with caller constants, aliases, copies, wrappers and
helper forwarding. Static consumer/mutation/escape checks preserve unknowns for
unsafe lifetimes and unsupported callable uses. See [KDF inventory](KDF_INVENTORY.md)
for the precise language limits. New regressions and authored development source
cover both languages without executing targets. No protection credit or
independent accuracy claim is added. The frozen baseline and unopened 40-project
holdout remain unchanged; independent review remains pending.

Validation: KDF regression suite, Python binding/cross-function/module/class/
inheritance suites, JS binding/cross-function/module suites, CLI integration,
types and targeted lint passed. CLI development scan: five KDF locations, both
scrypt factory paths resolving `N=16384, r=8, p=5, outputBytes=32` with factory
return evidence and purpose unknown. Pinned API evaluation remains 35/35 selected
sites, 0/17 negative-span failures and 191 candidates; independent accuracy is
unknown. Frozen manifest and reviewer-handoff checks passed without accessing
holdout source.


### Development checkpoint: cross-module KDF mappings (2026-12-16)

Added bounded JS/TS options-object and Python dictionary linking across captured
local modules, including imports, aliases/re-exports, factories and helper inputs.
Provenance follows source and consumer files. Unsafe mapping uses in another
importer preserve unknowns, including late-discovered Python mutations/escapes.
See [KDF inventory](KDF_INVENTORY.md) for exact graph and language limits.
New regressions and original multi-file development fixtures parse source only.
No protection credit or independent accuracy claim is added. The frozen baseline
and unopened 40-project holdout stay unchanged; independent review remains pending.

Validation: full KDF suite, Python binding/cross-function/module/class/inheritance
suites, JS binding/cross-function/module suites, CLI integration, types and lint
passed. Multi-file development CLI scan emitted two scrypt locations (one per
language), each `N=16384, r=8, p=5, outputBytes=32`, with config/caller/helper
provenance and purpose unknown. Pinned API evaluation remains 35/35 selected
sites, 0/17 negative-span failures and 191 candidates; independent accuracy stays
unknown. Freeze and handoff checks passed without opening holdout source.

### Python provider coverage, December 17, 2026

The python-crypto-providers-22 analyzer follows imported Crypto and Cryptodome
names for RSA.generate, ECC.generate, AES.new with resolved AES.MODE_GCM,
ChaCha20_Poly1305.new, PBKDF2 and scrypt. RSA uses the bits argument.
KDF extraction uses provider-specific parameter names and positions. The
PBKDF2 digest and omitted defaults remain unknown. Other AES modes are
unresolved by this API classifier.

PyNaCl coverage includes SigningKey.generate and PrivateKey.generate, plus
SigningKey and VerifyKey construction. Constructors indicate configuration.
The next increment extends this to bound methods.
Import paths provide source evidence only. The Crypto namespace alone cannot
distinguish PyCryptodome from another package using the same namespace.

The authored providers.py CLI fixture yielded all ten expected calls.
npm run test:api covers both namespaces, aliases, shadowing, provider mutation,
mode discrimination and KDF argument extraction. The separate pinned evaluation
still resolves 35/35 selected sites with zero failures in 17 negative spans.
Independent review remains pending and the reserved holdout remains unopened.

### Python provider methods and password APIs

With Python syntax enabled, the scanner tracks PyNaCl SigningKey.sign,
VerifyKey.verify (including signing_key.verify_key), and encrypt/decrypt on
Box, SealedBox and SecretBox. It follows direct aliases and drops receiver
evidence after observed mutation or escape to an unknown function. A method
name alone is insufficient. Unbound methods and arbitrary wrappers can be missed.

The jwt module and PyJWT instances support encode, decode and decode_complete.
The import path cannot prove package identity. Token decoding leaves the key
type unresolved even when the source disables signature verification.
bcrypt gensalt, hashpw and checkpw and argon2 PasswordHasher hash, verify,
check_needs_rehash and low_level hash_secret, hash_secret_raw and verify_secret
are inventory observations. The parameter checks below extend this inventory. Runtime verification remains unassessed.

Run npm run test:api for regression checks. The source-only development fixture
tests/kdf-development/instances.py covers 18 calls. The separate pinned
development evaluation does not measure independent accuracy for these APIs.
Independent review is pending and the holdout remains unopened.

### PyJWT configuration

[PyJWT call-site analysis](PYJWT.md) adds algorithm, signature and claim
settings to the Python CLI inventory. The development fixture jwt_settings.py
has seven call sites. The CLI emits five warnings across four calls in that
fixture. Separate regressions cover mutation, dynamic arguments, omitted
settings and shadowed modules. The pinned API benchmark still measures call
resolution separately. The 40-project holdout remains unopened.

### Password hashing parameters

Run the following with Python syntax enabled. Inspect dataFlow.password on each
inventory location, or omit the JSON option to read inline warnings.

~~~sh
npm run --silent scan -- tests/kdf-development --python-syntax python --format json
~~~

The password_settings.py development fixture has 14 calls. The CLI separates
nested salt generation from hashing, so one configuration may appear at both
sites. Warnings are review prompts and carry no quantum readiness credit.

| Operation | Evidence and limits |
| --- | --- |
| bcrypt.gensalt and hashpw | Explicit rounds follow generated salts through simple aliases. Recognized literal bcrypt salts yield a cost. Costs below 10 prompt review for password storage. |
| PasswordHasher.hash | Explicit constructor settings follow the receiver. Memory is in KiB. A supplied salt replaces the configured generation length. |
| check_needs_rehash | Parameters describe the target policy. |
| checkpw, verify and verify_secret | The encoded hash controls verification. The scanner leaves its work factors unknown. |
| hash_secret and hash_secret_raw | Reports supported explicit variant, time, memory, parallelism, output and salt lengths. Raw derivation skips storage profile recommendations. |

Literal salts trigger a reuse review. Their presence alone cannot prove reuse.
The new fields omit salt contents, passwords and encoded hashes. Omitted
parameters, unsupported expressions and dynamic spreads can leave values
unresolved. No provider defaults are assumed. The scanner cannot determine
whether a call protects production passwords or benchmark a deployment.

The [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
informs the bcrypt threshold and five alternative Argon2id memory/time profiles.
Profile comparison requires explicit single-lane settings and known time and
memory. For an unresolved variant the warning is conditional on Argon2id.
Other lane counts still receive basic validity checks. See
[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-3.1),
[libargon2 limits](https://github.com/P-H-C/phc-winner-argon2/blob/master/include/argon2.h),
[bcrypt](https://pypi.org/project/bcrypt/) and
[argon2-cffi](https://argon2-cffi.readthedocs.io/en/stable/api.html).

Run npm run test:api for regressions. The separate development benchmark
retained 35/35 selected calls and zero failures across 17 negative spans.
Separating nested calls also surfaced a ChaCha20Poly1305.generate_key site
in the pinned cryptography sample, bringing review candidates to 192.
Independent review remains pending. The reserved holdout remains unopened.

### PyNaCl key and nonce sources

Run npm run scan -- tests/kdf-development --python-syntax python --format json
and inspect dataFlow.nacl on the inventory locations for nacl_settings.py.
The development fixture covers 16 operations and three possible reuse sites.
Run npm run test:api for the regression suite.

| Warning | What to review |
| --- | --- |
| hardcoded-key | A bounded byte constant reaches a secret key, private key or signing seed. Check whether it belongs to a test fixture. |
| review-key-generator | A deterministic or general-purpose generator supplied key material. Review seed management and provider choice. |
| predictable-nonce-source | An explicit encryption nonce came from literal bytes, random.randbytes or nacl.utils.randombytes_deterministic. Review uniqueness for the key. Predictability alone does not establish reuse. |
| possible-nonce-reuse | A second encryption site uses the same tracked nonce and receiver or key identity. Confirm that both calls can run with the same key. |

The scanner follows simple aliases and recognizes os.urandom, secrets.token_bytes
and nacl.utils.random. Separate draws get distinct identities. Reusing an
assigned random nonce can still trigger a warning. Key and nonce values stay
out of the provenance fields. PublicKey construction alone does not imply a
hardcoded secret. Signing has no caller nonce in this analysis.

[SecretBox](https://pynacl.readthedocs.io/en/latest/secret/) and
[Box](https://pynacl.readthedocs.io/en/latest/public/) use provider-managed
nonces when omitted on encryption. Decryption never counts as another
encryption. SealedBox handles its nonce internally.

The analysis compares distinct source locations, without proving execution
order or branch feasibility. It can miss repeated execution of one site,
reconstructed keys, custom generators and dynamic arguments. A missing warning
does not establish nonce uniqueness or key security. Independent review remains
pending and the reserved holdout remains unopened.
