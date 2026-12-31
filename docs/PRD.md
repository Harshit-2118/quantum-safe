# QuantumSafe product requirements

For the current implementation status, branch history and outstanding evidence gaps, see the [engineering map](ENGINEERING_START.md). This document records requirements and earlier checkpoints.

Version 1.8 - bounded JS/TS ES-module flow, December 10, 2026

The owner has prioritized scanner quality, starting with Python and
JavaScript/TypeScript, before further pilot application fixes. The prior frozen
MVP checkpoint retains its original acceptance conditions; live privacy/runtime
rollouts do not satisfy the deployed PQ migration gate. The new
[quality track](SCANNER_QUALITY.md) defines independent evaluation and per-language
95% precision/recall targets within a declared scope. These targets are not met
by the starter benchmark. Independent reproduction remains pending.
See [MVP acceptance](MVP_ACCEPTANCE.md), [pilot review](PILOT_ACCEPTANCE.md), and
the [reviewed public evidence summary](evidence/hex-render-2026-12-05.json).
Original planning date: December 4, 2026.
Product owner — Harshit
Initial implementation — QuantumSafe Scanner
Release target — a local application inventory, an evidence-based migration plan, and verification of one supported migration

## Product purpose

December 10 quality-track checkpoint: [crypto API coverage](CRYPTO_API_COVERAGE.md)
adds bounded Python `cryptography` and Node API inventory with operation and
literal-size evidence. Acceptance requires regression, schema, pinned-source and
Windows/Linux checks. Independent labels, holdout quality and operator reproduction
remain pending; this does not close the pilot's Render or image-digest blockers.

QuantumSafe helps developers discover cryptography across an application, understand which uses require changes, and verify a supported migration to post-quantum protection. It connects source evidence, resolved dependencies, runtime capabilities, and deployed TLS observations into one reviewable report.

The first release serves developers who control an application repository and can inspect its deployment. Hex Quirky is the first pilot. Product success requires a developer to identify the component that controls a cryptographic operation, make an appropriate change, and obtain evidence of the resulting behavior.

## Evidence from Hex Quirky

### Latest live privacy rollout - December 5, 2026 (IST)

PR #2 merged as `f7a0cb92ce3677f8c2408d577a8a49f3bb9188b3`; Render deploy
`dep-dc9p3j3rjlhs73fp0fg0` was observed live at 04:24:08Z (09:54 IST).
Automatic first-party location URLs and missing API no-store controls are now
fixed and verified for the tested scope: 17 live HTTP privacy checks, the existing
app smoke suite, Chrome main/detailed map flows, refresh clearing selection, and
CSV/GeoJSON downloads with 3,000 matching synthetic records. Three served privacy/
map/worker assets matched the merged source. All five merged-commit CI jobs passed.
See [live privacy acceptance](LIVE_PRIVACY_ACCEPTANCE.md) and its
[public evidence](evidence/hex-live-privacy-2026-12-05.json).

Runtime declarations matched this deployment (Python 3.12.16, OpenSSL 3.5.9,
Gunicorn 27.0.1, zero collection errors). A pre-existing Gunicorn control-socket
permission error remains unresolved. Full required-client tests and broader
retention compliance remain open. The Render HTTP hop and final app image digest
remain **blocked**. No new TLS group measurement, deployed PQ change or production
artifact rollback is claimed. Source reviews at `66a5154` are historical evidence;
the source scan/review gate was not rerun at `f7a0cb9` for this documentation update.

### Earlier logging/runtime rollout - December 5, 2026 (IST)

[Application PR #1](https://github.com/Harshit-2118/quasi-hex-project/pull/1) was
merged as `66a51549cc6e6d4754dbe265f155cb8249734a2d` and deployed to
`quasi-hex-demo.onrender.com`. Render deploy `dep-dc9hgvc9v7es73ermq6g` was observed
live at 2026-12-04T19:46:35Z (December 5 in IST). Observations below are tied to
that rollout and their recorded times, not a continuing monitoring guarantee.

| Observation | Evidence | Product implication |
|---|---|---|
| Live Python 3.12.16, OpenSSL 3.5.9, Gunicorn 27.0.1, Flask 3.1.3 and PyYAML 6.0.4 | New-instance startup record matches the Render service and merged commit; 10 installed packages, no collection errors; snapshot contract passes | Deployed runtime fields observed; final application-image digest remains blocked; base reference identified separately |
| Authenticated TLS 1.3 X25519MLKEM768 succeeds at the public edge | Certificate-validating default and hybrid-only probes after deployment | Mark only this endpoint/time/key-agreement scope verified |
| Classical X25519 clients still connect with certificate validation | Separate forced-classical probe | Preserve compatibility evidence and label that connection classical |
| Gunicorn previously logged a public synthetic coordinate query | Authorized before request and application log observation | Sensitive-data retention can remain a problem even when public TLS is hybrid |
| Logging patch verified on the deployed app | Complete new-instance application-log window: 20 restricted-format entries, five positive request/status/size matches, query/referrer/agent markers absent | Verified privacy hardening for this access stream; provider and historical logs are outside the claim |
| Live functional smoke checks pass | Health, maps/static/PWA assets, encode/lookup, batch, geometry, invalid-input rejection and disabled geocoder | Preserve existing application and address-format behavior |
| Merged application commit passes all CI jobs | [Application CI](https://github.com/Harshit-2118/quasi-hex-project/actions/runs/47411680502); real Gunicorn before/after/restored-config controls and Docker checks | Keep reproducible controls separate from production observations |
| Render edge-to-app HTTP boundary remains blocked | Provider termination/forwarding documentation and observed HTTP Gunicorn listener; owner chose Render only | Application TLS/runtime settings cannot prove encryption across this provider-controlled boundary |
| Production rollback target recorded; no rollback performed | Previous deploy `dep-dc7ts2d9fdbs73cbmrm0`, commit `d85319d`; configuration-restoration and reference rollback controls pass in staging | A prepared procedure is not a production artifact rollback rehearsal; reconfirm retained-artifact eligibility before use |

The historical clean source scan at `66a5154` reports 55 files, 18 findings,
16 inventory observations and two default review items, with complete coverage
within its declared scope. Python AST analysis was not requested for this report.
The review items are a dynamic development-server URL and a constructed loopback
URL in the new Gunicorn test. Neither match establishes a production encryption
gap. Both now have current evidence-bound dismissed reviews; all 18 findings
remain visible, with zero pending source reviews after applying the records.
A stale-hash control reopens one review and exits 1. These Codex source reviews
do not satisfy the independent operator gate. See
[source-review evidence](evidence/hex-source-reviews-2026-12-05.json).

The final application image digest remains **blocked**: the Git-backed deploy
API supplies no image identity, and the complete observed build-log window records
only a resolved Python base reference and layer hashes. The base reference digest
is recorded separately in [image-identity evidence](evidence/hex-image-identity-2026-12-05.json);
it cannot substitute for the final application-image manifest. Unblocking needs
provider evidence associated with the exact deployment. The earlier cleanup
performed no image rebuild, registry publication, new account authorization or
redeployment. The later privacy rollout does not close the image-identity gate.

### Historical planning baseline

The earlier frozen pilot at `d85319d` reported 50 files and 16 findings, including
an AST-enabled review of 27 Python modules. Early December 4 probes included a
classical result, rejected hybrid offer and local trust failure; later Phase 3
and the live rollout established authenticated hybrid negotiation. Those early
diagnostics do not describe the current recorded edge result. Preserve SHA-256
vocabulary fingerprints and the frozen address format; no replacement follows
from an algorithm mention alone.

The deployed changes harden logging, automatic URLs and response-storage controls
and collect runtime evidence. They did not
introduce PQ key agreement at the already-hybrid public edge. The provider HTTP
hop, third-party transport/retention unknowns, observed retention exceptions,
pending required-client tests, image digest and PQ certificate authentication
remain separate evidence boundaries. The owner-approved baseline and reviewed
connection inventory are recorded in the
[connection/client/data review](PILOT_CONNECTIONS_CLIENTS_DATA.md).
Application-layer end-to-end encryption requires a reviewed trust/key-lifecycle
design. The real deployed PQ migration milestone therefore remains open.

## Users and workflows

### Application developer

Runs a local command against a checkout, reviews source and dependency evidence, resolves ambiguous findings, and exports a prioritized plan.

### Deployment operator

Identifies TLS termination and internal hops, supplies runtime inventory, runs authorized endpoint probes, and verifies the deployed change.

### Open-source maintainer

Reviews a small migration patch with compatibility evidence, rollback instructions, and explicit supported versions.

The initial product supports these roles in one repository. Organization-wide asset discovery and team administration follow later.

## Current implementation baseline

The public repository contains the Next.js interface, 127 authored detection
rules and a local text/JSON CLI. Inventory schema 1.13 includes provenance,
stable finding IDs, evidence-bound reviews and operator action records. Six
committed report contracts, synthetic fixtures, restricted redacted CLI exports,
Python requirements/snapshot/runtime collection, explicit authenticated TLS
probes, connection mapping and the OpenSSL 3.5 staging/rollback recipe are
implemented and exercised by automated acceptance checks.

The earlier checkpoint used `python-ast-flow-7`. The quality track adds SHA-512
inventory and alias/factory resolution in `python-ast-flow-8`, web/CLI JS/TS syntax
parity and a pinned four-file real-source development benchmark. Proposed labels
cover 12 selected digest operations, with 11 discovered before the fix and 12 after.
This does not establish independent precision, recommendation accuracy or broad
language coverage. Baseline comparison and CLI SARIF remain deferred. Dynamic source evidence
still requires purpose and ownership review. Deployed runtime import is explicit;
the pilot's authorized manual rollout does not add automatic production deployment
to the scanner. The source score remains a heuristic and cannot certify complete
cryptographic coverage or end-to-end protection.

The next quality increment adds [single-file JS/TS binding and constant analysis](JAVASCRIPT_ANALYSIS.md),
analyzer `typescript-bindings-2`, for supported Node digest APIs. Renamed imports,
CommonJS and stable alias/value chains gain call evidence; scope conflicts,
reassignment and possible provider mutation/escape remain conservative fallbacks.
All three labeled JS/TS constructions in the pinned real-source set now have flow
evidence; total selected discovery remains 12/12. Independent accuracy, broader
API coverage and cross-function/module analysis remain open.

The subsequent `typescript-interprocedural-3` increment adds bounded local helper
arguments, default parameters, return values and returned closures, with isolated
call contexts and caller-chain evidence. An unmodified Apache-2.0 oauth-sign source
input adds two algorithm contexts at one shared HMAC construction: discovery on the
expanded five-file development corpus improves from 12/14 at `5f36524` to 14/14.
These are selected algorithm-site labels, not independent accuracy. Cross-module
flow, receiver/method dispatch, broad crypto APIs and the independent quality gates
remain open. Inventory schema 1.13 already accommodates these evidence fields.

The next `typescript-modules-4` increment links captured relative ES imports and
unambiguous exports/re-exports in the CLI. Path-bearing caller evidence and a
captured-source project hash bind findings to that scope. A two-file production
source check links migration action construction to the SHA-256 evidence helper;
omitted dependencies remain explicitly incomplete. This is an analysis-mode
comparison, not independent accuracy or a new vulnerability. CommonJS/package/
dynamic graphs and object/class method dispatch remain open. See
[module scope and acceptance evidence](JAVASCRIPT_MODULES.md).

The [acceptance ledger](MVP_ACCEPTANCE.md) records implementation evidence and
the still-open human, provider and deployed-migration gates. CI is not independent
developer reproduction.

## MVP scope

### Included deliverables

1. A local CLI with versioned JSON and readable text reports.
2. Source inventory for supported languages and configuration formats.
3. Python dependency inventory for the Hex Quirky pilot, including declared requirements and a user-supplied resolved environment snapshot.
4. Runtime capability inventory for Python, its linked OpenSSL, and the deployed container identity when available.
5. Explicitly requested TLS probes with certificate verification and controlled key exchange offers.
6. A connection map covering the public edge, application hop, and external services.
7. A reviewed migration plan that identifies control ownership and prerequisites.
8. One supported hybrid TLS migration recipe with pre-change and post-change evidence.
9. Automated regression fixtures and reproducible verification commands.
10. Documentation enabling another developer to reproduce the pilot.

### Deferred capabilities

Automatic rewrites of arbitrary cryptographic code, broad dependency ecosystem support, organization-wide discovery, private key handling, automatic production deployment, a hosted dashboard, and automated certificate-signature migration are later roadmap items.

Application-layer end-to-end encryption is a separate workstream. Its design must define endpoints, trust, key distribution, authentication, recovery, and which operations require plaintext processing.

## Functional requirements

### Inventory and coverage

INV-01 — Record relative file paths, line numbers, matched rules, tool version, rule-set version, scan time, source commit, and dirty-checkout status when available.

INV-02 — Report included scope, excluded paths, unsupported formats, size limits, omitted lines, decoding failures, and unreadable paths. An incomplete scan must remain distinguishable from a scan with no matches.

INV-03 — Preserve evidence through classification changes. A reviewed finding must retain its original match and reviewer rationale.

INV-04 — Separate detected algorithm mentions, inferred uses, and verified runtime behavior. An import or string match alone cannot prove active cryptographic use.

INV-05 — Identify relevant Python manifests, Docker configuration, outbound HTTPS references, frontend external hosts, and hosting configuration in the pilot.

INV-06 — Keep source scanning local by default. Endpoint probing requires an explicit target and command.

### Dependency and runtime evidence

DEP-01 — Parse Python requirement names and constraints, including recursive requirements files. Detect include cycles and unsupported syntax without silently omitting them.

DEP-02 — Accept a resolved package snapshot with collection time and environment identity. Preserve transitive dependencies and exact versions when supplied.

DEP-03 — Label constraints, locally installed versions, image build inventory, and deployed runtime observations according to their origin.

DEP-04 — Capture Python version, linked OpenSSL version, container image digest when available, and collection failures. A developer laptop's OpenSSL version cannot establish the container's capability.

DEP-05 — Map packages to relevant crypto responsibilities. Flask and Gunicorn presence alone must not produce a PQC replacement recommendation.

DEP-06 — Keep ordinary vulnerability advisories distinct from PQC migration findings. Advisory checks, if added, must carry source and retrieval time.

### TLS discovery and verification

TLS-01 — Probe a named host and port with SNI, connection timeout, and certificate hostname and chain validation.

TLS-02 — Record tool and OpenSSL versions, timestamp, hostname, connected address, TLS version, cipher suite, negotiated group, certificate signature algorithm, and validation outcome.

TLS-03 — Run a compatible baseline offer and an explicit hybrid-only offer. Support X25519MLKEM768 as the first hybrid target when the probing runtime supports it.

TLS-04 — Detect unsupported local groups before attributing failure to a server. Distinguish unsupported client capability, network error, certificate failure, protocol rejection, and successful negotiation.

TLS-05 — Keep confidentiality and authentication evidence separate. Hybrid key agreement does not establish post-quantum certificate authentication.

TLS-06 — Report observations per connection and time. One failed probe cannot establish global absence of provider support.

TLS-07 — Diagnostic results with certificate validation errors may be recorded with an unverified identity status. They cannot satisfy the verified migration gate.

TLS-08 — Support user-supplied CA bundles. Verification errors must remain visible. The verification workflow must retain certificate validation.

### Connection map and migration planning

PLAN-01 — Describe each hop with source, destination, data types, transport, termination point, configuration owner, and evidence status.

PLAN-02 — For Hex Quirky, cover browser to hosting edge, edge to application, browser to CDN and map services, and optional application reverse geocoding.

PLAN-03 — Each migration item must contain the affected use, reason, evidence, priority, responsible component, supported versions, prerequisites, proposed change, compatibility checks, rollback, and verification command.

PLAN-04 — Prioritize long-lived confidential data and exposed public-key key establishment using documented data sensitivity and retention assumptions.

PLAN-05 — Require an explicit security purpose before recommending a SHA-256 format change. Frozen protocol and file formats require compatibility review.

PLAN-06 — If a hosting edge controls TLS, identify the provider dependency and available configuration evidence. Changes inside the application cannot be presented as proof of a public TLS migration.

PLAN-07 — If an internal hop carries HTTP, record that hop explicitly and describe the architecture needed to meet any requirement for encryption across the complete path.

### Review and reporting

REP-01 — Use evidence statuses of observed, inferred, reviewer-confirmed, verified, and unknown. Keep action status separate from evidence confidence.

REP-02 — Include migration states of inventory observation, review required, migration planned, change implemented, verified for stated scope, and blocked by an identified prerequisite.

REP-03 — JSON output must carry a schema version and stable finding identifiers based on documented inputs. Preserve review decisions across repeat scans when evidence remains applicable.

REP-04 — A human-readable report must explain what should change, why, who controls it, and what remains unverified.

REP-05 — CI thresholds must use documented action statuses and severity. Incomplete coverage must have a distinct exit outcome.

REP-06 — Reports must state their protection scope. A source score, algorithm mention, or successful TLS 1.3 handshake cannot establish end-to-end post-quantum protection.

## Security and operational requirements

SEC-01 — The CLI must not upload source or contact a model provider during inventory collection. Optional model analysis requires explicit user action and destination disclosure.

SEC-02 — Runtime collection must use documented commands and collect versions and capabilities. It must exclude private keys, tokens, environment secret values, and request payloads.

SEC-03 — Repository configuration is input data. Scanning must not execute repository scripts, install dependencies, or start containers automatically.

SEC-04 — Probes target only explicitly supplied endpoints. Bound concurrency, timeouts, retry counts, and captured output size.

SEC-05 — Reports may contain sensitive paths and endpoints. Support redacted exports and document which fields remain.

SEC-06 — Apply migration changes through reviewable diffs. Deployment and infrastructure mutations require explicit scope and authorization.

OPS-01 — Support Windows PowerShell and Linux for the initial CLI. Document the minimum Node.js runtime and probe dependencies.

OPS-02 — Preserve deterministic report ordering. Normalize timestamps and environment metadata when comparing repeat scans.

OPS-03 — Test representative source inputs through 4 MiB and a 1,000-file fixture. Report measured performance and hardware rather than universal throughput claims.

OPS-04 — Commit schema fixtures and validate exports against them.

## Architecture

The local CLI coordinates collection, normalization, assessment, planning, and reporting.

Collectors supply source matches, Python manifests, resolved package snapshots, runtime capabilities, and TLS observations. A shared evidence model retains collection provenance and failures. Assessment rules assign review status with reasons. Migration recipes consume explicit capabilities and version constraints. Verification compares the declared target against observed behavior after the change.

Reuse the existing scanner and export logic where their behavior fits. Keep network probes independent from source scanning. Store reviewer decisions separately from collected evidence so that a new observation can invalidate an old conclusion.

## MVP acceptance criteria

| ID | Scenario | Passing condition |
|---|---|---|
| AC-01 | Scan the frozen Hex Quirky pilot checkout | Report records commit, dirty status, coverage, all relevant source matches, and excluded paths |
| AC-02 | Review SHA-256 vocabulary fingerprints | Evidence remains visible, no automatic replacement is prescribed, and the frozen format is preserved |
| AC-03 | Inspect HTTP contexts | Loopback and reserved test URLs remain observations, dynamic and private-network destinations require review, and misleading hostname prefixes cannot bypass review |
| AC-04 | Process requirements.txt | Flask, PyYAML, and Gunicorn constraints are captured, while installed versions remain unknown until collected |
| AC-05 | Import a resolved environment | Exact package versions and environment identity are retained without being attributed to an unrelated deployment |
| AC-06 | Inspect runtime capability | Python, linked OpenSSL, and available image identity are recorded, or each missing field has a reason |
| AC-07 | Probe a controlled hybrid endpoint | Certificate and hostname validation succeed, TLS 1.3 and X25519MLKEM768 are observed, and raw evidence is retained |
| AC-08 | Probe a controlled classical endpoint | Successful classical negotiation and rejected hybrid offer are reported independently |
| AC-09 | Exercise failure fixtures | Missing local group support, unreachable hosts, expired certificates, wrong hostnames, and untrusted chains produce distinct outcomes and never a verified label |
| AC-10 | Generate the Hex Quirky connection map | Public edge, HTTP application hop, external browser services, and optional reverse geocoding appear with ownership and unknowns |
| AC-11 | Produce a migration plan | Every required change has a prerequisite, owner, version constraints, compatibility test, rollback, and verification step |
| AC-12 | Execute the first supported migration in staging | Before evidence, reviewed configuration change, after evidence, functional smoke result, and rollback rehearsal are attached |
| AC-13 | Check compatibility | A supported conventional client can still connect where fallback is an explicit product requirement, and its classical result is reported accurately |
| AC-14 | Repeat scans and exports | Stable IDs and review decisions survive unchanged evidence, schema validation passes, and changed evidence prompts renewed review |
| AC-15 | Exercise privacy boundaries | Source scanning produces no outbound traffic, and version collection omits secrets |
| AC-16 | Reproduce the CLI workflow | A second developer follows repository instructions on Windows and Linux and produces valid reports with documented exit codes |

The public Hex Quirky edge is verified for the recorded hybrid key-agreement
observations. Its provider-controlled HTTP application hop remains **blocked**
under the owner's Render-only constraint. AC-12 remains supported by the controlled
reference migration; deployed logging hardening does not establish a deployed PQ
change. Production artifact rollback and independent reproduction have not been
rehearsed by this rollout.

## Roadmap and release gates

Current checkpoint: Phases 1-3 have implemented collectors/contracts and automated
evidence. Phase 4 has a verified controlled reference recipe; the live pilot has
verified privacy/runtime improvements and a blocked provider hop, with no deployed
PQ migration completed. Phase 5 has published documentation and platform CI;
independent reproduction remains open. The gates below remain conditional, not
completion claims.

### Phase 1 — Inventory foundation

Build on the existing CLI. Add provenance, versioned schemas, stable IDs, review records, and expanded regression fixtures.

Release gate — AC-01 through AC-03, AC-14, and source-scan privacy checks pass.

### Phase 2 — Python dependency and runtime inventory

Add requirements parsing, resolved environment import, container identity, and linked OpenSSL capability collection.

Release gate — AC-04 through AC-06 pass and Hex Quirky's declared and observed environments are distinguishable.

### Phase 3 — TLS observations and connection ownership

Implement explicit endpoint probes, certificate validation, hybrid offers, structured failures, and the connection map.

Release gate — AC-07 through AC-10 pass using controlled endpoints and a timestamped Hex Quirky observation.

### Phase 4 — First verified migration

Choose one supported TLS stack with controllable termination, document its supported versions, create the migration recipe, and verify it in staging.

Release gate — AC-11 through AC-13 pass. This completes the functional MVP.

### Phase 5 — Open-source release preparation

Publish installation instructions, schema and recipe documentation, contribution guidance, rule provenance, licensing review, security reporting instructions, and supported-platform results.

Release gate — AC-15 and AC-16 pass, earlier gates remain green, and the owner approves public publication.

### Later expansion

After the frozen acceptance and real-deployment gates, consider other dependency
ecosystems, language coverage beyond the current bounded Python analyzer, hosting
adapters, supported migration patches, continuous verification and signature recipes.
Further Python features, baseline comparison and SARIF stay deferred now.

Timing estimates follow implementation spikes for runtime collection and TLS verification. These phases are ordered by dependency rather than calendar commitments.

## Metrics and evaluation

Use an independently reviewed fixture corpus with source provenance and expected outcomes. Track false migration recommendations, missed seeded migration candidates, unknown results, and inventory coverage separately.

Initial release targets are zero forced SHA-256 replacements for the frozen fingerprint fixtures, zero verified labels on failed authentication fixtures, complete reporting of seeded file omissions, and successful reproduction of the staging migration by a second developer.

Publish the fixture count and measured precision and recall with every accuracy claim. A small synthetic corpus cannot establish accuracy on arbitrary repositories.

## Risks and decisions

| Risk or decision | Required treatment |
|---|---|
| Source matches do not establish purpose or runtime use | Retain review status and the limits of the frozen bounded syntax/data-flow analyzer |
| Provider controls public TLS | Track configuration ownership and provider prerequisites |
| Probe behavior varies across edges | Record address, location when known, time, and offered groups |
| Certificate trust cannot be established | Retain diagnostic evidence and require authenticated verification |
| Dependency constraints drift | Collect resolved versions and image identity |
| A client falls back to classical TLS | Record per-connection protection and explicit compatibility policy |
| An edge proxy leaves another hop exposed | Require hop-by-hop evidence for complete-path claims |
| Existing score suggests stronger assurance than evidence supports | Label it as a heuristic and keep verification status independent |

The reference recipe uses OpenSSL 3.5 `s_server` with hybrid, classical-only and
HTTPS smoke clients. The real application's required client scope and its
sensitivity/retention baseline are now owner-approved. Required browser/device
tests remain pending and retention exceptions remain open; see the
[connection/client/data review](PILOT_CONNECTIONS_CLIENTS_DATA.md). Before claiming
application-layer end-to-end protection, decide which parties may access plaintext
and define key distribution, authentication, lifecycle and recovery requirements.

## Source references

Historical planning evidence refers to December 4, 2026. The December 5 (IST)
rollout observations are linked above and summarized in
[the public evidence record](evidence/hex-render-2026-12-05.json). The deployment
can evolve independently after any recorded observation.

- [Hex Quirky source repository](https://github.com/Harshit-2118/quasi-hex-project)
- [Render web services and TLS termination](https://render.com/docs/web-services)
- [Render managed certificates](https://render.com/docs/tls)
- [OpenSSL 3.5 TLS group configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [NIST migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [NIST post-quantum FAQs](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)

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
