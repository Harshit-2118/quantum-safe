# QuantumSafe product requirements

Draft version 1.0

Status tracking — requirements below retain their original planning baseline.
See [the frozen MVP acceptance ledger](MVP_ACCEPTANCE.md) for current implementation
evidence, open gates, and the boundary before a real deployment migration.
Prepared December 4, 2026
Product owner — Harshit
Initial implementation — QuantumSafe Scanner
Release target — a local application inventory, an evidence-based migration plan, and verification of one supported migration

## Product purpose

QuantumSafe helps developers discover cryptography across an application, understand which uses require changes, and verify a supported migration to post-quantum protection. It connects source evidence, resolved dependencies, runtime capabilities, and deployed TLS observations into one reviewable report.

The first release serves developers who control an application repository and can inspect its deployment. Hex Quirky is the first pilot. Product success requires a developer to identify the component that controls a cryptographic operation, make an appropriate change, and obtain evidence of the resulting behavior.

## Evidence from Hex Quirky

The reviewed local application is Harshit-2118/quasi-hex-project at commit d85319d. The application maps geographic coordinates to names and includes a Flask API, static browser assets, a frozen vocabulary, benchmark tooling, and a Render Docker deployment.

| Observation | Evidence | Product implication |
|---|---|---|
| The revised source scan processed 50 files and recorded 16 matches | Scanner review against app commit d85319d | Preserve both findings and coverage |
| Eleven SHA-256 matches support vocabulary integrity and reproducibility | compound_names.py, tools, and tests | Require purpose review before recommending a replacement |
| Four HTTP matches refer to loopback or reserved test destinations | Docker health check, CI, and mocked tests | Classify destination context and preserve observations |
| One HTTP host is dynamic in a development startup message | app.py line 376 and config.yaml | Show uncertainty, then let a reviewer resolve it with configuration evidence |
| Production requirements declare Flask >=3.0, PyYAML >=6.0, and Gunicorn >=21.2 | requirements.txt | Declarations do not establish deployed versions |
| The base image is python:3.12-slim | Dockerfile | Capture resolved image identity and runtime OpenSSL separately |
| A public TLS probe negotiated TLS 1.3, TLS_AES_256_GCM_SHA384, and X25519 | Probe of quasi-hex-demo.onrender.com on December 4, 2026 | Record the negotiated group separately from the cipher suite |
| Offering only X25519MLKEM768 produced a handshake failure | Same endpoint and probe session | Report failure for that offered group, endpoint, and observation time |
| Certificate verification failed using the available local CA bundle | OpenSSL verification probe | Keep endpoint authentication unresolved and withhold verified protection status |
| Render documents TLS termination at its load balancer and HTTP forwarding to the app | Provider documentation | Attribute the public TLS configuration to the hosting edge |
| The browser uses external CDN and map endpoints, and reverse geocoding is optional | Templates and app.py | Inventory each connection and its data exposure independently |

These observations describe one checkout and one probe location and time. The live deployment commit, installed packages, runtime OpenSSL build, complete certificate chain, and other network paths require further evidence.

The review supports preserving Hex Quirky's frozen SHA-256 format. It identifies public transport configuration and runtime inventory as migration work. Application-layer end-to-end encryption needs a separate design decision about who can read location requests.

## Users and workflows

### Application developer

Runs a local command against a checkout, reviews source and dependency evidence, resolves ambiguous findings, and exports a prioritized plan.

### Deployment operator

Identifies TLS termination and internal hops, supplies runtime inventory, runs authorized endpoint probes, and verifies the deployed change.

### Open-source maintainer

Reviews a small migration patch with compatibility evidence, rollback instructions, and explicit supported versions.

The initial product supports these roles in one repository. Organization-wide asset discovery and team administration follow later.

## Current implementation baseline

The private repository already contains a Next.js interface, 126 regex rules, JSON and other export helpers, and a local CLI with text and JSON output. The CLI groups matches, reports file coverage, detects PQC text signals, and supports exclusions, size limits, and severity thresholds.

Findings currently distinguish inventory observations from items needing review. SHA-256 mentions and literal loopback or reserved test HTTP destinations remain visible as observations. Dynamic destinations require review. Inventory observations are excluded from the readiness calculation and CLI failure threshold.

The current score is a heuristic over source evidence. Current dependency inspection and TLS probes were performed during the pilot review. Automated dependency resolution, endpoint probing, runtime collection, and migration verification remain proposed work.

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

The Hex Quirky live endpoint may remain blocked on provider configuration or certificate verification. That state must be reported with its specific prerequisite. The first verification recipe can be demonstrated on controlled staging infrastructure while retaining Hex Quirky as the inventory pilot.

## Roadmap and release gates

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

Add JavaScript and other dependency ecosystems, syntax-aware source analysis, more hosting adapters, supported migration patches, continuous deployment verification, and signature migration recipes as their protocol and client support can be tested.

Timing estimates follow implementation spikes for runtime collection and TLS verification. These phases are ordered by dependency rather than calendar commitments.

## Metrics and evaluation

Use an independently reviewed fixture corpus with source provenance and expected outcomes. Track false migration recommendations, missed seeded migration candidates, unknown results, and inventory coverage separately.

Initial release targets are zero forced SHA-256 replacements for the frozen fingerprint fixtures, zero verified labels on failed authentication fixtures, complete reporting of seeded file omissions, and successful reproduction of the staging migration by a second developer.

Publish the fixture count and measured precision and recall with every accuracy claim. A small synthetic corpus cannot establish accuracy on arbitrary repositories.

## Risks and decisions

| Risk or decision | Required treatment |
|---|---|
| Regex matches lack purpose and data flow | Keep review status and add syntax-aware analysis in later phases |
| Provider controls public TLS | Track configuration ownership and provider prerequisites |
| Probe behavior varies across edges | Record address, location when known, time, and offered groups |
| Certificate trust cannot be established | Retain diagnostic evidence and require authenticated verification |
| Dependency constraints drift | Collect resolved versions and image identity |
| A client falls back to classical TLS | Record per-connection protection and explicit compatibility policy |
| An edge proxy leaves another hop exposed | Require hop-by-hop evidence for complete-path claims |
| Existing score suggests stronger assurance than evidence supports | Label it as a heuristic and keep verification status independent |

Before Phase 4, choose the initial staging TLS stack, supported client matrix, acceptable fallback policy, and data confidentiality target. Before claiming application-layer end-to-end protection, decide which parties may access plaintext and define key lifecycle and recovery requirements.

## Source references

The application evidence refers to the reviewed checkout and recorded probes from December 4, 2026. The deployment configuration may evolve independently.

- [Hex Quirky source repository](https://github.com/Harshit-2118/quasi-hex-project)
- [Render web services and TLS termination](https://render.com/docs/web-services)
- [Render managed certificates](https://render.com/docs/tls)
- [OpenSSL 3.5 TLS group configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [NIST migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [NIST post-quantum FAQs](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)
