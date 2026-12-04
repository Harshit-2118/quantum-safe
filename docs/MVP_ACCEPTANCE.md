# MVP acceptance checkpoint

Scope frozen at source commit 9b411d4 on December 4, 2026. This checkpoint closes
existing PRD requirements. It does not add Python language features, dependency
ecosystems, baseline comparison, SARIF, or production deployment automation.

## Work admitted to this checkpoint

- AC-11 / REP-02 â€” Reviewable migration actions with owners, prerequisites, supported
  versions, compatibility, rollback, verification, and separate lifecycle states.
- AC-14 / OPS-04 â€” Committed report schemas and fixtures, validated exports, stable
  identities and renewed review after evidence changes.
- SEC-05 â€” A documented restricted redacted export with regression coverage.
- AC-16 â€” Correct onboarding and clean-checkout automated reproduction on supported
  platforms. Independent human reproduction remains a separate external gate.
- Retain evidence for existing source, dependency, TLS, staging and rollback gates.

## Acceptance ledger

| Gate | Checkpoint evidence | Remaining boundary |
|---|---|---|
| AC-01–03 | Fresh clean Hex scan: 50 files, 16 findings; scanner/CLI regressions | Bounded source evidence, not whole-program accuracy |
| AC-04–06 | Dependency/runtime controls retained; snapshot contract added | Deployment runtime/image remain unknown |
| AC-07–09 | Controlled classical/hybrid, trust and hostname tests | Local authenticated controls, not every deployed hop |
| AC-10 | Pilot connection map preserves evidence labels and unknown owners | Runtime associations need confirmation |
| AC-11 | Structured actions with complete plan fields; pilot blocker reviewed | Application owner/version prerequisites unresolved; no invented ready-to-apply plan |
| AC-12–13 | Fresh reference before/after, classical compatibility, HTTPS and rollback | Loopback reference server only |
| AC-14 | Six committed schemas; synthetic fixtures; stale/invalid/identity controls | Shape/integrity validation does not attest imported facts |
| AC-15 | Exclusions and source scan with TCP/HTTP/DNS denied; project not executed | Explicit runtime/probe modes are separate |
| AC-16 automated | Required Windows/Linux clean-install and CLI acceptance jobs added | Check the checkpoint commit's CI result before acceptance |
| AC-16 independent operator | Pending external reproduction | Different operator must follow Windows/Linux instructions |
| SEC-05 | Restricted allowlist export; privacy canaries and schema-negative tests | Counts/algorithm combinations are not guaranteed anonymous |

The checkpoint comprises the scope-freeze commit introducing schema 1.13 and
its schema-freshness portability follow-up. Its required workflow is `.github/workflows/linux.yml`: Linux full validation
and `windows-onboarding` clean installation/CLI checks. Inspect that commit's
[Actions result](https://github.com/Harshit-2118/quantum-safe/actions) rather than
reusing a previous green commit. Local lint, TypeScript, scanner/CLI, TLS controls,
acceptance checks, full synthetic stress and reference staging were run during
implementation. A separate fresh Windows source installation also passed
acceptance tests and the production build; the working checkout uses a shared
dependency junction that Turbopack refuses to bundle. Schema freshness is checked
by comparing regenerated file contents, without requiring Git metadata.

The full synthetic stress run passed 20 checks: 16 MB planted corpus in 27.4 s,
and 1,000 generated files in 3.8 s on the development Windows/Node 24 environment.
These are synthetic workload results, not general recall or production latency.
No gate is closed by a percentage estimate. Automated CI is not an independent
operator. AC-11 application prerequisites and AC-16 independent reproduction are
open; do not describe the whole PRD as fully accepted.

See [pilot review](PILOT_ACCEPTANCE.md) for the real source result and prerequisites,
and [report/action workflow](REPORTS_AND_ACTIONS.md) for reproduction instructions.

## Evidence boundaries

The original PRD's early TLS observations are historical. Saved Phase 3 evidence
later recorded an authenticated X25519MLKEM768 connection to the pilot endpoint.
Neither observation establishes current protection across every hop. The migration
recipe is an ephemeral OpenSSL reference server, not a deployed Hex Quirky migration.

The next milestone after this checkpoint is one scoped, reproducible real deployment
migration. Before selecting a change, record deployment identity, TLS ownership,
data/confidentiality assumptions, controllable configuration, client matrix,
before evidence, reviewable patch and rollback. Do not invent a required TLS edge
change when the observed edge already supports the desired key agreement.
