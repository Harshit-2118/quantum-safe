# MVP acceptance checkpoint

December 10 scanner update: [bounded crypto API coverage](CRYPTO_API_COVERAGE.md)
adds Python `cryptography` and Node key-generation/AEAD/signature inventory with
literal-size provenance. The 14-site development API gate and regression tests
do not complete independent labeling, general accuracy or deployed migration.
Render ingress and image identity blockers below remain open.

Historical scope frozen at source commit `9b411d4` on December 4, 2026. Updated December 5
with verified live pilot evidence. No further Python features, dependency
ecosystems, baseline comparison, SARIF or production deployment automation are
admitted by this evidence update.

On December 10, the owner started a separate [scanner quality track](SCANNER_QUALITY.md)
prioritizing Python and JavaScript/TypeScript over further pilot application fixes.
It adds SHA-512 inventory, web JS/TS syntax parity and a four-source development
benchmark (11/12 selected operations before, 12/12 after). Q1 engineering checks
are automated; independent labels, precision/false-recommendation evaluation and
the broader Q2-Q5 gates remain pending. These changes do not close any provider,
image digest, client, independent operator or deployed PQ migration gate below.

The subsequent `typescript-bindings-2` increment adds single-file Node digest
alias/value evidence, conservative mutation/shadowing controls and JS flow counters
within schema 1.13. Real-source JS/TS flow evidence increases from 0/3 to 3/3 selected
operations. This starts Q3's JS/TS subset; it does not complete the quality track.

The next increment `typescript-interprocedural-3` adds bounded local helper
parameter/return tracking and caller chains. On an expanded five-source development
corpus, 12/14 selected algorithm-site labels before become 14/14 after, including
two algorithms passed to oauth-sign's shared HMAC helper. Context-isolation and
helper-limit regressions supplement the previous suites. Independent accuracy and
all provider/deployment gates remain open.

`typescript-modules-4` adds a bounded CLI ES-module subset, project-bound review
hashes and path-bearing caller evidence. Module tests cover ambiguity, cycles,
exclusions, mutation and scope. Actual two-file production-source evidence links
the migration action module to its hash helper while retaining known omitted
dependencies as incomplete. This does not close independent accuracy or deployment
gates, and CommonJS/package/dynamic linking remains unsupported.

## Accepted engineering work

Inventory schema 1.13, stable IDs, evidence-bound review/action records, six report
contracts and synthetic fixtures, restricted redacted CLI exports, and corrected
onboarding are implemented. QuantumSafe commit `36f9f47` passed clean-install
Windows onboarding and full Linux validation in
[run 47389185425](https://github.com/Harshit-2118/quantum-safe/actions/runs/47389185425).
This documentation revision must retain green CI. Automated tests do not close
the independent operator gate.

## Acceptance ledger

| Gate | Evidence/status | Remaining boundary |
|---|---|---|
| AC-01-03 | Automated controls pass; frozen `d85319d` pilot: 50 files/16 findings; most recent recorded default scan at historical `66a5154`: 55 files/18 findings, clean checkout | Source observations have different code/options; two evidence-bound dismissals applied; 18 findings retained, zero pending source reviews; stale-evidence control reopens a finding; source scan/reviews not rerun at now-deployed `f7a0cb9` |
| AC-04 | Requirements inventory controls pass | Declared constraints remain separate from resolved installations |
| AC-05-06 | Live startup inventory verified: Python 3.12.16, OpenSSL 3.5.9, Gunicorn 27.0.1, prior snapshot contract passes; latest `f7a0cb9` startup declarations corroborate Python/OpenSSL/Gunicorn and zero collection errors | Final application-image digest remains blocked by unavailable provider identity; resolved Python base reference recorded separately; runtime metadata is not handshake evidence |
| AC-07-09 | Controlled trust/failure controls pass; authenticated public-edge hybrid and classical probes passed after the earlier PR #1 rollout | No new group measurement for PR #2; one earlier endpoint/client/time; classical connection is not PQ-protected; PQ certificate authentication unestablished |
| AC-10 | Scoped connection inventory reviewed: public edge, provider HTTP, browser CDN/tiles, disabled geocoder, local storage and user actions; ownership/evidence states recorded | [Connection review](PILOT_CONNECTIONS_CLIENTS_DATA.md); provider HTTP blocked, third-party TLS groups/retention unknown; no complete-path protection claim |
| AC-11 | Structured plan/action machinery implemented; owner chose Render only; logging and automatic-URL/no-store fixes reviewed, deployed and verified for scope | Required PQ change across provider ingress is blocked; sensitivity/retention baseline and client scope approved, automatic-URL and HTTP no-store controls verified; browser/provider/third-party retention and required-client tests remain open |
| AC-12 | Supported OpenSSL reference recipe has before/after, HTTPS and rollback controls | Controlled staging evidence only for that PQ change; live logging/URL/no-store fixes are not a deployed PQ migration |
| AC-13 | Reference fallback controls and authenticated X25519 compatibility at the earlier PR #1 endpoint/time pass | Matrix updated: Chrome lookup, map selection, detailed map, grid preview, refresh and export downloads scoped pass; Edge, Firefox, Safari and real iOS/Android pending; browser groups and protection across other hops unestablished |
| AC-14 | Six schemas/fixtures, stable/stale record negatives and export validation pass; deployed snapshot imported successfully | Imported facts require provenance association, not shape validation alone |
| AC-15 | Default source privacy/exclusion controls pass; bounded live runtime collector omits arbitrary environment values/request data | Explicit network/runtime modes are separate; application logging check covers its stated stream/window |
| AC-16 automated | Windows/Linux clean-install CLI checks passed on the acceptance implementation | New documentation CI must pass; CI is not another developer |
| AC-16 independent operator | Pending external reproduction | Different developer follows Windows/Linux CLI and staging instructions, records versions/commands/outcomes |
| SEC-05 | Restricted allowlist CLI exports and canary negatives pass | Public deployment summary is a separately reviewed allowlist; counts/labels do not guarantee anonymity |

## Latest live privacy checkpoint

PR #2 / `f7a0cb9`, deploy `dep-dc9p3j3rjlhs73fp0fg0`, is verified live at
04:24:08Z on December 5. Seventeen no-store HTTP checks, existing app smoke,
Chrome clean-URL/main/detailed-map/refresh flows and CSV/GeoJSON downloads passed;
both downloads contained 3,000 matching synthetic records. Three served assets
matched merged source. All five application CI jobs passed. The
[live acceptance](LIVE_PRIVACY_ACCEPTANCE.md) and
[public evidence](evidence/hex-live-privacy-2026-12-05.json) retain exact scope.

The scoped automatic-URL and no-store fixes are verified; broad retention/client
acceptance remains partial. The pre-existing Gunicorn control-socket permission
error is unresolved. The prior live `66a5154` deploy is the recorded rollback
baseline for this rollout; no production artifact rollback was performed. The
Render HTTP hop and final image digest remain blocked. The older source review,
base-reference and TLS evidence below are not reassigned to `f7a0cb9`.

## Earlier logging/runtime deployment checkpoint

[Hex Quirky PR #1](https://github.com/Harshit-2118/quasi-hex-project/pull/1) merged
as `66a51549cc6e6d4754dbe265f155cb8249734a2d`. Render deploy
`dep-dc9hgvc9v7es73ermq6g` was observed live on December 5 (IST).
[Merged application CI](https://github.com/Harshit-2118/quasi-hex-project/actions/runs/47411680502)
passed all five jobs. The deployed startup record matched the service/commit and
new-instance logs, and the actual Python/OpenSSL/package snapshot was validated.

The original application access stream recorded an authorized synthetic location
query. After the patch, a complete new-instance window contained 20 operational
entries, with positive method/status/size matches for five probes and no query,
referrer or user-agent canaries. The live app smoke suite and certificate-validating
hybrid/classical checks passed. This verifies the logging/runtime rollout for its
stated scope. It does not retroactively remove old logs or cover provider logs.

The prior live deploy `dep-dc7ts2d9fdbs73cbmrm0` at `d85319d` is recorded as the
rollback target. CI exercised configuration restoration and the separate reference
recipe rehearsed rollback. No production Render artifact rollback was performed;
all rollout checks passed. Reconfirm artifact retention eligibility before a
future rollback. Do not label the recorded procedure a production rehearsal.

## Source-review and image-identity cleanup

The two default HTTP source findings at `66a5154` now have current, reasoned
`dismissed` reviews. `app.py:376` is a development message under `__main__`, which
the deployed `gunicorn app:app` command does not execute. The second URL is
constructed with a literal loopback host for isolated Gunicorn tests, excluded
from the production image. All 18 findings remain visible: 16 initial inventory
observations plus two reviewed dismissals. The reviewed scan has zero pending
source reviews and exits 0 with `--fail-on high`. A changed-hash control reopens
one review and exits 1. These are Codex reviews, not independent human reproduction.
See the [portable review summary](evidence/hex-source-reviews-2026-12-05.json).

The historical image investigation concerns the `66a5154` deploy. Its complete observed
build-log window records the resolved Python base reference, but no final app
image digest. The API's `deploy.image` field is documented as unavailable for
Git-backed deploys. Thus the **final application image identity is blocked**, not
closed using a base, layer, CI image or Git digest. The separate
[image-identity evidence](evidence/hex-image-identity-2026-12-05.json) records the
base reference and provider evidence needed to unblock the final digest. No new
Render deployment, hosting change or authorization was performed for cleanup.

## Explicit blocked/open checkpoints

1. **Render ingress: blocked.** Provider documentation and the HTTP Gunicorn
   listener establish the ownership/transport boundary; this is not a packet
   capture of Render's internal network. The owner chose to keep Render. Closing
   the requirement needs an established provider encryption mechanism or a
   separately reviewed application-layer trust/key-lifecycle design.
2. **Real deployed PQ migration: open.** Public-edge hybrid TLS already existed.
   The logging, URL and no-store fixes changed privacy controls, not key agreement. A necessary
   supported cryptographic change still needs scoped before/after, compatibility
   and rollback evidence on a real deployment.
3. **Independent reproduction: open.** Another developer must reproduce the CLI
   on Windows/Linux and the supported staging workflow. The implementing agent,
   operator authorization and CI do not satisfy this gate.
4. **Evidence completeness: open.** Obtain provider evidence of the final deployed
   application-image digest (blocked; base reference is separately recorded);
   complete the now-approved required client tests and resolve remaining browser,
   provider and third-party retention exceptions and unknowns, plus the pre-existing
   runtime control-socket issue. The scoped connection/data review is complete;
   complete-path protection is not. Independently review the accuracy corpus before
   broader accuracy claims. Production artifact rollback remains unrehearsed.

No percentage estimate or overall PQ-security label closes these gates. Preserve
the SHA-256 vocabulary/address format and avoid inventing a public-edge migration
where authenticated hybrid negotiation already succeeds.

The full synthetic stress run at the frozen acceptance checkpoint passed 20 checks:
16 MB in 27.4 s and 1,000 generated files in 3.8 s on development Windows/Node 24.
These are workload measurements, not general accuracy or production latency.

See [pilot review](PILOT_ACCEPTANCE.md), [public evidence summary](evidence/hex-render-2026-12-05.json),
and [report/action workflow](REPORTS_AND_ACTIONS.md). Raw owner-held reports/logs
stay outside this public repository; only the reviewed deployment summary is added.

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
