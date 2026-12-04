# MVP acceptance checkpoint

Scope frozen at source commit `9b411d4` on December 4, 2026. Updated December 5
with verified live pilot evidence. No further Python features, dependency
ecosystems, baseline comparison, SARIF or production deployment automation are
admitted by this evidence update.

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
| AC-01-03 | Automated controls pass; frozen `d85319d` pilot: 50 files/16 findings; latest default scan at deployed `66a5154`: 55 files/18 findings, clean checkout | Source observations have different code/options; two evidence-bound dismissals applied; 18 findings retained, zero pending source reviews; stale-evidence control reopens a finding |
| AC-04 | Requirements inventory controls pass | Declared constraints remain separate from resolved installations |
| AC-05-06 | Live startup inventory verified: Python 3.12.16, OpenSSL 3.5.9, Gunicorn 27.0.1, 10 packages, zero collection errors; deployed snapshot contract passes | Final application-image digest remains blocked by unavailable provider identity; resolved Python base reference recorded separately; runtime metadata is not handshake evidence |
| AC-07-09 | Controlled trust/failure controls pass; authenticated public-edge hybrid and classical probes pass after rollout | One endpoint/client/time; classical connection is not PQ-protected; PQ certificate authentication unestablished |
| AC-10 | Scoped connection inventory reviewed: public edge, provider HTTP, browser CDN/tiles, disabled geocoder, local storage and user actions; ownership/evidence states recorded | [Connection review](PILOT_CONNECTIONS_CLIENTS_DATA.md); provider HTTP blocked, third-party TLS groups/retention unknown; no complete-path protection claim |
| AC-11 | Structured plan/action machinery implemented; owner chose Render only; logging fix reviewed and deployed | Required PQ change across provider ingress is blocked; sensitivity/retention baseline and client scope approved, observed retention exceptions and required-client tests remain open |
| AC-12 | Supported OpenSSL reference recipe has before/after, HTTPS and rollback controls | Controlled staging evidence only for that PQ change; live logging fix is not a deployed PQ migration |
| AC-13 | Reference fallback controls and fresh authenticated X25519 compatibility at the public endpoint pass | Matrix recorded: Chrome lookup scoped pass; Edge, Firefox, Safari and real iOS/Android pending; browser groups and protection across other hops unestablished |
| AC-14 | Six schemas/fixtures, stable/stale record negatives and export validation pass; deployed snapshot imported successfully | Imported facts require provenance association, not shape validation alone |
| AC-15 | Default source privacy/exclusion controls pass; bounded live runtime collector omits arbitrary environment values/request data | Explicit network/runtime modes are separate; application logging check covers its stated stream/window |
| AC-16 automated | Windows/Linux clean-install CLI checks passed on the acceptance implementation | New documentation CI must pass; CI is not another developer |
| AC-16 independent operator | Pending external reproduction | Different developer follows Windows/Linux CLI and staging instructions, records versions/commands/outcomes |
| SEC-05 | Restricted allowlist CLI exports and canary negatives pass | Public deployment summary is a separately reviewed allowlist; counts/labels do not guarantee anonymity |

## Live deployment checkpoint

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

The exact Render deploy remains associated with `66a5154`. Its complete observed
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
   The logging fix changed sensitive-data retention, not key agreement. A necessary
   supported cryptographic change still needs scoped before/after, compatibility
   and rollback evidence on a real deployment.
3. **Independent reproduction: open.** Another developer must reproduce the CLI
   on Windows/Linux and the supported staging workflow. The implementing agent,
   operator authorization and CI do not satisfy this gate.
4. **Evidence completeness: open.** Obtain provider evidence of the final deployed
   application-image digest (blocked; base reference is separately recorded);
   complete the now-approved required client tests and resolve reviewed retention
   exceptions/provider unknowns. The scoped connection/data review is complete;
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
