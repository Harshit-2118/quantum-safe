# Hex Quirky acceptance review

Updated December 5, 2026 (IST) with both verified live deployments. The source
analyzer remains frozen at `python-ast-flow-7`; this update adds no detector features.

## Latest privacy rollout

The [live privacy checkpoint](LIVE_PRIVACY_ACCEPTANCE.md) records merged PR #2,
`f7a0cb9`, live Render deploy `dep-dc9p3j3rjlhs73fp0fg0`, 17 no-store HTTP
checks, existing smoke compatibility, and Chrome clean-URL/map/export verification.
Its [public summary](evidence/hex-live-privacy-2026-12-05.json) keeps the image digest
null/blocked and the provider HTTP hop blocked. The automatic-URL and no-store
controls are verified for scope; overall retention/client acceptance remains
partial. A pre-existing Gunicorn control-socket permission error remains open.
The source reviews and TLS probes below concern the earlier `66a5154` rollout;
they were not rerun or automatically transferred to `f7a0cb9`.

## Historical source observations and review queue

The frozen `d85319d` pilot scan recorded 50 files, 27 Python modules and 16 findings:
15 inventory observations and one dynamic development-server HTTP message needing
review. Those counts remain historical evidence for that checkout/options.

The most recent recorded clean default source scan, at historical commit
`66a51549cc6e6d4754dbe265f155cb8249734a2d`, records 55 files and 18 findings:
16 inventory observations and two review items, with complete coverage within its
declared scope. Python AST analysis was not requested for this report. The second
dynamic URL is the constructed loopback target in the new Gunicorn test. The
development message and test URL do not prove production cleartext exposure.
The two evidence-bound reviews are now recorded and applied: both are dismissed
for this source scope, with reasons tied to the deployed source commit. All 18
findings are retained, and the reviewed scan has zero pending source reviews.
Changing a stored evidence hash reopens one finding and its severity gate.
Neither a dismissed source match nor source score certifies application protection.

`app.py:376` is inside the development `__main__` block; production imports
`app:app` via Gunicorn. The test uses the literal loopback address and ephemeral
loopback-bound port and is excluded from the production image. The reviewed
[decisions, hashes and source links](evidence/hex-source-reviews-2026-12-05.json)
are portable metadata; the project-bound CLI store remains private. The reviewer
is Codex, not an independent developer.

## Earlier deployment and actual runtime: verified for the recorded scope

[Application PR #1](https://github.com/Harshit-2118/quasi-hex-project/pull/1) merged
as `66a5154`; Render deploy `dep-dc9hgvc9v7es73ermq6g` became live at
2026-12-04T19:46:35Z (December 5 in IST). Auto-deploy remains off. The live startup
record's service/commit association was corroborated with the Render deployment
and new-instance log labels. It reports:

| Field | Observed deployed value |
|---|---|
| Python | 3.12.16 |
| Linked OpenSSL | 3.5.9 |
| Gunicorn | 27.0.1 |
| Flask | 3.1.3 |
| PyYAML | 6.0.4 |
| Installed package count | 10 |
| Collection errors | 0 |
| Final application image digest | Blocked: provider identity unavailable |
| Resolved Python base reference digest | Recorded separately in image-identity evidence |

The snapshot passes QuantumSafe's committed contract and was imported with the
clean production-commit source inventory. This is an observed process inventory,
not an inference from a Python tag or dependency constraint, and it does not prove
active TLS negotiation inside the application. The service still uses TCP health
checks; the rollout separately exercised `/api/health` and the app smoke suite.

## Image identity: observed base, blocked application digest

The deployed build log resolves `docker.io/library/python:3.12-slim` to
`sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`.
This is the **base reference**, not the final application image. The complete
returned build-log window confirms export/push completion without publishing a
final image digest. The exact deploy API returns the source commit but no image
identity; Render's API contract excludes `deploy.image` from Git-backed deploys.
No authenticated dashboard session was available, and no new authorization was
granted. None of this permits substituting a CI image ID or rebuilding locally
and labelling the result the production artifact.

The [image-identity record](evidence/hex-image-identity-2026-12-05.json) keeps the
final digest null and blocked pending provider-supplied final manifest identity
associated with this deploy. A future approved immutable-image rollout could
establish identity for a future deploy; no such change was made here. See the
[Render deploy API](https://api-docs.render.com/reference/retrieve-deploy) and
[Docker build/storage model](https://render.com/docs/docker).

## Actual deployed fix: privacy logging

The before test deliberately used public synthetic zero coordinates and a unique
marker; the application access stream retained the query. The reviewed patch
omits request targets, queries, client IPs, referrers and user agents from that
stream while retaining method, status, byte count and duration. It also emits
bounded startup runtime inventory without a public diagnostic endpoint.

After deployment, five controlled requests had matching method/status/size entries
inside a complete 20-entry new-instance application-log window. All query/referrer/
agent canaries were absent and every returned entry used the restricted format.
This is a scoped positive-log check, not a conclusion drawn from an empty query.
Provider request logs, browser history and historical application logs are outside
the guarantee. No real user coordinates were inspected.

Live compatibility passed for health, map/static/PWA routes, encode/lookup,
address/geometry behavior, batch, invalid inputs, method rejection and disabled
reverse geocoding. [Application CI](https://github.com/Harshit-2118/quasi-hex-project/actions/runs/47411680502)
also passed Python 3.10/3.12, actual Gunicorn before/after/restored-config controls,
optional H3 regression checks and non-root/read-only Docker tests on ports
5000/10000. CI container observations remain separate from the deployed snapshot.

## Public TLS and blocked Render boundary

After the earlier PR #1 rollout, probes validated the certificate and TLS 1.3 X25519MLKEM768.
A separate authenticated X25519-only probe passed and is labelled classical.
These observations cover one public endpoint/client/time. Early planning trust
failures and rejected hybrid offers were superseded by later authenticated
observations and cannot justify an invented edge change. Public-edge hybrid
support existed before this patch.

The owner explicitly chose **Render only**. The provider terminates public TLS
and forwards HTTP to the application; the observed Gunicorn HTTP listener is
consistent with that architecture. **State: blocked by provider-controlled
ingress.** This is documentation/listener evidence, not an internal packet capture.
Adding TLS settings inside the app cannot establish protection across the preceding
provider HTTP hop. A supported provider mechanism or separately reviewed
application-layer design would be required to close that requirement.

The [connection/client/data review](PILOT_CONNECTIONS_CLIENTS_DATA.md) now maps
browser CDN/tile hops and records a scoped Chrome lookup pass with loaded tile and
marker resources. Browser TLS groups remain unknown. The owner approved the
sensitivity/retention baseline and requires Firefox, Safari and real mobile tests;
those tests and Edge remain pending. Automatic first-party URL persistence and API no-store controls are now
verified fixed at `f7a0cb9`; historical URLs, browser form/session state, third-party
disclosure and provider/browser retention remain outside that guarantee. The server-side
geocoder remains disabled. PQ certificate authentication is not established.
The provider block is separate from the dynamic source-finding
review records; it is not evidence that the development log itself is vulnerable.

## Rollback and remaining acceptance

For the earlier PR #1 rollout, deploy `dep-dc7ts2d9fdbs73cbmrm0` at `d85319d` was the
rollback target. The [application runbook](https://github.com/Harshit-2118/quasi-hex-project/blob/66a51549cc6e6d4754dbe265f155cb8249734a2d/docs/QUANTUMSAFE_RENDER_REVIEW.md)
defines failure triggers, deployment identity checks, artifact restoration and
post-rollback compatibility checks. Artifact eligibility must be reconfirmed before
use. No production rollback was needed or performed. CI configuration restoration
and the OpenSSL reference rollback are verified controls, not a Render artifact
rollback rehearsal.

This checkpoint completes the authorized live logging/runtime rollout. It leaves
the real deployed PQ-change milestone open: select a necessary supported change
within the owner's allowed architecture, retain authenticated before/after scope,
test required clients and rehearse its rollback. Independent developer reproduction,
final application-image identity, pending required-client tests and resolution
of reviewed retention exceptions are still required. Owner approval of the
baseline does not prove implementation compliance.
The two current source reviews are resolved; they do not close the provider gap.
Do not replace SHA-256 vocabulary fingerprints or claim whole-application E2E PQ
protection from the source score, runtime version or one successful TLS probe.

## Published evidence policy

[The reviewed public summary](evidence/hex-render-2026-12-05.json) records deployment
identity, observations, gate states, CI references and checksums of owner-retained
originals. It is a separately reviewed allowlist summary, not a restricted CLI
report or runtime attestation. Raw inventories, package dumps, request markers,
instance/log identifiers, local paths and logs are not committed. The existing
schema fixtures remain synthetic. Saved observations do not guarantee future state.
