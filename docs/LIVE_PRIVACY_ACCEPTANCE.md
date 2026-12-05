# Live location privacy acceptance

Reviewed December 5, 2026 (IST), from owner-retained rollout evidence. This is
Codex-operated verification, not independent developer reproduction. It updates
the scoped pilot checkpoint without expanding the frozen analyzer or MVP scope.

## Deployment identity and baseline

[Hex Quirky PR #2](https://github.com/Harshit-2118/quasi-hex-project/pull/2) merged
as `f7a0cb92ce3677f8c2408d577a8a49f3bb9188b3`. Render deploy
`dep-dc9p3j3rjlhs73fp0fg0` was observed live at
`2026-12-05T04:24:08.652458Z` (09:54 IST). Auto-deploy remained off. The previous
live deploy was `dep-dc9hgvc9v7es73ermq6g`, source `66a5154`.
[Merged-commit CI](https://github.com/Harshit-2118/quasi-hex-project/actions/runs/47475474474)
passed all five jobs: Python 3.10/3.12 plus Node privacy helpers, optional H3, and
real Gunicorn/read-only Docker HTTP checks on ports 5000 and 10000.

The startup declaration matched the exact service/commit and new-instance log
labels: Python 3.12.16, OpenSSL 3.5.9 and Gunicorn 27.0.1, with zero runtime
collection errors. This is process-version evidence, not a signed attestation,
handshake observation or final image identity. The final app image digest remains
**null and blocked**; the old base-reference investigation concerns the prior
deployment and supplies no replacement digest for this one.

## Clean URLs

Before deployment, a synthetic legacy lookup visibly retained name/lat/lon in
the page URL. Afterwards, the same legacy name link resolved and the current URL
became `/`. Fresh lookup and main-map clicks kept `/`; detailed-map form POST
opened `/hex-view` at the selected center, and detailed-map cell lookup worked.
Refresh reset the main selection. The UI sends location/viewport inputs in POST
bodies and downloads export blobs instead of opening query-bearing export URLs.
Legacy GET API clients remain compatible. Incoming old URLs have already reached
the browser/provider before JavaScript cleanup; historical copies are not erased.

## No-store response controls

The live before sample lacked Cache-Control on the main page and location API;
POST `/api/name` returned 405. After rollout, **17 HTTP privacy checks passed**,
including POST encode/lookup, grid, batch, CSV/GeoJSON, detailed-map/alias form POST,
legacy GET, health and expected 400/404/405 cases. Every checked response carried
`Cache-Control: no-store`. Sampled page/location responses also carried
`Pragma: no-cache` and `Expires: 0`. Live 413/500 behavior was not deliberately
induced; the merged automated tests cover those paths.

Default HTTPS certificate chain/hostname validation was enabled. No new
negotiated-group measurement was performed in this rollout. The prior hybrid and
classical observations remain tied to their earlier endpoint/client/times.

## Application compatibility

The existing live app smoke suite passed, preserving health, addressing/geometry,
legacy names, batch, invalid-input rejection and the disabled geocoder. Chrome on
Windows also passed lookup, main/detailed map selection, grid preview toggle,
refresh behavior and actual CSV/GeoJSON downloads. Both files were created after
deployment and contained **3,000 matching synthetic records** (counts/name sets
and synthetic viewport checked). The privacy helper, versioned map helper and
service-worker response hashes matched the merged Git blobs.

The browser profile had visited the old deployment; the post-deploy page and
reload worked. That is a scoped update-path observation, not comprehensive worker
lifecycle/offline evidence. Firefox, Safari, Edge, real iOS/Android, GPS/clipboard
and PWA offline/recovery remain **pending**. Browser negotiated groups are unknown.
The Chrome binary version previously observed was 158.0.8127.89; no About-page
version or new device certification is claimed.

## Runtime issue, rollback and remaining gates

The bounded returned application log window contained 86 entries, 70 restricted
access-format entries and no HTTP 5xx in those returned access entries. It also
contained a Gunicorn control-socket permission error for `/.gunicorn`, corroborated
in the prior deployment's startup logs. That issue is **pre-existing and
unresolved**; passing HTTP flows do not make the log error disappear. This was
not a new full privacy-canary experiment or a provider-log audit.

The previous live deploy/source is the recorded rollback baseline. The merged
[rollback guide](https://github.com/Harshit-2118/quasi-hex-project/blob/f7a0cb92ce3677f8c2408d577a8a49f3bb9188b3/docs/LOCATION_PRIVACY.md)
includes failure triggers and local before/candidate/restored-source evidence.
Reconfirm provider artifact eligibility before use. No production artifact
rollback was performed. Restoring the baseline restores the URL/no-store gaps
and requires handling open pages and worker updates; it preserves the earlier
Gunicorn access-log fix.

The automatic first-party URL and HTTP no-store control fixes are verified for
the tested scope. Overall retention compliance remains **partial**: browser
form/session state, historical records, provider retention and third-party OSM
tile disclosure remain outside the guarantee. The Render edge-to-app HTTP gap
and final application-image digest remain **blocked**. A necessary deployed PQ
change, independent reproduction, accuracy-corpus review and full required-client
acceptance remain open. These privacy fixes are not a deployed PQ migration.

The [curated public evidence](evidence/hex-live-privacy-2026-12-05.json) records
scoped results and checksums of owner-retained originals. It is a separate public
summary, not a CLI inventory import or runtime attestation. Raw logs, instance
identifiers, local paths, package dumps and personal locations are not published.
