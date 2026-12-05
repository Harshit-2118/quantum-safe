# Hex Quirky connections, clients and data review

Baseline review December 5, 2026 (IST). Historical source scope:
[`66a51549cc6e6d4754dbe265f155cb8249734a2d`](https://github.com/Harshit-2118/quasi-hex-project/tree/66a51549cc6e6d4754dbe265f155cb8249734a2d).
Deployment association and earlier probes are in the
[deployment record](evidence/hex-render-2026-12-05.json). This review changes
documentation only. It neither deploys privacy fixes nor establishes E2E PQ protection.

## Live privacy update at `f7a0cb9`

The [live privacy acceptance](LIVE_PRIVACY_ACCEPTANCE.md) supersedes the original
URL and no-store findings below for the tested first-party flows. New UI requests
use POST bodies, map URLs stay clean, legacy links resolve then clear location
fields, and checked API/page responses have no-store headers. Legacy GET API
clients and third-party tile paths can still carry locations. Browser/provider
retention and full required-client acceptance remain partial/unknown. The original
source anchors and header sample remain historical, not current defects at `f7a0cb9`.

## Connection map

IDs below identify review rows, not CLI finding IDs. Source declaration, browser
resource observation and authenticated TLS negotiation are different evidence.
The inventory covers audited routes/templates, not packet capture of every client,
provider network, browser extension or operating-system connection.

| ID | Source -> destination / termination | Data and purpose | Owner | Evidence / protection state |
|---|---|---|---|---|
| C1 | Browser -> Render public edge, `quasi-hex-demo.onrender.com:443` | Pages/assets, coordinates, reversible names, viewport bounds, batch points and exports | Render TLS; application routes | Live HTTP and Chrome lookup observed. Earlier OpenSSL 3.5.7 probes validated TLS 1.3 X25519MLKEM768; forced X25519 validated separately and is classical. Browser negotiated group unknown. |
| C2 | Render edge -> Gunicorn HTTP listener on port 10000 | Decrypted C1 requests/responses | Render managed ingress; owner requires Render only | **Blocked**. Provider documentation plus HTTP listener evidence, not internal packet capture. Public TLS and runtime OpenSSL do not close this hop. |
| C3 | Browser -> `unpkg.com/leaflet@1.9.4/dist/` HTTPS CDN | Leaflet JS/CSS, marker images; browser/network metadata | Application selects dependency; UNPKG/CDN operates transport | Declared in both map templates. Chrome executed Leaflet and loaded marker images. No independent TLS group measurement. Version pinned; no SRI attributes observed. Third-party JS executes in page context. |
| C4 | Browser -> `tile.openstreetmap.org/{z}/{x}/{y}.png` HTTPS | Tile coordinates reveal viewed region; IP/time and browser metadata | Application selects tiles; OSM provider operates service | Both templates declare it; Chrome DOM showed 28 loaded tile images for the synthetic location. Provider retention and negotiated group unverified. Browser cache may satisfy resources; DOM is not a fresh network capture. |
| C5 | Browser -> `www.openstreetmap.org/copyright` | Attribution navigation when selected | User/browser and OSM | Link only; not an automatically active API connection. |
| C6 | Flask -> `nominatim.openstreetmap.org/reverse` HTTPS | Precise coordinates rounded to six decimals, language and place result | App owner enables; provider operates geocoder | **Disabled** in config; live `/api/place` returns 404. No outbound call asserted. Re-review TLS, policy and retention before enabling. |
| C7 | Flask -> local vocabulary/SQLite data | Public word parts and name/address calculations | App owner | Local source inspection. No external DB/cache/queue detected in audited request routes; no location write found there. Schema setup and vocabulary-writing helpers exist; this is not a guarantee of no filesystem writes. |
| C8 | Device geolocation -> browser -> C1, on My Location | Device coordinates | User/browser permission; app route | Source-declared, not exercised: no personal GPS access granted. |
| C9 | Page -> user clipboard/downloads/shared URL | Names, coordinates or exported cell data | User/browser/OS | Explicit user actions; Clipboard/downstream retention unverified; synthetic downloads verified in the later live update. |

C1 includes `/api/name`, `/api/lookup`, `/api/grid`, `/api/batch`,
`/api/export/geojson`, `/api/export/csv`, `/hex-view` (and its alias), health and
assets. GET queries can contain locations/names/bounds; batch uses POST. No
additional required external application API was found in this source scope.

Source anchors: [routes and conditional geocoder](https://github.com/Harshit-2118/quasi-hex-project/blob/66a51549cc6e6d4754dbe265f155cb8249734a2d/app.py),
[main map](https://github.com/Harshit-2118/quasi-hex-project/blob/66a51549cc6e6d4754dbe265f155cb8249734a2d/templates/index.html),
[detailed map](https://github.com/Harshit-2118/quasi-hex-project/blob/66a51549cc6e6d4754dbe265f155cb8249734a2d/templates/hexagon_view.html),
[configuration](https://github.com/Harshit-2118/quasi-hex-project/blob/66a51549cc6e6d4754dbe265f155cb8249734a2d/config.yaml).
See [Render TLS termination](https://render.com/docs/web-services#tls).

## Required client compatibility matrix

The owner requires Firefox, Safari and mobile in addition to desktop Chromium.
Unavailable tests remain pending. A functional UI pass does not establish its
negotiated key exchange, complete feature compatibility or general availability.

| Client/profile | Observed result | Remaining acceptance work |
|---|---|---|
| Chrome on Windows, installed binary 158.0.8127.89 | **Scoped live pass at f7a0cb9**: lookup, map-click encode, detailed grid/cell lookup, grid preview, clean URLs, refresh reset, CSV/GeoJSON downloads; assets match merged source | Clipboard, permissions/GPS and offline/recovery flows pending; browser TLS group unknown |
| Edge on Windows, installed binary 158.0.4370.45 | **Pending**: native app selection failed because window was minimized; no app interaction verified | Run same functional suite and record active browser version/TLS evidence |
| Firefox desktop | **Pending**, no test session available | Required functional suite, versions and transport observations |
| Safari on macOS | **Pending**, no macOS/Safari session available | Required functional suite, versions and transport observations |
| Safari on real iOS device | **Pending**, device unavailable | Touch/layout, functional suite, permissions, clipboard/export, PWA/offline/recovery |
| Chrome on real Android device | **Pending**, device unavailable | Same mobile suite; responsive emulation would not replace real-device evidence |
| OpenSSL 3.5.7 default and hybrid-only offers | **Pass for recorded public-edge probes**: certificate-validating X25519MLKEM768 | Not a browser, third-party-hop check or PQ certificate-authentication claim |
| OpenSSL 3.5.7 forced X25519 | **Pass, classical**: authenticated conventional fallback | Connection is not PQ-protected; preserve this explicit compatibility label |
| Python urllib 3.11.9 / OpenSSL 3.0.13 | **Scoped pass**: six live HTTP/header checks with default certificate validation | No negotiated group measured; no browser/UI coverage |
| Backend Python 3.10 / 3.12 and Docker CI | Prior application CI passed | Server regression controls, not browser client acceptance |

Chrome used only `magicpumpkin.wackyplum.wonkypine`, resolving approximately to
zero coordinates. At the historical baseline, lookup left `lat`, `lon` and `name` in the URL;
the later verified rollout clears them and new selections retain a clean URL.
The result was observed through the browser UI and read-only DOM resource state.
Installed binary versions are filesystem observations, not independently read
from the running browser's About page. No real coordinates, GPS or clipboard were
used. This is Codex-operated evidence, not independent developer reproduction.

Reproduction: open the public origin with the named browser/version, look up the
synthetic name, verify coordinates/marker and URL behavior, then exercise the
pending flows above using synthetic inputs. Record OS/device/version/time,
expected/actual outcome and failures. Use an authorized device location only for
the separate permission/GPS cases. Record permission-denied behavior too. Test
offline shell fallback separately from offline maps/API, then reconnect. Measure
negotiated groups separately where supported; unknown is a valid observation.

## Owner-approved sensitivity and retention baseline

Approval was supplied in this task: precise coordinates, reversible location
names and viewport/tile coordinates are sensitive; the app should not intentionally
retain request/location data. Browser and provider retention remain unknown until
separately verified. This approves a target policy, not current compliance.
IP/referrer/time metadata can also correlate activity and needs scoped handling.

| Surface | Observed handling / retention | Decision and remaining work |
|---|---|---|
| Application location requests | No request-location persistence found in audited Flask routes; values and results exist in process memory | Static review only. Do not claim verified memory erasure or absence of provider storage. |
| App access logs | Restricted format verified in the earlier bounded live window | Keep verified scope. Historical logs and provider request logs excluded; no retroactive deletion proven. |
| Page URL | Baseline created location-bearing URLs; live f7a0cb9 keeps new UI URLs clean and clears legacy location fields | **Scoped fix verified**. Old URLs/history/shared copies are not erased; form/session retention remains unverified. |
| DOM and map | Current name/coordinates/markers in page memory | Page-lifetime handling expected; browser crash/session restore or OS memory retention not measured. |
| Browser HTTP cache | Baseline lacked no-store; 17 live f7a0cb9 HTTP checks passed with no-store, including tested errors and map pages | **Response control verified for scope**; no claim of historical cache deletion, browser internals or universal retention compliance. |
| Service worker Cache Storage | App shell precached; non-navigation same-origin GET cache-first; old versioned caches removed on activation; no TTL | API and cross-origin requests bypass SW interception, not browser HTTP caching. No location API Cache Storage write found. Shell persistence lasts until eviction/user clearing/version cleanup; offline shell does not imply working offline maps/API. |
| Browser storage | No localStorage/sessionStorage/IndexedDB references found in audited templates/static scripts | Source-scope negative only; browser-managed state remains outside that conclusion. |
| UNPKG/Leaflet | CDN resources and third-party script execution; provider/browser retention unverified | Disclose dependency and trust boundary. Consider self-hosting reviewed assets or integrity controls; record license/provenance and compatibility before a future change. No measured coordinate/referrer leak asserted. |
| OSM tiles | Tile path reveals viewed region even without precise API coordinates | **Third-party disclosure** to review against the approved policy. Provider retention unknown. Follow tile caching/referrer requirements; do not broadly disable caching or referrers for OSM tiles as a privacy fix. Consider a separately reviewed serving design if stronger privacy is required. |
| Optional geocoder | Disabled. If enabled: `lru_cache(maxsize=256)` holds rounded-coordinate keys and results in each worker, no TTL | Conditional retention exception; eviction/process lifetime is not a time bound. Keep disabled until policy/provider/transport review and compatible cache changes. |
| Clipboard/downloads/sharing | User-triggered copies can persist outside app | Synthetic CSV/GeoJSON downloads verified live; clipboard and downstream retention pending. No deletion guarantee. |
| Render/provider logs and backups | Actual workspace plan, provider request-log fields, exports and backup retention not verified | Remain **unknown**. Service free tier does not establish workspace plan or log retention. Provider/historical deletion not demonstrated. |

Historical pre-fix header sample at `2026-12-04T20:23:36.093471Z`: `/`, `/hex-view`,
`/api/health`, `/api/name` returned 200; disabled `/api/place` returned 404;
`/service-worker.js` returned 200 with `Cache-Control: no-cache` (not `no-store`).
The other sampled responses had no Cache-Control, Pragma, Expires, ETag or
Last-Modified headers. None of the six sampled responses set a cookie or supplied
an explicit Referrer-Policy or CSP. This is a bounded sample, not a universal
header/cookie guarantee or complete cache audit. An initial request timed out;
the retry with a 90-second timeout succeeded. Cause was not established.

Provider references: [Render logging](https://render.com/docs/logging) defines
retention by workspace plan; [OSM privacy policy](https://osmfoundation.org/wiki/Privacy_Policy)
describes collected network/browser metadata; [OSM tile policy](https://operations.osmfoundation.org/policies/tiles/)
requires attribution and appropriate caching/referrers; [UNPKG](https://unpkg.com)
describes its CDN delivery. No endpoint-specific provider retention or deletion
guarantee was verified from these sources. Do not apply a policy's analytics-only
retention interval to all tile/server logs.

## Acceptance disposition and follow-up

- AC-10 scoped connection inventory/review is complete: all identified hops have
  ownership and evidence states. Complete-path protection remains blocked/unknown.
- Data classification and target retention baseline are owner-approved; review is
  complete with explicit exceptions. Retention compliance is **partial**.
- AC-13 conventional TLS fallback is verified; complete required-client acceptance
  remains **pending**, including Firefox, Safari, iOS and Android.
- AC-11 broad migration acceptance remains open. The URL/no-store controls now
  have scoped live before/after and compatibility evidence; third-party privacy
  and broader retention decisions remain open. Local source restoration does not
  substitute for production artifact rollback evidence.
- Final application-image digest and Render HTTP hop remain **blocked**. A real
  deployed PQ change, independent reproduction, accuracy-corpus review and
  production artifact rollback evidence remain separate outstanding work.

The [machine-readable review](evidence/hex-connections-clients-data-2026-12-05.json)
is curated public metadata, not a CLI inventory export or runtime attestation.
