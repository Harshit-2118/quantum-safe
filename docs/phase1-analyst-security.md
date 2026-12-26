# Analyst v1: catalog-only request and controlled external analysis

The analyst endpoint is now a catalog guidance endpoint, not a source-level
verdict endpoint. The old browser UI selected a catalog note, but the old
server route independently accepted arbitrary caller-supplied fields and a
client provider boolean. A pinned-route replay with fake credentials and a
mock transport confirmed the old request could send invented source text,
matched text, a path and an arbitrary recommendation. The normal UI was not
shown to send source. No real upstream request was made.

## Client migration

POST /api/ai-analyst with UTF-8 application/json and exactly these fields:

~~~json
{"version":1,"catalogId":"MD5","action":"offline"}
~~~

The ID is the exact server catalog rule name, case-sensitive, not a file,
line, scanner finding ID or caller-supplied rule. Other fields, inherited
property names, duplicate decoded keys, nested/non-scalar values, old
useProvider payloads and unknown IDs are rejected. For an external request use
action "provider"; this is consent only, not authorization. No compatibility
toggle accepts historical raw payloads. Do not send a source snippet,
finding location, match, explanation, free text or reusable permission token.

Successful responses retain the AnalystResult fields, with verdict
"needs-review", model, analyzedAt, signals, quantumImpact, migrationPlan,
riskNarrative and mode "offline" or "llm". Offline guidance and provider
guidance both describe catalog metadata, not a confirmed source finding,
false positive, deployed vulnerability, active use or migration completion.
The provider label is generic rather than exposing internal model
configuration. Provider strings are untrusted advisory text; clients must
render them as text only and must not automatically retry or silently relabel
provider failure as offline success.

| HTTP | Error code | Meaning |
|---|---|---|
| 400 | invalid-request | Wrong shape/version/catalog, malformed or mismatched bytes |
| 408 | request-timeout | Bounded request read exceeded its deadline |
| 413 | body-too-large | Declared or actual body above 1,024 bytes |
| 415 | unsupported-media | Not UTF-8 JSON or unsupported content encoding |
| 429 | busy / quota | In-instance request/auth/provider capacity or usage limit |
| 403 | provider-denied | No trusted server entitlement |
| 503 | provider-disabled / provider-unavailable | Deployment off or invalid/missing provider settings |
| 502 | provider-failed | Mock-equivalent upstream/network/result failure |
| 504 | provider-timeout | Authorization or provider deadline |
| 499 | cancelled | Caller disconnected (nonstandard local status) |
| 500 | internal-error | Generic safe internal error |

All success/error bodies have Cache-Control: no-store and no raw errors,
paths, upstream bodies, authentication data or prompts in diagnostics.

## Operator boundary and configuration

Public production route remains local-only. The default injected server
authorization always denies. Setting **AI_ANALYST_PROVIDER_ENABLED=true**
and ordinary server credentials alone is not an authorization mechanism.
There is no newly invented user authentication and no trust in client
booleans, self-declared IDs, cookies or proxy headers. To enable a trusted
private deployment, an operator with a genuine existing authentication and
per-principal entitlement integration must deliberately wire a server-side
callback into createAnalystHandler (and independently review that
integration). The callback returns a bounded server-controlled opaque
principal or null, must honor AbortSignal, and must not log the request.
It is not exposed to browser code. All authorized paths in this phase use
injected test-only identities/transports; there is no deployed auth proof.

Only after explicit enablement, server settings are AI_API_KEY, AI_BASE_URL,
AI_MODEL and AI_ANALYST_APPROVED_ORIGINS (comma-separated exact canonical
HTTPS origins, e.g. https://provider.example.invalid with no trailing slash,
paths, credentials, query or fragment). Base URL must be HTTPS with an
allowlisted origin and may have a deployment-controlled path prefix;
chat/completions is appended. Userinfo including empty syntax, HTTP, mixed
origin and redirects are denied. No plaintext-localhost or bypass exception. Bearer tokens must have valid
Bearer header token syntax; a configured credential appearing in the raw or
canonical/percent-decoded endpoint or model is denied. Ambiguous nested URL
encodings fail closed.
An operator must control allowed DNS names and outbound network policy;
origin comparison is not DNS/IP verification, a private-network boundary
or proof of provider trust. The transport sends Authorization Bearer only
to the approved endpoint, no browser headers, cookies, query, location or
source context, and only a fixed system message plus eight projected public
catalog fields (catalogId, category, severity, explanation, recommendation,
migrationDeadline, realWorldAttack, businessRisk). Requests are JSON with
max_tokens 800, no retry/redirect/response caching. Malformed results,
non-success statuses and reflected literal credentials are refused. No raw
body or prompt telemetry is emitted. Standard transport metadata can be
present in the bounded JSON response envelope but duplicates, excess depth
and invalid exact four-string guidance objects fail closed.

## Per-instance budgets and residual risks

Native helper limits: 12 requests (including offline body read); 4
authorization callbacks, 1 s authorization deadline; 1,024 actual ingress
bytes, 5 s request deadline; 64 KiB upstream body (max 8,192 pieces and 64
empty chunks), 10 s provider deadline. Both body readers check progress and
elapsed monotonic time, cancel/release on overflow or abort, and never call a
JSON parser on an unbounded request. No tee/clone. Output strings are bounded
to 4,096 UTF-8 bytes each; output must be advisory needs-review. Upstream
response content may be automatically decoded by the platform; actual bytes
are capped regardless of header, and an oversized declared length rejects.

Authorized attempts (including failures and timeouts) count before dispatch:
per-principal 4/minute and 20/hour; aggregate 16/minute and 100/hour.
Concurrency per principal 1, global 4. In-memory identity table max 128;
entries cannot be evicted before both counting windows expire and their
outstanding work settles. Fixed windows allow a burst at the boundary, and
clock regression cannot reset them. No cross-instance, restart-persistent,
distributed or billing-service quota; a shared deployment requires trusted
distributed admission/spend controls at ingress and provider account.
Arguments and counters are operator-owned, request bytes never configure them.

Deadline/cancellation returns a bounded safe response, signals native Fetch
and stream cancellation, and releases slots when actual work settles.
An uncooperative injected callback or mocked transport can remain outstanding;
its lease remains occupied until it really settles, so repeated timeouts
cannot create unlimited outstanding operations. An upstream provider may
already have received/costed data before cancel, and actual provider cancellation
or platform stream buffering is not proved. Synchronous trusted callbacks
cannot be interrupted by JavaScript timers; elapsed checks prevent dispatch
after the deadline, but the callback must remain bounded and cooperative.
No global process configuration, external connectivity or real credentials
were exercised in validation.

## Reproduce and roll back

From a disposable candidate with Node native TS stripping:

    env -i PATH="$PATH" node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON scripts/test-phase1-analyst.mjs
    env -i PATH="$PATH" node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON scripts/test-phase1-analyst-baseline.mjs ../p1-clean

The scoped test resolver handles only known product source aliases/relative
imports and JSON import attributes. Candidate route uses real Request and
Response; baseline alone adapts NextResponse.json to Response.json. No
installed Next/browser/deployed provider/authenticated production session is
proved by these tests. All identities and provider bodies are inert and mocked.
Rollback restores the pinned route and removes additive service/docs/tests;
the old raw request contract is insecure for a public provider deployment,
so rollback is not a recommendation to enable it. Human review is pending.
