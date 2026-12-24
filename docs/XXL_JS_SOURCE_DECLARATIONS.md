# XXL JS/TS source-only declaration inventory (experimental, opt-in)

No package or target code is imported/executed. The parser and checker run on
explicit admitted text. This is separate from the default scanner and its
legacy report/ruleset. Source declarations describe syntax and lexical owner,
not deployment, active routing, dependency installation, middleware execution,
injection lifecycle, runtime key choice, TLS negotiation, or readiness.

## Source-flow changes

* Untagged templates with at most 16 statically proven string substitutions and
  256 total characters can resolve exact literal digest selectors. A tagged
  template, unknown substitution, coercion or unsupported value stays unknown.
* Fresh `Object.assign({}, literal, trailingLiteral)` allows earlier closed
  own string-data properties without accessors, computed/prototype keys or
  escaping target authority. An unknown earlier identifier is still a possible
  trailing source selection, but now marked conditional: inherited setters or
  side effects are not ruled out. Existing source rows and ruleset unchanged.
* Root tsconfig opt-in accepts one explicit root-relative scoped or `@/`
  wildcard mapping and optional `baseUrl: "."`. Strict JSON, duplicate rejection,
  single valid target; no fallback selection, package ownership takeover,
  external config, filesystem resolution or build hooks. Compiler-only virtual
  project references may be admitted by canonical relative path and remain
  partial because referenced builds are never run.

## Framework entry points

```sh
node scripts/js-framework-inventory.mjs < approved-virtual-request.json
node scripts/js-framework-inventory.mjs --redact < approved-virtual-request.json
```

Request: `{"version":1,"files":[{"path":"server.ts","source":"..."}]}`.
Local report uses opaque file ordinal, source SHA-256, UTF-16 position, role,
source-declaration certainty, unknown activation and closed details. Restricted
report emits aggregate role/count rows only; no path, source, digest,
coordinates, details, names, credentials or endpoints. Validate against
`schemas/js-framework-inventory-v1.schema.json`. Exit 0 means supported input
parsed without a reported defect; exit 2 means partial/rejected/unavailable.
No score or readiness. The closed parser budget is 64 files, 256 KiB each,
2 MiB total, 50k AST nodes, 4096 facts, and 32 object fields.

Express declarations require lexical bindings from exact imported names:
direct top-level const app/Router, direct mount/order/config/routes,
inline route crypto provider references, exact HTTPS Agent source settings,
session/JWT middleware configuration and error-handler shape. Module replacement,
direct eval and explicit binding writes suppress affected facts. No runtime
middleware order or connection ownership is inferred. Unknown dynamic settings,
arbitrary route factories, cross-file app/Router linking and full request context
remain outside this adapter.

Next recognizes directive prologues and source conventions for route/API exports,
async server actions, source import of server-only, edge setting, static/dynamic
build declarations, and exact NextResponse.redirect in a direct middleware
return. A conflicting directive set is partial. No Next installation/runtime,
client/server bundled graph or redirects deployed proof.

Nest recognizes exact imported decorator and Test namespace identities, literal
Module import/provider declaration metadata, inline factories, explicit scope
and injection token declaration, and test override source. No DI execution,
container graph, token values, cross-module linkage, arbitrary factory binding,
or runtime override proof. Unknown provider declarations retain explicit role.

`scripts/test-xxl-js-ts.mjs`, `scripts/test-xxl-js-framework.mjs`,
`scripts/test-xxl-js-framework-cli.mjs` and `scripts/test-xxl-js-admission.py`
exercise distinct inert source cases, parser/authority boundaries, schema
negative twins, privacy and disposable native symlink admission.
