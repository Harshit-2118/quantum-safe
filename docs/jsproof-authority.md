# JSProof: explicit lexical evidence, not authenticated ownership

The existing `source-inventory` command, default v1 and opt-in precision v2
contracts, legacy scanner/CBOM, strict scorer and frozen Precision projection
remain unchanged. New optional source authority v3 is deliberately separate:

```sh
npm run source-inventory -- --root ./review-copy --file module.js --authority
npm run source-inventory -- --root ./review-copy --file module.js --authority --authority-manifest ./enrollment.json
npm run source-inventory -- --root ./review-copy --file module.js --authority --redact
```

The local report nests an exact ordinary precision v2 report in `precision`
and enumerates separate per-file/per-fact proof rows by the same opaque fact
IDs. It never alters the original facts or evidence tier. An unresolved
proof doesn't mean the original source operation is absent. No absolute
paths, source values, keys, settings values or raw source are printed in
the proof. Existing precision's local relative path/coordinates/digest remain
local. Restricted v3 nests the ordinary restricted v2 groups and only
closed qualification/reason/language counts and enrollment totals; it omits
file identifiers, digests, lexical names, offsets, source and assertion
values. Version 3 cannot be supplied to the existing v1 compare or graph
option. No review/approval import and no runtime/CBOM/migration claim.

## Observed, asserted and authenticated

* **Observed**: The native source-only fact and its exact source hash and
  operation/selector interval. Separately, an independent bounded native
  TypeScript AST/symbol check may identify a direct lexical public
  `node:crypto` import or an unshadowed direct CommonJS `require('crypto')`
  with one local const declaration. Supported proof records include closed
  import origin, exact canonical module specifier, lexical binding name,
  API name, definition interval and (for a direct, unique const
  constructor-backed receiver) receiver definition and terminal/member API.
  The optional verifier is intentionally narrower than the native extractor:
  local alias forwarding, unknown getter/proxy dispatch, uncertain scope,
  namespace/receiver mutation or escape, unsupported syntax or budget
  exhaustion remain unresolved. Internal module requests remain literal
  observations; no path, package header or ambient `internalBinding`
  authenticates a privileged Node implementation.
* **Asserted**: Optional compact canonical UTF-8 JSON enrollment:
  `{"version":1,"files":[{"path":"module.js","sha256":"<64 lowercase hex>","claim":"source-copy"}]}`.
  Every exact admitted relative path and SHA-256 must occur once; no extra,
  alternate case, missing, renamed, stale, duplicate or new ownership
  fields. Use canonical compact serialization, optional surrounding whitespace
  only; duplicate JSON keys/noncanonical representation rejected. Manifest
  cap 256 KiB; explicit file count/byte limits still apply. Enrollment only
  asserts copied byte identity. Moving a root without changing admitted
  relative bytes may preserve enrollment; moving/renaming a file requires a
  new matching assertion. Neither an untrusted manifest nor a matching hash
  supplies proof of original package ownership or privilege.
* **Authenticated**: Always `not-established`. No trust data or signatures
  are invented, fetched, or accepted. Lexical static provenance is not
  runtime provider authority, execution, installed dependency identity,
  effective settings, remediation/readiness, or an upgrade to bound-static
  benchmark evidence. The frozen adapter expressly accepts source-only
  facts; do not relabel the four existing public Node source observations
  into a strict gain.

The verifier uses only admitted bytes, a native parser with no filesystem or
dependency resolution, 512KiB/50k AST cap and ≤256 references per tracked
binding. A reference walk refuses visible write/escape, ambiguous
definitions, type-only imports and dynamic namespace operations. A directly
assigned const receiver must have an existing exact native constructor
fact, same source execution unit, and supported direct uses before terminal
proof. Exact AST operation intervals use zero-based half-open codepoints;
the nested precision view retains byte/UTF-16 and original logical line
coordinates. This is a syntactic proof, not a proof of arbitrary module
evaluation order, cross-function side effects, caller ownership, object
prototype semantics or actual invocation. Source-wide conservative
invalidation can withhold optional provenance for an earlier valid native
source-only call. The restricted projector accepts only the immutable in-process report returned by the collector; externally parsed/cloned or mutated proof objects are rejected. It snapshots admitted entry fields before asynchronous analysis, checks closed structure and source/fact identity consistency, and is **not** an authenticator for externally supplied proof objects. The CLI never imports a submitted proof report as authority.

## Native extraction extensions

The additive closed source-only vocabulary uses the established operation tokens encapsulate, decapsulate (roles encapsulation/decapsulation) for explicit KEM dispatch, distinct from key agreement; a direct recognized JWS token-decoding operation is not verification. The first candidate used noun spellings rejected by the unchanged scorer; corrected the new product enum to the established interface, retaining the first rejection and identical source spans. No prior fact, scorer, or projector is relabeled. Fresh pure single-return closed object selectors can narrow actual WebCrypto digest/import/generate-key selection and one-use closed JWT signing options, but HMAC sign/verify must not infer a key digest from a helper-return hash field. Historical direct-literal family conventions remain unchanged and are not runtime key-digest authority. Reject late initialization/TDZ, opaque or mutable aliases, spread/computed/duplicate fields and unsupported effects. Exact algorithm-normalization configuration is not proof of cryptographic invocation. Explicit literal
Argon2/bcrypt imports/selector evidence are accepted only under bounded
static source authority, no automatic runtime default or installed package
claim. V1/V2 schemas are unchanged; newly recognized families/operations
do not revise any historic label, score, tier, recommendation or approved
action. Existing schema and report consumer negative controls still apply.

See the accompanying strict and optional qualification diagnostics,
source-first classification, raw product witnesses and verification
receipts; keep primary and optional endpoints separate. Independent human
review pending.
