# Precision view v2 (opt-in)

The legacy scanner, V3 strict scorer, source-only report v1 schema,
ordinary recovery adapter, default CLI flags, review/approval semantics,
and native CBOM remain unmodified contracts. Precision updates the native
source-only extraction rules and adds a separate provenance view, accessed
through the existing ordinary command:

```sh
npm run source-inventory -- --root ./review-copy --file service.py --python /absolute/path/to/python3 --precision
npm run source-inventory -- --root ./review-copy --file handler.js --precision --redact
```

The v1 view (without `--precision`) continues exposing native source-only
facts and exact IDs. The opt-in v2 local view adds closed metadata per fact:
`lexicalProvider`, `canonicalProvider`, `packageMapping`,
`providerEvidence`, `canonicalFamily`, `canonicalOperation`,
and `runtimeOwnership: "not-established"`. Explicit pyOpenSSL SSL
module operations provide the exact public package owner OpenSSL and
retain OpenSSL.SSL as lexical origin. Literal Node internal module requests
stay literal: no inferred node:internal caller identity, runtime built-in,
or authenticated internalBinding. No general path/caller aliasing.
The canonical constant-time comparison name is a closed spelling of the
recognized comparison operation, not inferred from arbitrary function names.
All other lexical provider identities remain unchanged.

Operation and selector intervals are half-open codepoint offsets into the
original admitted UTF-8 text. V2 additionally preserves exact UTF-8-byte
and UTF-16-code-unit offsets and one-based LF/CRLF logical line/UTF-16
column coordinates. BOM, astral characters, tabs and CRLF are counted as
original bytes/code units; no newline or Unicode normalization is performed.
LF logical display columns are not a claim about a parser's bare CR or
Unicode line-separator handling. Missing or untrusted source syntax is not
a coordinate correction. Validate original source bytes and never use a
nearby label to choose a span.

Local report includes exact source digest, opaque operation ID and
coordinate proof; restricted v2 output groups on closed lexical and
canonical provider/family/operation, without file IDs, paths, digests,
offsets, raw values or free-form explanation. The restricted v1 compare
command does not accept v2 and no imported graph, review or approval is
accepted. Source-only inventory never alters migration scoring, actual
runtime or negotiated TLS, key material, or readiness/CBOM totals.

Project mode can follow only bounded, uniquely admitted, explicit named
ESM re-export chains inside the same group, no wildcard, side effects,
filesystem/package resolution, ambiguous or mutated exports, cycles, or
foreign roots. Missing package ancestry/relative Python imports remain
unresolved, as do unsupported or opaque receiver flows. Scope always
remains partial in project mode. Code text is parsed, not executed.

The precision benchmark projection is separate from native extraction.
Semantic package-root and constant-time naming projections apply equally
to old and new native facts; they are projection-only improvements if the
old fact already existed. No strict credit for a family or provider alias
without actual source origin. The unchanged historical scorer remains the
primary endpoint, including full source span and evidence tier.

Post-first-look correction: zero-argument undecorated top-level Python
helpers can return an exact imported crypto callable only when owner and
helper remain unambiguous across the bounded source, with no arbitrary
execution. Decorators, nested/opaque returns, dynamic rebinding and escaped
authority are unresolved. JavaScript source-only authority is invalidated
for a directly escaped namespace or constructed receiver for later calls
in the same execution unit; earlier explicit call/snapshot, unrelated
receiver/provider, branch-disjoint calls and known promisify paths stay
separate. Cross-function invocation order and opaque container indirection
remain unsupported. Corrections were designed from abstract first-look
issues, not label-driven remapping; first candidate evidence is preserved
and the corrected replay is separately post-exposure.
