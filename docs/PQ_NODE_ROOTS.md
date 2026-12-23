# Opt-in JS/TS project roots and provenance

The default PQ inventory worker is unchanged in project selection. An explicit
version 1 project configuration selects local virtual lookup only; it does not
reconstruct Node's runtime package loader or establish deployed protection.

The Node-specific component is:

```json
{
  "roots": ["frontend/src", "shared"],
  "aliases": {"@app/*": ["frontend/src/*"], "@shared/*": ["shared/*"]},
  "packages": {"local-bridge": {"entry": "shared/bridge.ts", "kind": "runtime"}}
}
```

See the project-level CLI/config documentation for the complete envelope.
Roots are scan-relative logical local-source boundaries; '.' means the selected
scan directory. Roots must be unique, nonoverlapping and normalized. All
explicitly admitted files can be callers. Alias/package targets must remain
inside selected roots; relative imports can cross a root boundary only through
their explicitly supplied virtual relative path inside the scan index. There
is no implicit bare-name lookup from roots, no automatic baseUrl or tsconfig
discovery, no config inheritance, plugins, loader hooks or node_modules lookup.

An exact alias or a single wildcard alias may name one or more static candidate
targets. Wildcard substitution is revalidated. Competing alias patterns, a
package/alias overlap, multiple candidates, and one visible candidate among
unavailable alternatives remain ambiguous. This is intentionally not
TypeScript's fallback priority algorithm. A package entry is an explicit
declaration selected from static project data by the developer. Runtime kind
permits static source lookup; type-only, browser, development and ambiguous
conditions are not treated as runtime entry selections. No package.json
discovery, scripts, dynamic exports, dependencies or external provider
implementation are evaluated. A package entry with declaration-only source
cannot establish an operation.

Relative emitted .mjs/.mts, .cjs/.cts and .js/.ts/.tsx counterparts are
candidates only, not runtime equivalences. A direct file and a competing
counterpart are ambiguous. Explicit .ts, extensionless and directory index
lookups stay within the source index. Missing, malformed, excluded, out-of-scope,
unsupported and limit outcomes remain distinct internally. Parsed syntax
failure remains a candidate in the virtual index; incomplete admission cannot
select an apparently unique local target. Explicit node:crypto is the documented
built-in origin; an alias or local package named crypto can redirect only the
unqualified spelling. An incomplete virtual index also withholds unqualified
crypto authority. No path or raw configuration string is serialized as a PQ fact.

The existing TypeScript parser/binder is still required for semantic evidence.
Opt-in flow adds narrow named/namespace/default ESM exports, explicit CJS
property/object/callable exports, immutable plain tuple returns, and a
documented success-result callback shape for Node generateKeyPair with known
empty options. Callback evidence describes abstract provider/algorithm and
key roles in a static call, not actual callback execution. Mixed ESM/CJS export
authority, unknown callback options, mutation, shadowed globals, cycles,
star re-exports, dynamic loaders and conflicting calls abstain. The prior
offline @types/node 25.9.5 crypto.d.ts declaration evidence remains the provider
reference (see docs/pq-node-support.md); no new runtime support claims.

## Verification and limits

The pure resolver uses the shared exact project reader and rejects accessors
before validation. It caps explicit roots at 16, alias mappings at 64 (8
targets each), packages at 32, virtual input paths at 128, path depth at 24
and lookups at 4,096 per instance. The actual scanner retains the older
64-source, 180,000-character per-file and 800,000-total character, AST/work
and depth limits. Cached resolution data is private and per-instance only.

Run outside the source fixture directory (paths below relative to scanner root):

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-pq-node-roots.ts
```

Use an absolute file URL for the loader when launching from a different
directory or on Windows. The gate reports one bounded JSON object, exact IDs
NR01–NR49 and NB01–NB29, explicit fidelity, and pure resolver timing/cache
counts for 8, 32 and 128 paths. The current environment ran 49 pure resolver
cases successfully and skipped all 29 parser-semantic cases because the
project-installed TypeScript dependency was unavailable (exit 2). First run
NR41 exposed a trailing-slash root-directory index handling error; it was
repaired and rerun. Shared validation alignment initially exposed an
alias/package overlap policy conflict (NR30), corrected by permitting exact
overlap in configuration and keeping lookup ambiguous. The earlier 32 Node
controls were also replayed and skipped, with six historical installed Windows
extension checks retained separately. No semantic scanner, installed TypeScript,
runtime, deployment or cross-platform capability is inferred from pure results.
