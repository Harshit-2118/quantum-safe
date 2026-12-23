# Opt-in virtual package metadata authority

This standalone API answers only virtual package-file identity, never crypto operation identity. It is not connected to the general scanner binder, CLI or score. It is off by default. A future integrator may use VirtualPackageAuthority only with explicit, reviewed, bounded JSON-decoded metadata, admitted virtual source paths and a separately established import/require syntax mode. No real package lookup, package.json discovery, installed dependency, target import, package script, plugin or filesystem read occurs.

Example metadata:

    [{"scope":"apps/a","root":"apps/a/vendor/pkg","name":"pkg","exports":{".":{"import":"./esm.mts","require":"./cjs.cts"},"./sub":"./sub.mts"}}]

The constructor receives a list of exact virtual source files and these descriptors. A caller under apps/a may resolve the package name or its exact exported subpath only inside the package root. Different workspaces can have the same name; explicit most-specific scope wins, same-scope and case collisions abstain. Exact conditions import, require and default are considered in insertion order (first active branch); unknown/custom conditions or wildcard/array/null targets are unsupported, not guessed. Targets must be explicit relative source filenames without parent segments, absolute paths, node_modules segments, malformed Unicode or encoded/control characters. No inference of emitted counterparts, package export patterns, CJS/ESM interop, tsconfig, path aliases or real execution is provided. Declaration files are not accepted as operation source.

Closed results: disabled, resolved (internal virtual path only), external, missing, ambiguous, unsupported, budget. Scope admission limits: 128 source files, 32 descriptors, 32 exact export subpaths each, 512 path characters, 48 segments and 512 distinct queries. The JSON-decoding caller must also bound metadata bytes. The constructor copies the admitted data; accessor properties are rejected and never invoked.

## Proof and boundary

Run actual native Node pure controls and actual installed TypeScript checker controls with the trusted scanner JSON/extension loader:

    node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/test-fieldproof-package-authority.mjs
    node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/test-fieldproof-package-boundaries.mjs

The checker fixture supplies only a virtual in-memory compiler host and explicit ESM import or CJS import-equals syntax. It checks the linked symbol declaration's source identity; missing/ambiguous/escaping/out-of-scope metadata produces no linked symbol. No operation or runtime credit is earned: the main binder deliberately remains unconnected. Existing legacy scanner behavior and approval identities unchanged. The first baseline lacks this optional sidecar, so its controls are unavailable rather than negative correctness results.
