# Phase 8 Node digest-selector and HMAC compatibility evidence

The proposed optional source-inventory change is bounded to the existing
`scan` closure in `src/lib/recovery-javascript.mjs`: add
`nodeDigestSelector` and call it from `digestAt`. This is an incremental
patch against the Phase 7 snapshot, not a replacement for an integration
branch's file. Preserve other integration changes. No parser, CLI, vocabulary,
schema, score, provider authority or ordinary-report consumer is modified.

A selected digest may come from an exact own property of a closed fresh object
literal or a one-read, unexported constant in the same execution unit. Only
literal member selections are admitted. Existing immutable string substitution
remains the first path. The new path does not interpret a dynamic property,
getter, duplicate field, spread, shared dictionary, parameter-owned object,
export, possible mutation/escape or named read in a loop. An unsupported
selector still leaves the original generic source-only API observation where
the receiver is supported. No actual provider, digest execution, key material,
authentication success, security strength or deployment claim follows.

The source-only lane distinguishes digest factory configuration, MAC
configuration, update, and terminal computation. A Node HMAC computation is not
a digital signature or evidence that a protocol verifies it. The typed
WebCrypto lane's `dataFlow.operation` signing and verification identify
distinct API actions, with a proven static key-origin trace and canonical HMAC
family where available. These map to MAC signing and MAC verification for
purpose assessment, zero scoring credit. The source-only lane separates family,
operation, role, and origin; MAC sign/verify with an unknown key hash remains
generic HMAC even if the operation dictionary contains a hash property.
Two unchanged pre-Phase7 recovery assertions conflict with that safe boundary
and remain nonpassing; no legacy assertion is rewritten.

Reproduce in a parser-equipped candidate copy:
- `node scripts/test-phase8-node-selectors.mjs`
- `QS_PHASE1_RUNTIME="$PWD" QS_PHASE1_SOURCE_ROOT="$PWD" node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase8-node-compat.mjs`
- `node scripts/test-recovery-javascript.mjs` (expected inherited 2 nonpasses)
- `QS_PHASE1_RUNTIME="$PWD" QS_PHASE1_SOURCE_ROOT="$PWD" node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase7-hmac-report.mjs "$PWD"`

The selector suite parses inert text and invokes the actual ordinary and
optional CLI. It establishes a development-only capability and privacy
boundary, not an independent real-repository performance claim. Unknown
wrappers and missing modules do not receive caller/owner certainty. Ordinary
CLI remains unchanged by this optional-lane patch. No secrets, source text,
coordinates or private paths are included in restricted reports.

## Post-seal generated-transfer descriptor path

A separately reviewed generated transfer exposed three source-only WebCrypto
key-generation family misses. The bounded `keyDescriptor` helper within
`scan` and its fallback in `algorithmAt` recover descriptor selectors only
for `generateKey`. The table must be local to a parsed module, closed,
unexported and constant; all observed references must be exact distinct own
member selections consumed directly as the first argument of an admitted,
unmodified WebCrypto generateKey call in the same execution unit, outside
loops. A per-table cache limits the reference review to 65 occurrences.
Any alias, repeated member, unknown caller, read from nested function,
write, table/entry escape, dynamic or missing member, provider conflict or
receiver mutation prevents this additional inference. The operation-specific
hash-in-sign/verify-dictionary boundary remains unchanged. This establishes
source configuration family, not key generation success or runtime provider.

Reproduce: `node scripts/test-phase8-node-web-descriptors.mjs`. The suite
has distinct JS/TS structures, counterexamples and public optional CLI
(including restricted report privacy). The transfer result is generated,
post-exposure remediation evidence and is not a new real-repository match.
