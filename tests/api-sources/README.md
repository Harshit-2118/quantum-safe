# Pinned API development corpus

These are unmodified upstream source files and licenses, pinned by commit and Git
blob in [manifest.json](manifest.json). Each directory retains its upstream LICENSE;
the Node license includes its bundled third-party notices. Those upstream terms
apply to copied material; QuantumSafe's authored detector and evaluation scripts
are covered by the root MIT license. Preserve source bytes and attribution.

Selected labels are agent-proposed, not independent ground truth. Source-level API
attempts/configuration are distinct from valid runtime behavior, production use or
vulnerabilities. In particular, jsonwebtoken intentionally tests short keys and
Node's input is a workload. No upstream project security claim is made here.

Run `npm run evaluate:api -- --check`; see
[scope and review protocol](../../docs/CRYPTO_API_COVERAGE.md). Baseline and current
snapshots are development evidence, never a held-out accuracy measurement.

Expanded corpus: PyCA is BSD-3-Clause OR Apache-2.0 (both texts retained);
OAuth is Apache-2.0. Six known unsupported decorated-class misses remain visible.
