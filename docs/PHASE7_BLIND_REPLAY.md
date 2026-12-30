# Phase 7 independent internal challenge

The independent reviewer authored a development-only oracle **before candidate exposure**, covering 400 cases (160 exact positives, 160 wrong-owner or wrong-caller negatives, 80 uncertainty cases) balanced across JavaScript and TypeScript. A separately sealed supplemental wave adds 48 safety cases; it was authored after the primary baseline measurement but before seeing candidate behavior. Neither benchmark truth nor target source is executed. Human independence is pending.

Original seals:

- Primary fixture SHA-256: `b9b3ee4b7d0c79ebec5f0f8e3f73f09b12d5f2be441c3ccacefe948fde367145`
- Supplemental fixture SHA-256: `54f8e5e078f7b18d5480761100746799a15f7af88555b4b9e0c8d1dc629a6f80`
- Original runner SHA-256: `62c8d9ff4ad6c9435af2071a2e40a8cac7120f9fa94124101cb9bef3bd4a8269`

The standalone deterministic authors are preserved. Copy either author script into a new scratch directory before running it; it writes the generated fixture alongside itself. Do not overwrite the checked-in fixture.

With the supplied offline parser kit extracted into a fresh authorized candidate, run from that candidate root:

```sh
export QS_PHASE1_RUNTIME="$PWD" QS_PHASE1_SOURCE_ROOT="$PWD"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase7-blind-challenge.mjs . tests/xxl/phase7-blind-challenge.json ../blind-primary.jsonl
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase7-blind-challenge.mjs . tests/xxl/phase7-blind-safety.json ../blind-safety.jsonl
```

The runner returns 2 if any case is not a qualified pass. The ordinary/source/project/scale lanes are separated; missing positive twins and incomplete parsing do not count as negative successes. Source-only generic families do not establish exact requested algorithm precision. Partial coverage with no unsafe assertion is distinguished from exact success. No source-only claim implies actual runtime authority.

After the first candidate measurement, the independent reviewer additionally audited **every** bound scanner claim, including positive siblings not at the main target:

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase7-blind-complete.mjs . tests/xxl/phase7-blind-challenge.json ../blind-complete.jsonl
python3 -I -B scripts/phase7-blind-recount.py tests/xxl/phase7-blind-challenge.json ../baseline-primary.jsonl ../blind-primary.jsonl ../primary-transitions.jsonl
```

Complete-claim audit uses an independently written finite sibling allowlist and no scanner-generated labels. It distinguishes safe generic output from wrong provider, caller, family, role or duplicate claims. The original sealed assertions remain unchanged; report the original first candidate and post-exposure results separately.

Other independent checks:

```sh
node scripts/test-phase7-parser-cross-lane.mjs .
node scripts/test-phase7-release-schema.mjs .
python3 -I -B scripts/test-phase7-browser-admission.py .
python3 -I -B scripts/test-phase7-gate-receipts.py . ../baseline-unified ../final-unified
python3 -I -B scripts/test-phase7-archive-review.py ../original-handoff ../QuantumSafe-Phase7-Accuracy-result.zip ../cold-review
```

The browser admission check validates explicit skips and is **not** a browser interaction pass. The gate receipt audit does not replace actual installed tests. The archive review uses the original handoff validator, independent hash reconstruction, inverse rollback and disposable tamper copies; it does not execute returned target source.

Post-exposure skeptical controls discovered after the first seal are separate, not additional first-look credit:

```sh
node scripts/test-phase7-escape-skeptic.mjs .
node scripts/test-phase7-jose-escape-skeptic.mjs .
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs scripts/test-phase7-parser-graph-skeptic.mjs .
```

The first two exercise mutation/escape before newly supported Hash.copy and JOSE builder calls. Baseline absence of those features does not qualify as a recovered positive. The parser-graph test checks that rejected admitted source paths still participate in module ambiguity, preventing a parsed counterpart from silently acquiring authority. It deliberately differs from the older all-parsed expectation, which remains in the original gate.
