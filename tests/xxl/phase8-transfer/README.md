# Phase 8 synthetic transfer challenge

This metadata fixes the pre-scanner v2 seal for 24 authored mini-projects
(12 JavaScript, 12 TypeScript; 96 positive, 96 negative, 48 uncertain).
All generated source is inert and synthetic, not repository code or census
input. No target fixture is ever executed. Runtime stubs are opaque; one
intentional malformed/missing sibling graph remains.

From checkout root, generate to a new private directory:

```sh
bash scripts/phase8-transfer/generate.txt ./local-transfer-input
```

The generator reconstructs all 72 sealed paths byte-for-byte, including
original source/truth, explicit normalized ontology and exact UTF-16 spans,
and the pre-scaffold seal. It never reads an existing scanner or evaluation
set. The provider vocabulary deliberately leaves Noble/CryptoJS unsupported.

To reproduce a capture using the selected trusted checkout and the canonical
Phase 8 capture/scorer scripts:

```sh
bash scripts/phase8-transfer/run_transfer.txt . ./local-transfer-input ./local-transfer-capture scripts/phase8-field-capture.mjs scripts/phase8-field-score.py
```

Both capture modes use actual public CLI reports and ordinary native anchors.
Optional project/isolated spans are exact, ordinary exact-start anchors are
not fabricated into full spans. Unqualified observations remain unassessed.
No precision claim is made. The capture manifest uses ephemeral local paths
only for the scanner; receipts expose opaque IDs, statuses and outcomes, not
source text. The extra safety overlap check is diagnostic, never strict-score
credit.

`matrix_mapping.py` maps the 64 assigned matrix cells to distinct sealed
assertions or explicit limitations. It takes the original kit tasks index,
generated normalized labels, and baseline/candidate score directories.
