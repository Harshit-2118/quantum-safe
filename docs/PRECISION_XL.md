# Precision XL development evidence

This increment preserves the frozen Python v1 and JS/context v2 measurements and introduces an additive full-file, source-first v3 endpoint. `precision-evaluate.py` never invokes the analyzer; it compares an actual sanitized native receipt against an independently produced, digest-sealed source ledger. Source-only taxonomy aliases are explicit; source and analyzer roles remain separate. Exact analyzer-anchor and displayed-location endpoints must never be conflated. Positions are one-based UTF-16 half-open source spans; the display coordinate remains legacy, and AST call starts are reported separately by the evidence driver. SARIF may carry a validated optional UTF-16 start column without changing review IDs. Lexical references and excluded/unknown source operations remain visible. Unavailable parsers do not generate false negatives or accuracy credit.

POSIX (from exact reconstructed scanner tree; output directory MUST NOT exist):

```sh
python -I -S -B scripts/closure-evaluation.py --data-root "$DATA" --index "$INDEX" --labels "$LABELS" --js-rubric "$RUBRIC" --output-dir "$OUT"
python -I -S -B scripts/precision-evaluate.py --ledger "$ANNOTATION" --ledger-sha256 "$ANNOTATION_SHA256" --native "$OUT/native.json" --index "$INDEX"
python -I -S -B scripts/test-precision-evaluate.py
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/test-precision-python-coordinates.mjs "$(command -v python)"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/test-precision-python-digest-selection.mjs "$(command -v python)"
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json "$FINAL_RECEIPT"
```

PowerShell:

```powershell
python -I -S -B scripts/closure-evaluation.py --data-root $DATA --index $INDEX --labels $LABELS --js-rubric $RUBRIC --output-dir $OUT
python -I -S -B scripts/precision-evaluate.py --ledger $ANNOTATION --ledger-sha256 $ANNOTATION_SHA256 --native (Join-Path $OUT native.json) --index $INDEX
python -I -S -B scripts/test-precision-evaluate.py
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json $FINAL_RECEIPT
```

Use only the supplied approved development data. The original rubric and label hashes are checked by the v2 driver. Extract the pseudonymized annotation from accuracy.json with canonical JSON serialization (sort_keys=True, indent=2, ensure_ascii=True, trailing LF); compare its SHA before scoring. The sealed synthetic challenge plan and labels are separately hash-bound. A skipped installed stack is incomplete, not clean. Neither development measurements nor synthetic controls establish runtime protection, deployment readiness, independent human review, or population accuracy. No target import, live probe, holdout evaluation, publication, or dependency installation.
