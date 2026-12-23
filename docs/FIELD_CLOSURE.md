# Field Closure • versioned development checks

This is an offline, source-only development assessment, not a release assessment or runtime security measurement. Keep the external holdout, evaluation freeze, and human review untouched.

## Scope and commands

Use only the supplied source-index-verified development data and the frozen labels. Verify the SHA256SUMS and nested archive membership before extraction to a new data directory outside the scanner. Re-create the sealed safe JS rubric from result challenge.json `jsRubric.rubric` with sorted-key UTF-8 JSON, two-space indent and trailing LF. Verify its SHA-256 (see challenge.json `jsRubric.safeSha256`); do not alter its 20 selected anchors. The original source-only rubric with source line text remains private.

POSIX:
```sh
python -I -S -B scripts/closure-evaluation.py --data-root "/absolute/approved data" --index "/absolute/input/source-index.json" --labels "/absolute/input/labels.json" --js-rubric "/absolute/review/js-rubric-safe.json" --output-dir "/absolute/fresh-output"
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json "/absolute/fresh-strict.json" > "/absolute/private-strict.log" 2>&1
python -I -S -B "/absolute/input/compact.py" "/absolute/fresh-strict.json" --reference "/absolute/input/reference.json"
```

PowerShell:
```powershell
$Py = (Get-Command python).Source
& $Py -I -S -B scripts/closure-evaluation.py --data-root 'C:\approved data' --index 'C:\input\source-index.json' --labels 'C:\input\labels.json' --js-rubric 'C:\review\js-rubric-safe.json' --output-dir 'C:\fresh-output'
& $Py -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json 'C:\fresh-strict.json' *> 'C:\private-strict.log'
& $Py -I -S -B 'C:\input\compact.py' 'C:\fresh-strict.json' --reference 'C:\input\reference.json'
```

A fresh output directory is mandatory. The v2 command verifies the pinned index and label bytes and uses the existing v1 Python analyzer in one scanner pass per unique file. Exit 2 means partial/unavailable, not a successful complete scan. Use `--only <approved entry ID>` for a partial diagnostic. The historical original real-source/digest and API scripts are absent from this scoped checkout, and installed TypeScript/tsx is unavailable here. Do not reconstruct or download them. The supplied Windows 14 digest sites, 35 API sites, 17 negatives, and installed challenge receipt are historical, distinct scopes. They are not new native credit.

## Measurement and source coordinates

The Python endpoint is unchanged (153 supported source invocations, separate from 761 broad unique source positives). The v2 JS endpoint scopes 20 independently sealed direct anchors across six unique JS/TS files. Unavailable parser targets are not false negatives, nor are absent findings true negatives. Distinct generic Signature API observations carry unknown key type; do not infer a concrete key algorithm. Extra rows at evaluated sites remain extra even when a predicted label falls outside the expected vocabulary. Unsupported compatible source roles are separately unscored; unknown source files never become known negatives.

The display position is the legacy one-based UTF-16 report coordinate (often a matched API member or token). The internal analyzer anchor is the operation node's one-based UTF-16 start, computed from the same parsed evidence. They may differ: nine reviewed Python display sites point at the member within a call and all153 analyzer anchors still match. No change to display positions, existing finding IDs or approval attachment. Caller-specific columns remain internal; public legacy evidence retains its existing shape. See closure-location-1 for UTF-8 byte/codepoint/UTF-16 conversion; split code units and invalid positions reject.

Context is a separate, bounded source diagnostic. Explicit test functions with assertions and supported pytest raises patterns can establish source test context; file names, class names, raw strings and variable names are not proof of production, cache or authentication purpose. Unknowns and full purpose-context accuracy remain separate. Advice at the group, terminal, action and browser serializer boundaries asks role-appropriate verification questions, never inherits an unconditional change from the first occurrence; redacted exports do not carry advice text or source identifiers. Mixed unsupported source syntax yields incomplete coverage even if text is scanned. Intentional exclusions are separate.

## Validation boundaries

Old FIELD-JS-19/23 outcomes and old disputes remain immutable. New IDs explicitly test caller-conditional alternatives and generic signing inventory, plus exact bounded callback and module adaptations. The installed parser lane must be rerun on a capable local checkout; native pure resolver/classifier success is not native JS flow verification. CLI alternate local validator results are distinct from installed-stack gates. No source file from the corpus is executed. Rebuild against the exact supplied field-base patch and source hashes, then apply only this incremental delta. Keep private raw logs outside the source and use compact summaries for review.
