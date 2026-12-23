# Field Accuracy development review

The field evaluator reads only explicitly approved, hash-verified offline development sources. It never imports or executes the inspected bytes, follows package scripts, resolves the internet, or consults the reserved holdout. The source-first development rubric is not the official evaluation freeze; human review is pending.

## Offline quickstart

Use the supplied input archive in a new data directory, separate from the disposable scanner tree. Verify its SHA256SUMS and the nested source-index membership before extracting (reject paths outside the listed member set, links and duplicate names). The new evaluator verifies the exact pinned source-index SHA-256, every listed source/license byte SHA-256, entry identities and line lengths before handing inert strings to the trusted scanner modules. Keep the source-first frozen-labels.json supplied by the review in a separate data folder. For a delivered result, extract challenge.json's sourceFirst.frozenLabels using the same canonical UTF-8 JSON serialization: sorted keys, two-space indent, ensure_ascii=False, terminal LF. Verify its exact SHA-256 against sourceFirst.labelsSha256 before use.

POSIX, from the disposable scanner directory:
```sh
PY=$(command -v python)
"$PY" -I -S -B scripts/field-evaluation.py --data-root "/absolute/approved data" --index "/absolute/input/source-index.json" --labels "/absolute/labels/frozen-labels.json" --output-dir "/absolute/fresh-results"
"$PY" -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json "/absolute/fresh-strict.json" > "/absolute/strict.log" 2>&1
"$PY" -I -S -B "/absolute/input/compact.py" "/absolute/fresh-strict.json" --reference "/absolute/input/reference.json"
```

PowerShell:
```powershell
$Py = (Get-Command python).Source
& $Py -I -S -B scripts/field-evaluation.py --data-root 'C:\approved data' --index 'C:\input\source-index.json' --labels 'C:\labels\frozen-labels.json' --output-dir 'C:\fresh-results'
& $Py -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json 'C:\fresh-strict.json' *> 'C:\strict.log'
& $Py -I -S -B 'C:\input\compact.py' 'C:\fresh-strict.json' --reference 'C:\input\reference.json'
```
Use a fresh existing parent directory. Output must not be inside source or scanner; the evaluator refuses an existing destination. For diagnosis use `--only <approved-entry-id>`, which is always partial. All sources are parsed at most once in this analysis context; byte-identical source entries are pooled once. Identical paths, mismatched SHA, unsafe links, unknown versions or changed labels fail closed. A missing native parser is unavailable, not a negative. Exit 0 bounded, 1 invalid/unusable, 2 partial. Summary JSON is small; inspect metrics.json for source-ID, matched/extra/missed identities and per-file coverage. native.json is controlled scanner-owned evidence only. No raw source excerpts or private paths.

The original package declarations name `evaluate:real` and `evaluate:api`; where the pinned evaluator bodies and installed tsx exist, from the disposable **data directory** run the approved original absolute `scripts/evaluate-real-sources.ts --check` and `scripts/evaluate-api-coverage.ts --check` via the installed trusted tsx CLI, retaining exact exits. In this scoped delivery those two original script bodies and installed TS/tsx are absent. Do not fetch them, create replacement baseline results or report a pass. The new actual CPython/Node type-strip lane is explicitly separate; JS text fallback is not native parser evidence.

## Interpretation

Source-first labels distinguish actual static call occurrence, reference, declaration, test, fixture, workload and ambiguous binding. Broad source inventory includes ancillary APIs (random bytes, serialization, certificate builders, non-GCM AES variants) that the supported scanner contract does not cover. The scored development slice is limited to supported operations in parsed files. Exact displayed finding coordinates, same-pass analyzer call anchors, relaxed family/role/line matching, and reviewed purpose context are separate endpoints; one prediction can match at most one expected site per endpoint. Legacy IDs and displayed positions are preserved; the new local anchor receipt traces scanner merging without a second parse or modifying report contracts. The prior baseline has no separate anchor receipt. Full purpose-context precision/recall remain null when that context is not established.

The fixes bind literal supported digest constructors, conservatively observe nested lexical digest call bodies without executing them, recognize supported ChaCha and AESGCM buffer-writing methods, and suppress ambiguous direct callable-parameter constructor joins. Tests, expected-error paths and declared bodies are source inventory, not runtime or security findings. Concrete migration choices need evidence of purpose, consumers and deployment. Guidance now requests verification appropriate to a bound role, not a blanket algorithm replacement. Old score arithmetic, registry and evaluation freeze remain unchanged.

## Maintenance

A future source change requires explicit permission, repository/commit/blob identity, source SHA, accompanying license and notices, source-only reviewed scope, a new frozen label revision, duplicate accounting and an updated separately reviewed index pin. Never expand silently to a different corpus or reserved evaluation. Keep first outcomes; do not overwrite oracle or reference bytes. Reconstruct in a fresh scoped copy, run native gates once, and run independent reviewer intake and source checks. Remove only your temporary data/results directories after review. Roll back by keeping the verified original baseline without applying the field delta.
