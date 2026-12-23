# Depth program: offline, opt-in source inventory

The legacy scanner, v1/v2 endpoints, evaluation labels, review identities and CLI schemas remain compatible. The standalone Depth source-only adapter does not feed the legacy readiness score. Its versioned report is intentionally partial for unavailable parsers, unsupported languages, unselected config data and bounded project limits. The Java compiler source launcher parses in-memory virtual Java sources without compiling or executing targets. The experimental JS awaited-literal local-import path defaults **off**. Go is unavailable here: a command named `go` alone is not proof of the Go compiler/parser. No regex is substituted for a missing language parser.

## Reproduce with approved data

Provide an explicit JSON manifest `{ "version":1,"files":[{"path":"relative/file.py","sha256":"<hex>"}] }`. Root must be absolute, canonical and disposable/read-only. No target network, dependency loading, real environment configuration or live probes. Optional `selection`, `profiles`, and `syntheticProfile` fields are caller-authored synthetic settings only; absent/dynamic runtime choices remain unknown. All paths and bytes must be explicitly admitted; POSIX component no-follow reads, digest checks, budgets and hardlink alias rejection apply. Windows no-follow portability is not proven. Output is fresh and outside checkout/data root. Local report keeps anonymous ordinals, source hashes and source-relative static coordinates; restricted report omits those hashes and observation coordinates. Mode fingerprints are not execution attestations. Comparison is structural and withholds deltas for incomparable coverage or mode; direction/readiness remain unknown.

POSIX:

```sh
python -I -S -B scripts/depth-inventory.py --manifest "$MANIFEST" --data-root "$DATA" --output "$REPORT" --enable-python-source --enable-js-source --enable-java-source --enable-python-settings --enable-python-random --redact
python -I -S -B scripts/depth-inventory.py --compare "$BEFORE" "$AFTER" --output "$DIFF"
python -I -S -B scripts/run-depth-gates.py --phase focused --output-dir "$FOCUSED"
python -I -S -B scripts/run-depth-gates.py --phase blind --output-dir "$BLIND"
python -I -S -B scripts/run-depth-gates.py --phase java --output-dir "$JAVA_OUTPUT"
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json "$STRICT"
```

PowerShell (Python/Node/JDK paths must be local, no installs in this sprint):

```powershell
python -I -S -B scripts/depth-inventory.py --manifest $MANIFEST --data-root $DATA --output $REPORT --enable-python-source --enable-js-source --enable-java-source --enable-python-settings --enable-python-random --redact
python -I -S -B scripts/depth-inventory.py --compare $BEFORE $AFTER --output $DIFF
python -I -S -B scripts/run-depth-gates.py --phase focused --output-dir $FOCUSED
python -I -S -B scripts/run-depth-gates.py --phase java --output-dir $JAVA_OUTPUT
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json $STRICT
```

Fresh verification uses existing artifact-bound registry and old installed gates separately from these new Depth controls. Sidecar JSON Draft7 schema is `schemas/depth-inventory-1.0.schema.json`; runtime semantic membership/counter checks supplement schema. Alternate JSON Schema validation is not Ajv credit. No new web viewer or normal policy-diff semantics are claimed. Existing viewers and score remain unchanged; real browser, installed TS, Ajv, Next, lint and production build unavailable on this runner.

## Maintenance and rollback

- Python core: `src/lib/python-flow.py` bounded CFG and provider alias tracking. `python-source-context.ts` defaults to bounded batch only for eligible multi-file contexts, retains per-file sequential recovery and explicit `legacy-sequential` test mode, strict TLS batch remains fail-closed. Use six Depth Python synthetic suites, exact field evaluator and legacy suite. Roll back both Python changes as one coherent group if evidence identity or reachability regresses.
- JS/TS: `javascript-project-resolver.ts`, `javascript-project-graph.ts`, `javascript-project.ts`, `javascript-flow.ts`. Default-off experimental awaited imports; native parser missing. Run resolver control suites and installed compiler-backed cases before promoting. Roll back four related files together; no new options in default legacy CLI.
- Python framework/settings: `python-settings-context.py` explicit synthetic profiles and AST. Never use OS environment. Django/Flask/FastAPI declarations and selection evidence are not running application context. Recheck bounded config/parser/alias/cycle controls. Disable `--enable-python-settings` to roll back opt-in use.
- Java: `JavaSourceInventory.java` plus `java-depth-scan.py` bounded parser-only transport. Native JDK compiler modules required, no target compile, classpath resolution or annotation processing. Spring declaration vs synthetic selection separate. Keep host response vocabulary and AST guard in sync; disable `--enable-java-source` to roll back.
- Go: retain unavailable/unsupported state until a genuine native Go parser adapter exists and passes real positive/negative/ambiguity controls. Do not enable lexical alternative.
- Common Depth sidecar: maintain explicit manifest bounds, closed report vocabulary, per-file coverage, structural comparison, restriction and child output/deadline controls. Source-only status does not establish runtime execution. Roll back standalone adapter and schema as an isolated patch; old Precision archive remains verbatim.

The synthetic future human protocol is locked; only fabricated doubles are supplied. The actual external holdout and evaluation freeze remain untouched. Human review pending; no publication or release claim.

- Random-source sidecar: `python-random-inventory.py` exact direct static imports of documented standard-library `secrets` and `os.urandom`; separate `--enable-python-random` coverage aggregate, no key-strength inference, source values or runtime credit. Unknown dynamic contexts are incomplete. Disable the flag to roll back.
- Purpose context: `scripts/closure-context.py` uses explicit static pytest import/decorator/raises authority; absent, shadowed or dynamically mutated authority stays unknown. Test names alone are not evidence. Frozen label hashes remain unchanged; improved narrow source-context endpoint is separate from full purpose accuracy.
