# Fresh internal authored challenge (150 projects)
This is synthetic development evidence, not independent human evaluation or a population estimate. The source-first author selected 150 case sets before opening baseline or candidate predictions. Each of Python, JavaScript, TypeScript, Java and Go has 10 eligible, 10 misleading negative and 10 unknown cases. Fifty matched transformation groups are separate from file counts. Paired controls may share one small virtual module. No identical project content sets count twice. No original real-source labels are altered.

The public plan contains inert authored source only. It has no private answers. The seal binds the answer bytes, public plan, group mapping and Java lexical invocation ranges. The prior internal challenge had different evidence conventions; do not compare numeric scores as if the corpus were the same. Here raw uses the display coordinate, normalized uses an analyzer-provided canonical source anchor for Python/JS/TS, both use closed family/provider/role spelling aliases only in the normalized lane, and Java full invocation ends are checked. No evidence-tier promotion is allowed. Java and Go lexical source-only labels are not interchangeable with bound-static. Unavailable facts remain misses in coverage-inclusive metrics, not native-only precision inflation. Partial and unavailable states remain visible (Java partial receipts with retained observations are counted as parser-or-retained, not complete). Static possible rows are included as observations, while wrong definite assertions in negative/unknown cases have a separate count. Nothing is inferred about runtime execution.

## Replay
Run from an isolated candidate with the verified local TypeScript/Ajv kit and native CPython/JDK. No targets execute; scanner-owned parsers only. With `CANDIDATE` and `OUT` set to disposable absolute paths:

    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/predict-public.py" --checkout "$CANDIDATE" --public-plan "$CANDIDATE/scripts/realaccuracy-challenge/plan.json" --output "$OUT"

The ordinary production Java source launcher exceeded the 15s worker deadline under CPU contention during the initial run; those failures were retained. The comparable retry and candidate phases use a native compiled trusted-worker launch. Only scanner-owned JavaSourceInventory.java is compiled once per sealed source copy with JavaCompiler API, -proc:none, -implicit:none and an empty explicit classpath. No target code is compiled. A strict wrapper accepts only the adapter's known -Xmx256m worker-path invocation, launches a fresh process per case, and keeps the original native request and receipt validator. Replay this alternative (POSIX only):

    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/prepare-java-launch.py" --checkout "$CANDIDATE" --output "$JAVADIR"
    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/predict-public.py" --checkout "$CANDIDATE" --public-plan "$CANDIDATE/scripts/realaccuracy-challenge/plan.json" --java "$JAVADIR/java-launch" --output "$OUT"
    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/test-java-launch-parity.py" --checkout "$CANDIDATE" --compiled-launch "$JAVADIR/java-launch" --output "$PARITY"

The parity command checks one cold positive exact receipt, not full CLI/source-launcher parity. A failed/time-limited cold control must stay visible. The receipt digest includes latency data, so whole-receipt digests are for provenance, not equality of repeated elapsed timings. Each case/file identity and operation result is independently comparable after omitting timing metadata. This command takes several minutes because native Java requests are isolated. The validated native Go toolchain is absent in the run; /usr/bin/go is not the Go compiler (version argument diagnostic), and no qualifying GOROOT was identified. A platform with a genuine Go compiler needs a separately validated native Go prediction lane; the current driver holds Go as unavailable.

Replay sanitized score arithmetic and tamper controls without opening private labels, using the submitted evidence path:

    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/verify-evidence.py" --plan "$CANDIDATE/scripts/realaccuracy-challenge/plan.json" --seal "$CANDIDATE/scripts/realaccuracy-challenge/seal.json" --scores "$EVIDENCE/detail-challenge-summary.jsonl" --rows "$EVIDENCE/detail-challenge.jsonl"

The summary is one JSON object on one line. The checker verifies every row and denominator, exact phase membership, opaque endpoint pairing, absence of duplicated endpoints, coverage and metric arithmetic, and deliberate receipt tampering. It cannot adjudicate undisclosed private labels, prove that tests ran, or replace independent human review.

Novelty audit against 19 specifically named prior public development plans and the approved source index uses only the manifest-supplied source. The lexical check is conservative, not proof of no semantic clones.

    python3 -I -B "$CANDIDATE/scripts/realaccuracy-challenge/audit-novelty.py" --checkout "$CANDIDATE" --reference-index "$HANDOFF/reference/source-index.json" --output "$NOVELTY"
