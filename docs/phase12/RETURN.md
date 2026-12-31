# Evidence contract

Use UTF-8 JSONL, one object per line, no duplicate IDs or fields. Paths below refer to ../p12-evidence. Run tools/accuracy.py tree ../p12-work after the final edit and use the printed hash as TREE. Re-run final checks on that exact tree. Examples are shapes only. Do not use invented outcomes.

tasks.jsonl covers every ID in tasks.csv exactly once. Required for pass/partial/fail:
{"id":"01-01","state":"pass","first":"observed initial behavior","expected":"specific assertion","observed":"actual result","mode":"native","batch":"B01","test":"case-name"}
Modes native, synthetic, adapter, static, browser, measurement, review. For partial/fail add reason. For blocked use {"id":"02-11","state":"blocked","reason":"specific unavailable platform and next command"}. Pending and active are only allowed during work. One unique suite and test pair per pass. Do not promote static or simulated checks to native behavior. Use distinct test assertions for separate claims. Avoid padding.

batches.jsonl contains final receipts:
{"id":"B01","tree":"TREE","command":"actual command with portable relative paths","runtime":"actual runtime version","suite":"scripts/test-phase7-binding.mjs","suiteSha256":"sha256 of actual suite bytes","environment":"actual platform and dependencies","exit":0,"tests":{"case-name":"pass"}}
Use existing or added candidate test files as suites. Allowed test values pass, fail, skip, disputed. Pass rows require a passing case in a zero-exit batch. Isolate failing and passing groups with honest targeted runs, keep initial aggregate failures visible. Record baseline and earlier failures separately in detail-first.jsonl. Never retag an old batch with a new hash.

gates.jsonl includes every ID below. Status pass requires exit 0 and positive integer checks. Other statuses fail, skip or disputed require reason. Use an actual exit when available.
baseline identity parser esm commonjs typescript binding flow node webcrypto libraries configuration ambiguity challenge first-look regression projection privacy scale performance architecture compatibility security browser schema focused configproof depth strict rollback clean-replay
{"id":"coverage","tree":"TREE","status":"pass","exit":0,"checks":12,"receipt":"B01"}
{"id":"strict","tree":"TREE","status":"skip","reason":"specific unavailable tool and intended command"}

metrics.jsonl exactly six rows, one per area javascript, typescript, coverage, precision, omissions, performance. All fields strings.
{"area":"coverage","tree":"TREE","baseline":"measured value or unavailable with reason","candidate":"measured value or unavailable with reason","unit":"actual units","evidence":"case or detail receipt","limitations":"scope"}

REVIEW.md covers concise measurement decisions, file ownership, security assumptions, acceptance gaps and operator changes. REPLAY.md gives prerequisites, commands, deterministic fixture seeds, expected exit codes, rollback and minimal smoke checks. LIMITS.md lists all residual risk, missing stacks and human review. Optional detail-NAME.jsonl files use ASCII letters, digits or hyphens for NAME. Include first-run evidence, writer ledger, timing and independent controls. No raw source in receipts, no machine-specific absolute paths. Only required files and detail-*.jsonl are packed.

    python3 -I -B tools/accuracy.py status ../p12-evidence/tasks.jsonl
    python3 -I -B tools/accuracy.py pack ../p12-work ../p12-evidence ../QuantumSafe-Phase12-RealCompletion-result.zip
    python3 -I -B tools/accuracy.py review ../QuantumSafe-Phase12-RealCompletion-result.zip ../p12-rebuilt
    python3 -I -B tools/accuracy.py tree ../p12-rebuilt/candidate

Use a new directory each time. The returned ZIP is an incremental changed-file archive with before/after hashes and a manifest including removals. No second patch required. Rehearse reconstruction before final packaging, then repeat after final packaging and compare exact hashes. Do not self-reference a ZIP hash inside that ZIP.

Owner's short review uses the ORIGINAL kit's verify and review commands, never a script from the returned archive. review-plan.json lists changed paths, nonpassing gates, changed outcomes, nonpasses and a fresh sample. Inspect every security-critical diff and blocked claim plus sampled receipts. Re-run native boundary tests before integration. Structural verification does not certify behavior.
