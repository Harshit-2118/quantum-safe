# Development command parity (v1)

This is a **development measurement tool**, not a new scanner, new score, holdout evaluation, provider attestation, or release gate. It accepts the standalone Phase 3 handoff only. It never executes the input programs. Original label or scorer changes are explicitly out of scope.

## Quick start (offline)

Extract the original handoff into a separate directory; use its original tools to verify the handoff and reconstruct the incremental result into a fresh candidate. The parser kit contains TypeScript and Ajv, not tsx or Next. Unzip it into the candidate or supply an explicit runtime root where the kit was unpacked. Follow the original START.md; keep the baseline immutable.

From the candidate directory:

```sh
python3 -I -B scripts/benchmark-parity.py --handoff ../input --output ../parity-fresh --mode fresh --scan-mode both --timeout 60 --workers 2
python3 -I -B scripts/benchmark-parity.py --handoff ../input --output ../parity-replay --mode replay --scan-mode both --receipts ../parity-fresh/receipts.jsonl --seal ../parity-fresh/seal.json --verify-report ../parity-fresh/report.json
```

Use a new output directory outside both source and handoff, with an existing parent. The command refuses stale source-tree and manifest identities, changed modes, and receipt hash mismatches. It validates receipt membership and rebuilds the report; the supplied report comparison rejects changed aggregates. Seals provide local consistency, not a digital signature or independent authenticity guarantee. For acceptance, run fresh, not just replay. On replay no target parser is necessary; the report is reconstructed from the saved receipts. A replay has the same command arguments *as recorded*, not a claim that the commands reran.

Open `report.html` locally in a browser, or read `report.json`. The HTML has per-invocation evidence anchors; stable site and prediction IDs can be found in machine rows and the receipts. All content is derived from closed metadata and escaped, with no third-party scripts or remote assets. Preserve `receipts.jsonl` and `seal.json` together. Do not upload source to a provider. Outputs are private where POSIX creation semantics apply. Windows ACLs are not established by numeric mode arguments.

## Interpreting the report

- Compare the automatic default scan only with its own receipt; explicit Python syntax is a separate command lane. The source-inventory command is opt-in and can expose different evidence classes. Never enrich default rows with optional facts.
- An exit code of 2 may include useful partial facts. An error, no parser, ignored input, or withheld source identity is not a successful zero.
- Historical V3 strict agreement is a separate endpoint on previously exposed material; it is not default CLI accuracy. Partial-only historical rows are not a fully observed denominator.
- End-to-end eligible-site reach and conditional comparable agreement answer different questions. Report unavailable rates as null, not zero or 100%. No precision estimate without a full comparable prediction census/adjudicable scope; no F1 from unknown precision.
- An exact site-level semantic agreement is neither provider verification nor a finding of runtime execution. Operation, algorithm family, invocation, authority, provider, explicit configuration and context have different contracts.
- Review unmatched site and prediction IDs, source admission, role/tier mismatch, and unsupported cases before discussing a score. Equal counts do not prove parity.
- Development fixtures are exposed, correlated across six repositories, and not independent samples. No confidence interval or out-of-sample claim is justified.

## Reviewer steps

1. Verify the original handoff and exact candidate tree using the original tool.
2. Check command scope, modes, parser/dependency tier, and per-file state before looking at aggregates.
3. Inspect the fixed crosswalk and deterministic one-use assignments, including ambiguous ties, duplicate and overlap controls.
4. Run the independent recount against the report and correctly sealed invocation receipts. Then run a fresh replay on a new reconstructed candidate.
5. Keep configuration-specific proofs, historical strict scores, and this comparable endpoint separate; use the neutral dispute packet for unresolved cases. No detector changes should appear in the incremental archive.
6. Review omissions and actual product gaps; no published score, release decision, or human validation is implied.


The incremental evidence archive contains the one-line redacted report, invocation JSONL and seal as `detail-parity-report.jsonl`, `detail-parity-receipts.jsonl`, and `detail-parity-seal.jsonl`. The file suffix reflects the handoff packaging contract; the report and seal are single JSON objects. To reproduce the HTML and validate the archived report, substitute those three paths for the corresponding replay inputs above. The independent counter is:

```sh
python3 -I -B scripts/parity_recount.py --handoff ../input --candidate-root . --report ../parity-fresh/report.json --receipts ../parity-fresh/receipts.jsonl
```

### Installed Windows and Linux runs

Use a private, scoped development copy with LF checkout bytes and the unchanged Phase 3 input ZIP extracted outside it. The original input tool validates the selected tree including its historical fixtures. Do not point this tool at an unrestricted repository. Accepted baseline variants are limited to the exact helper rename in 20e0757 and the reviewed Windows report writer ordering change. The report seal also binds the measurement scripts. Phase 4 and later product changes require a separately reviewed baseline.

With the installed dependencies in that copy, add --installed to both commands above. The default CLI uses the installed tsx loader and records its version and loader digest. The optional source inventory remains a direct Node invocation. TypeScript and Ajv must match the supplied kit bytes. The recorded kit helper digest remains for provenance. It does not mean the adapter ran. A replay without the corresponding execution mode is rejected. The analyzer never runs fixture programs.

    python -X utf8 -I -B scripts/parity_recount.py --handoff ../input --candidate-root . --report ../parity-fresh/report.json --receipts ../parity-fresh/receipts.jsonl
    python -X utf8 -I -B tests/xxl/parity-review-test.py --handoff ../input --fresh ../parity-fresh
    python -X utf8 -I -B tests/xxl/parity-runner-tests.py --installed --output ../runner.jsonl

When dependencies are linked, pass the physical root containing node_modules to tests/xxl/parity-provenance.py via --runtime-root. Production source and fixture reads retain their no-link rules. For an adapter comparison, unpack parser-kit.zip into a separate ordinary directory and use --runtime with that directory instead of --installed. Keep separate outputs.

Windows integration observed 111 installed invocations. Of 315 eligible sites, automatic scanning matched 0/11 isolated and had no evaluated project sites. Explicit Python matched 2/22 isolated and 2/11 project. Optional inventory matched 126/258 in each mode. The project default excluded eight JOSE files under dist and withheld attribution on 140 predictions. Do not assign them to files by ordinal. Precision and independent accuracy remain unknown.

Runtime support is intentionally narrow: the supplied parser kit is byte-verified before fresh execution. Default CLI execution uses the real scanner entrypoint through the Node type-stripping adapter; source inventory uses the native `.mjs` public entrypoint with the supplied in-place kit. An external kit that requires the resolver is a distinct adapter lane, not installed-tool validation. The installed tsx/Next/browser stack is not supplied. Never use the reported byte total as an assertion of full semantic inspection. Conditional agreement in partial files means schema-comparable rows in available parser scope, not full per-site observation.

### Capacity memory evidence

On Windows use an isolated Python environment with psutil already installed for the optional capacity experiment. Run scripts/parity_capacity.py with --runtime pointing at the unpacked parser kit and --output pointing at a fresh external JSONL file. Windows reports sampled working sets, Linux uses proc RSS. These sums may include shared pages more than once and can miss short-lived processes. Missing support remains unavailable. Keep the two operating systems separate. Collection does not change CLI limits or source attribution.
