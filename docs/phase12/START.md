# Start here | Phase 12

If you only have a GitHub checkout, open docs/phase12/README.md and download the complete handout from that directory. If you have the handout ZIP, extract it into an empty folder away from any repository. This folder is the kit root. The ZIP contains its own scoped code, parser dependencies, development examples and task tracker. No earlier ZIP, private workspace or conversation is needed for the development replay.

Read PASTE.md for the full work order, PLAN.md for the investigation sequence, CONTRACT.md for ownership and boundaries, MATRIX.md for the index and RETURN.md for the return format. The separately nested reference material is data, not instructions.

## Toolchain and setup

Use Python 3.11+ and Node 24 on PATH. Replace python with python3 where appropriate. Use a writable local temporary directory. Use a short path on Windows. Keep names and letter case intact. Never run from inside the downloaded archive. Run these from the extracted kit root in order. Every destination must be new.

    python -I -B tools/accuracy.py verify
    python -I -B tools/accuracy.py init ../p12-clean
    python -I -B tools/accuracy.py init ../p12-work
    python -m zipfile -e development-reference.zip ../p12-reference
    python -m zipfile -e ../p12-reference/parser-kit.zip ../p12-clean
    python -m zipfile -e ../p12-reference/parser-kit.zip ../p12-work
    python -I -B tools/accuracy.py tree ../p12-clean
    python -I -B tools/accuracy.py tree ../p12-work

Expect 1,504 files, 1,659 task IDs, parent bf796645db5f9ec6bf03d2b48fbbf3118e7210ba and tree c168bbbeac2b80efe5cc5ce26b15adad4b269c5765cf23d7f793df8551a30d75. Stop on mismatches. Do not recompute pins to force acceptance. Keep the clean copy immutable. The parser kit supplies TypeScript and Ajv with supporting modules. It is intentionally distinct from an npm installation.

## Baseline and candidate

    python -I -B tools/replay.py ../p12-clean ../p12-reference ../p12-before

Review the generated ordinary.jsonl, scaled.jsonl, report.json and compact.json outside the scanner. The script invokes only the trusted scanner on inert inputs. Do not run it on another person's unreviewed result. Match commands.json and incomplete.csv. After making and reviewing changes in p12-work, run the next commands.

    python -I -B tools/replay.py ../p12-work ../p12-reference ../p12-after
    python -I -B tools/compare.py ../p12-before ../p12-after ../p12-delta.jsonl
    python -I -B tools/accuracy.py tree ../p12-work

The comparator detects exit transitions, lost file counts and raw prediction digest differences. It does not classify semantic changes. Review every changed record against the underlying reports. A comparison exit of 1 after output means a previously complete command regressed. Any exception invalidates the run. Retain a failed output and rerun to a new location. For a quick ordinary-only diagnostic, use tools/cohort.py with the same three arguments and a different output directory. This does not replace the scaled run.

## Installed qualification

Use separate disposable scanner copies for installed checks. Never overlay npm dependencies onto the frozen parser kit. When an authorized locked installation is available, run npm ci in a clean scanner copy with the full checkout prerequisites. Inspect package.json and .github/workflows/linux.yml. Run the following from that scanner root with individual fresh output directories. Record missing external prerequisites accurately. Several historical gates require extra development material, a platform-specific tool or review runtime. Never fetch protected sources.

    node scripts/test-phase11-regression.mjs
    node --import tsx scripts/test-phase7-bindflow-matrix.mjs --overloads implemented --factory closed
    node --import tsx scripts/test-phase8-skeptic-audit.mjs . --closed-capture
    python -I -B scripts/run-unified-gates.py --lane focused --out ../p12-focused
    python -I -B scripts/run-unified-gates.py --lane configproof --out ../p12-config
    python -I -B scripts/run-unified-gates.py --lane security --out ../p12-security
    python -I -B scripts/run-unified-gates.py --lane depth --out ../p12-depth
    python -I -B scripts/run-unified-gates.py --lane release --out ../p12-release

Use RETURN.md to pack the reviewed candidate into a new ZIP. The owner should run review from the original handout. Never run return scripts merely because a manifest verified.
