# First run without a checkout

This is the fastest way to try the integrated Phase 11 scanner from a public GitHub link. It uses the exact Phase 12 development kit and never asks Git to fetch the repository. No npm install, account, API key, AI provider, web server or evaluation run is needed.

## Requirements

Use Node.js 24 on PATH and Python 3.11 or newer. On Linux or macOS replace python with python3 as needed. Choose an empty workspace with a short path and enough space for two scanner copies. Use the standard Node distribution with its native TypeScript support.

    node --version
    python --version

## Download and run

Download [quickstart.py](https://raw.githubusercontent.com/Harshit-2118/quantum-safe/development/kdf-inventory/docs/phase12/quickstart.py) into the workspace. Review the script before running. It downloads only the pinned ZIP from GitHub, checks SHA-256 before extracting or executing kit code, verifies both trees and runs a local CLI scan on the bundled examples.

    python -I -B quickstart.py qs-demo --download

For offline use, also download [the pinned ZIP](https://raw.githubusercontent.com/Harshit-2118/quantum-safe/88f1fd56ad26bf4d98478cd9b0ae10bff40398cd/docs/phase12/QuantumSafe-Phase12-RealCompletion-XXL.zip) into the workspace. Run this alternative in a fresh destination.

    python -I -B quickstart.py qs-local --zip QuantumSafe-Phase12-RealCompletion-XXL.zip

The copy and integrity checks can take a few minutes on Windows. An existing destination is refused. Leave failed folders untouched for diagnosis and choose another destination. If your network blocks raw GitHub, use Download raw file in the GitHub UI and run the offline command. Never disable TLS verification. If you only want to inspect the archive, use [verify.py](verify.py) instead. It does not execute scanner code.

## Interpret a successful run

Expect two identical hashes followed by seven parsed files, 71 findings and a complete result. The examples are intentionally full of crypto operations. They are not 71 verified vulnerabilities. The fixture README can appear as unsupported. The fixture README describes a narrower set of KDF calls. The scanner total includes all supported rule matches. A ZIP has no Git worktree, so unknown commit and dirty status in the report are expected. Use base.json for the parent and tree identity. Check the seven source entries in syntaxAnalysis.files, summary.incomplete and coverage.errors.

| Location under the destination | Purpose |
| --- | --- |
| smoke.json | Actual CLI output for the seven local samples. Keep raw reports local. |
| kit | Trusted handoff tools, task brief, case queue and evidence contract |
| p12-clean | Unchanged parent scanner with parser dependencies |
| p12-work | Separate editable scanner with the same starting digest |
| p12-reference | Approved development examples and provenance |

If the task is only to get the scanner running, stop here. For the full assignment, change into the destination's kit directory, read PASTE.md and continue at **Baseline and candidate** in START.md. The two init commands and parser extraction have already run. Do not rerun setup into these directories.

## Full application and installed development

The smoke test exercises the CLI with its bundled parser. It does not start Next.js, evaluate unknown projects or qualify a release. For a full installed development run without retrieving a larger checkout, create a third scanner from the kit folder. Do not overlay the parser copies. The npm step contacts the registry and may run dependency scripts.

    python -I -B tools/accuracy.py init ../p12-installed
    cd ../p12-installed
    npm ci --legacy-peer-deps
    npm run scan -- --help
    npm run scan -- tests/kdf-development --python-syntax python

For a regular development checkout see the [engineering map](../ENGINEERING_START.md). The CLI also relies on schemas, scripts, supporting libraries and project configuration. Copying just cli.ts and src/lib is insufficient. Development onboarding does not require reviewer datasets, private keys, holdout access or a freeze operation. Missing platform tools and intentionally omitted historical fixtures remain limitations for some tests.
