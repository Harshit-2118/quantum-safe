# Reproduce the development evidence offline

This check measures **distinct supported static behaviors in supplied development fixtures**. It does not estimate production accuracy, certify cryptography or deployment, use reserved data, or represent independent human review. A consumer assertion, OS variant, result import or duplicate transport is not a new scanner behavior.

## Fast example

From the repository root, run the bounded fast check (use `python3` if needed):

```text
python -I -S -B scripts/run-release-gates.py --fast
```

Omit `--fast` for the full scoped gate. Add `--require-installed-stack --scoped-build` to the full command to require installed validators, parser and build checks. Missing or unusable required components prevent a clean result. To reproduce just the two consumer suites with existing local dependencies:

```text
python scripts/test-evidence-consumers.py
node node_modules/tsx/dist/cli.mjs scripts/test-evidence-reader.ts
```

Use `python3` if that is your installed command. The first script creates a temporary input root and a separate sibling output location, writes inert UTF-8/CRLF source, and runs the CLI without endpoint probes. No fixture source is ever executed. It deletes both directories after the run. JSON lines identify individual consumer cases; a missing case is not a pass.

- **EVC01:** Compare matching provider evidence reached from a local caller in project mode with no cross-file attribution in default/static-only mode. A default scan without static TLS does not add a TLS section.
- **EVC02:** Inspect a protected mixed AES/TLS/legacy inventory, count-only restricted export and a tampered report rejected by the validator. No synthetic secret, host, URL user information, filename or operator input may appear in protected output.
- **EVC03:** Insert a preceding file. The opaque alias may change, the matching finding ID may not. Matching saved review and action records remain history, not applied approval. A repeat verifies the same report-local identities and TLS rows.
- **EVC04:** A malformed source and deliberately omitted long line yield exit 2 **with** a valid partial report, while a disallowed option combination yields exit 2 **without** a report.
- **EVC05/06:** Run the actual reader, scoring and export code. A PQC comment adds an unverified reference, not readiness credit. Valid TLS upload metadata survives alongside an unrelated upload reason, with no grade on a partial scope. A forged cross-upload caller fails closed. These are consumer controls, not parser measurements.

| Component | Evidence to look for | Limit |
| --- | --- | --- |
| Scanner behavior | Revision-bound result for an exact executable fixture and expected tuple | Historical Windows runs and grouped terminal prints do not count |
| CLI and schema | EVC01–04; local installed tsx and Ajv in an ordinary run | A Draft 7 alternate validator run is separately labelled; it proves neither Ajv nor Node parsing |
| Reader and exports | EVC05–06; JSON, CSV, SARIF and CBOM | Closed TLS payload is supplied test data, not actual route output |
| Next handler | `node node_modules/tsx/dist/cli.mjs scripts/test-project-tls-browser.ts` | Multipart and duplicate upload names; does not exercise an interactive browser or connect to any endpoint |
| Existing evaluator | Gate records real exit and member states separately | RWT11 is a named historical disagreement, not a blanket exemption; skipped or unusable evidence cannot establish readiness |

See [TLS Release Gate](TLS_RELEASE_GATE.md) for a manual synthetic before/after scan, disclosure boundaries, and compatibility notes. Use the accompanying run manifest for actual versions, commands, exits and unresolved cases. If tsx, TypeScript, Next or Ajv cannot load, record the affected installed test as unavailable. Do not install dependencies just to turn a skip into a pass.
