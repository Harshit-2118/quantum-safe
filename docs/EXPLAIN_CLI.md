# Explain a local ReviewPair

Prerequisites: the trusted scanner checkout, Node 22.15+ (24 recommended), local installed tsx/TypeScript/Ajv and an explicitly selected trusted Python 3.11+ executable. Nothing is installed or downloaded automatically. The standalone viewer can build with Node alone. Review commands do not prove runtime behavior, deployment security or migration.

## Command index

Use **npm --silent run**, not plain npm run in machine mode: npm's own heading can echo paths. The direct trusted Node command uses `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/<entry>.ts`.

| Entry | Options | Exit |
| --- | --- | --- |
| explain-review-pair | FOLDER [--json or --detailed or --worksheet [--json]] [--closed-only] | 0 verified, 3 arguments, 5 refusal |
| explain-coverage | EXISTING_SCANNER_REPORT [--json] | 0 validated, 3 arguments, 5 refusal |
| explain-doctor | --python ABSOLUTE --out-parent EXISTING_DIR [--browser-off] [--json] | 0 ready, 3 arguments, 4 unavailable |
| tour-review-pair | --python ABSOLUTE --out NEW_DIR [--json] | 0 complete, 3 arguments, 4 prerequisite missing, 5 failure, 130 interrupted |

The closed-only switch explicitly omits installed Ajv: it verifies the actual closed readers and rebuilt viewer, not installed conformance. JSON explanation 1.0 is count-only evidence, not a verification receipt: keep the invocation (including the reduced-mode flag) or independently verified receipt to establish fidelity; detailed local text is opt-in, capped at 120 rows. Worksheets contain four closed questions, all pending human review; they do not transfer approval and are not part of the four automatic folder artifacts. No automatic write, browser launch or network request.

## Two-minute reading path for a prepared result

POSIX (substitute new local output paths):

    PY="$(command -v python3)"
    npm --silent run explain:doctor -- --python "$PY" --out-parent /tmp --json
    npm --silent run review-pair -- --demo --python "$PY" --out "/tmp/new explain review" --detailed --json
    npm --silent run explain -- "/tmp/new explain review"
    npm --silent run explain -- "/tmp/new explain review" --detailed
    npm --silent run explain -- "/tmp/new explain review" --worksheet

PowerShell:

    $py = (Get-Command python).Source
    npm --silent run explain:doctor -- --python "$py" --out-parent "$env:TEMP" --json
    npm --silent run review-pair -- --demo --python "$py" --out "$env:TEMP\new explain review" --detailed --json
    npm --silent run explain -- "$env:TEMP\new explain review" --detailed

Open the trusted generated review.html locally and choose comparison.json. Select Python JWT and unequal observed counts. Equal inventory counts do not erase different visible policy counts: disabled 1→0 and enabled 0→1 are two bins of one setting, not two migrations. Distinct roots do not prove that the sites correspond; null deltas remain null, even if the counts differ. The all-rows reset exposes unchanged/unmeasurable bins again. Restricted mode suppresses policy details. Count-only export, then clear. Coverage limits and explicit paired transitions are distinct from differences.

Separate synthetic runs with --reverse, --partial or --unchanged and fresh destinations are supported by ReviewPair; or invoke `npm --silent run explain:tour -- --python "$PY" --out /tmp/new-tour --json` to produce all five synthetic folders (detailed/restricted/reverse/partial/unchanged). The tour is sequential and may require minutes. It stops at a failure and retains only completed/owned outputs for local review; remove your own tour root manually when done. The bundled viewer's caller-swaps example is a separate synthetic control demonstrating unchanged distributions with paired transitions (not a scan of the tour).

## Coverage and compatibility

Run the existing scanner only on deliberately chosen synthetic files with --format json --source-tls --source-tls-project --python-syntax ABSOLUTE. Keep the resulting scanner report private; it may contain paths, IDs and metadata. The explicit diagnose command reads this saved report, validates it with the installed contract and aggregates reported counts only:

    npm --silent run explain:coverage -- /tmp/private-scanner-report.json --json

Supported language census is the scanner's bounded static TLS project admission ledger where present. Parser-status buckets are distinct from overlapping skipped/error/long-line entries. Missing census/excluded-file counts remain unavailable, never zero. Python parser availability and JS/TS parsing change observable facts, not protection. A historic mixed demo reported three inventory observations (PyJWT, PBKDF2 API and SHA-256 candidates); alternate Python-only observations were one. Do not assign those three to languages without actual instrumentation. The diagnostic does not rescan excluded files, reveal paths or alter report schemas.

Old ReviewPair folders bind their exact trusted viewer bytes. An old viewer may fail current whole-folder verification despite valid comparison JSON. Do not weaken this check: verify with the appropriate separately reviewed prior checkout, then build a new trusted viewer with `node scripts/build-review-desk.mjs /tmp/new-trusted-viewer.html` and load only the verified comparison file. Never execute imported/older untrusted HTML. For a fully current four-file result, regenerate with a fresh destination. No persistence, automatic upgrade or migration of trust.

Unsupported inference: “disabled dropped so the same caller is fixed.” Correct: “the observed disabled population is lower; matched site identity, comparable coverage and runtime enforcement still require evidence.” Worksheet questions ask identity, parser coverage, actual configuration and runtime verification; all remain pending for restricted and detailed cases.

Rollback by reverting the optional explanation delta in a disposable reviewed checkout; old scanner/pair commands and report schemas remain valid. Existing private reports, source snapshots and reviewer decisions are unchanged.
