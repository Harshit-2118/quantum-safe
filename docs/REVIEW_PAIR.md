# Review Pair — one local command

Review Pair brings two explicitly selected local snapshot directories through the existing scanner, detailed comparison contract and standalone Review Desk. No server, upload, automatic browser launch, runtime TLS probe, detector expansion or package execution is involved. It is for static observation review, not proof of deployment security, successful migration or approval.

## Prerequisites and quickstart

Use an existing Node 22.15+ runtime (24 recommended), an existing trusted Python 3.11+ executable and the checkout's installed tsx, TypeScript and Ajv dependencies. Nothing is installed automatically. The viewer build alone does not require the scanner dependencies. Python is explicitly selected by absolute executable path, never discovered from a snapshot directory. The command runs child tools in the trusted checkout, not the snapshots.

POSIX, from the checkout:

```sh
PY="$(command -v python3)"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/review-pair.ts --demo --python "$PY" --out "/tmp/qs review detailed" --detailed --json
```

PowerShell, from the checkout:

```powershell
$py = (Get-Command python).Source
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/review-pair.ts --demo --python "$py" --out "$env:TEMP\qs review detailed" --detailed --json
```

Use new destinations each time; the destination's parent must already be a trusted directory. Replace `--demo` with two explicit snapshot directories:

```sh
npm --silent run review-pair -- "/tmp/before snapshot" "/tmp/after snapshot" --python "$PY" --out "/tmp/qs review restricted" --json
```

You can run from a clean directory outside the checkout by supplying absolute paths to the resolver and script, e.g. `node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import /trusted/checkout/scripts/review-desk-register.mjs /trusted/checkout/scripts/review-pair.ts --demo --python "$PY" --out /tmp/fresh-review --json`. The package alias is additive; existing scan and comparison commands are unchanged. Use `npm --silent run` (or the direct Node command above) for JSON mode: plain `npm run` prints its own command header and may echo selected paths before the program runs. Run `npm --silent run review-pair -- --help` for usage.

## Two-minute walkthrough

Run the original inert synthetic demo in detailed mode. It contains a Python JWT example where a signature-check setting changes and an unchanged JavaScript/TypeScript KDF observation. No sample code executes. Open `review.html` locally, choose `comparison.json`, and filter to Python JWT. The two populations may have identical inventory counts with different disabled/enabled bins. **Distinct snapshot directories retain different scanner project identities:** the existing comparator cannot infer that the sites are the same, or claim a directional policy delta. Counts remain independent observed populations and direction is not inferred. This is a deliberate preservation of direct CLI comparison semantics, not fabricated continuity. In Review Desk examine the coverage warnings, reset filters, export the explicit count-only summary if desired, and clear the session.

Run the same demo without `--detailed` to see the restricted default: no detailed policy facts. Add exactly one of `--partial` (malformed inert Python input), `--reverse` (reversed snapshots), or `--unchanged` (identical synthetic source contents) to a fresh demo invocation. A reversed comparison reverses its observed populations, but does not establish rollback or same-site identity. The unchanged demo does not establish absence of differences outside measured static evidence. Verify the actual runtime configuration independently.

## Output and verification

The output directory contains exactly four fixed filenames:

- `comparison.json`: validated v2 comparison, restricted by default; opt-in detailed comparison contains closed vocabulary and anonymous counts only.
- `review.html`: deterministic standalone viewer built solely from trusted repository source; no report data embedded.
- `README.md`: fixed local instructions.
- `manifest.json`: checksums of the other three files, closed versions, disclosure mode, tool versions and summary; no raw source hashes, paths or identities.

Verify all four outputs from a trusted checkout:

```sh
npm --silent run review-pair:verify -- "/tmp/qs review detailed"
```

The verifier compares exact public hashes and fixed structure, revalidates the comparison through installed Ajv and both readers, and independently rebuilds trusted viewer bytes. It never executes imported HTML. `--closed-only` is an explicitly reduced verification lane that omits installed Ajv; do not treat it as full verification. Checksums establish integrity relative to the trusted content, not authorship.

## State and exit contract

Machine-readable mode (`--json`) emits exactly one bounded JSON value with version, exit, status, phase, and a closed summary on successful publication. Text mode emits a fixed status and next step. Child streams, raw stack traces and filenames are never forwarded. Node's startup module-format warning is suppressed in the direct invocation shown above. Help is a separate text-only command.

| Exit | Status | Filesystem outcome |
| --- | --- | --- |
| 0 | `complete` | Four validated files; may have changed or identical observed counts, not a security verdict. |
| 2 | `partial` | Four validated files with one or both scans partial; no claim of complete coverage. |
| 3 | `invalid-input`, `output-exists` | Invalid arguments, paths, overlaps or existing output refused; no pre-existing destination replaced. |
| 4 | `toolchain-unavailable` | Required installed tool or explicit Python executable unavailable; no scan/visible result. |
| 5 | `pipeline-failed`, `publication-failed` | Bounded child failure, contradictory/malformed receipt, validation, build, cleanup or publication problem; retry only with a fresh destination. On publication failure, owned partial output removed where safe. Cleanup failure after publication is still a non-success; inspect the destination. |
| 130 | `interrupted` | Stop requested; no publication before successful validation. Inspect destination before retry. |

## Privacy, boundaries and recovery

Source inputs must be distinct, non-overlapping explicit directories, not the scanner checkout or ancestor. Outputs cannot be inside inputs or the scanner tree. Existing destinations, linked/aliased roots and unsafe output ancestry are refused. There is no recursive source copying. Scanner file-selection, size, depth and nested link rules remain authoritative. Work under a trusted local parent; this is not a defense against an adversarial filesystem racing the process. Linux path checks and actual Unicode/spaced path controls are covered; Windows cases must be independently tested on Windows.

Both scans share the existing static TLS/project and Python syntax options; no runtime probes or sample dependency hooks. Child stdout is capped at 8 MiB per command, diagnostics bounded at 64 KiB, each ordinary phase timed out after 180 seconds. Raw intermediate reports are private staged files and removed before publication; ordinary failure removes owned staging. A publication reservation creates the output directory exclusively and links only validated files, manifest last; no full-directory atomic visibility guarantee. Hard links must be supported by the local destination filesystem. Interruption kills the owned process group on POSIX where supported and waits briefly; Windows child-tree cancellation is best effort. Crash, power loss or hostile local races can leave private staging residue; secure memory erasure is not claimed. Never manually delete another attempt's output. Remove only your known verified output directory to roll back delivered files; revert the incremental patch to remove the workflow.

## Development controls

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-review-pair-cli.ts
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-review-pair-fs.ts
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json /tmp/fresh-reviewpair-gates.json
```

The orchestration test doubles explicitly replace scanner/comparator output, while executing real viewer construction, closed contract parsing and artifact verification. They are not installed CLI or browser coverage. Installed, real browser, cross-platform and independent human verification are separately tracked; missing tools remain explicit skips rather than promoted passes.
