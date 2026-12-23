# Opt-in PQ API source inventory (development contract 1.0)

This is a static source inventory, not an algorithm recommendation, security grade,
runtime or deployment measurement. Existing scans and version 1/2 report readers,
the comparison viewer, ReviewPair's four-file format, and saved approvals are unchanged.
The new command reads only explicitly selected local development directories. It does
not execute scanned files, import their packages, access network targets, or collect keys.

## Two-minute local journey

Use a disposable source directory you own, outside the scanner checkout. The examples
below are inert text: **do not run them** or install their imports. Node 24 with built-in
TypeScript stripping and the checked-in local resolver are sufficient for the report
reader and Python lane. The JS/TS source analyzer additionally requires the already
installed trusted TypeScript parser. No dependency install is attempted. Python 3
must be supplied as an explicit absolute executable path to a trusted interpreter outside
the inspected root; this tool cannot establish binary identity.

POSIX, from the reviewed scanner checkout:

```sh
mkdir -p /tmp/qs-pq-demo
printf '# TODO: ML-KEM-768 someday\n' >/tmp/qs-pq-demo/demo.py
PYTHON=$(command -v python3)
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan /tmp/qs-pq-demo --python-syntax "$PYTHON" --format json --output /tmp/qs-pq-mention.json
cat >/tmp/qs-pq-demo/demo.py <<'PY'
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
MLKEM768PrivateKey.generate()
PY
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan /tmp/qs-pq-demo --python-syntax "$PYTHON" --format json --local --output /tmp/qs-pq-bound.json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts worksheet /tmp/qs-pq-bound.json --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts explain /tmp/qs-pq-bound.json 0 --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts compare /tmp/qs-pq-mention.json /tmp/qs-pq-bound.json --format json
```

PowerShell equivalents (run from the reviewed scanner checkout; use a new temp name):

```powershell
$demo = Join-Path $env:TEMP "qs-pq-demo"
New-Item -ItemType Directory $demo
'# TODO: ML-KEM-768 someday' | Set-Content (Join-Path $demo 'demo.py') -Encoding utf8
$python = (Get-Command python.exe).Source
$mention = Join-Path $env:TEMP "qs-pq-mention.json"
$bound = Join-Path $env:TEMP "qs-pq-bound.json"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan $demo --python-syntax $python --format json --output $mention
@'
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
MLKEM768PrivateKey.generate()
'@ | Set-Content (Join-Path $demo 'demo.py') -Encoding utf8
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan $demo --python-syntax $python --format json --local --output $bound
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts worksheet $bound --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts explain $bound 0 --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts compare $mention $bound --format json
```

The first report has `textSignalFiles:1, observed:0, resolved:0`. The second
has a documented import and static call, `observed:2, resolved:1`, if the
expected worker capability is available. These are declaration-backed static
facts, not an assertion that the imported package exists in the target runtime.

For an ambiguous receiver, replace the second file contents with the following
inert text and rerun to a new output path:

```python
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
keyclass = MLKEM768PrivateKey if external_flag else unrelated_factory
keyclass.generate()
```

Do not interpret an unknown receiver as resolved. Omit `--python-syntax` to
see `status:"unavailable", observed:null` and exit 2; unlike a successful zero,
this did not measure the Python operation population. Add a JS/TS file to
encounter the separate parser receipt. The native Node binding is unavailable
when TypeScript cannot be resolved from the trusted scanner installation.
No readiness score increases in any of these steps.

## Commands and disclosure

- `scan <directory>`: defaults to restricted text; specify `--format json` for
  machine-readable inventory. `--local` allows only local root/selection tokens
  and per-language input ordinals, one-based source coordinates. The ordinal
  follows the sorted admitted traversal within that language; this is not a
  stable site ID and does not reveal filenames. Do not share local reports.
- `compare <before.json> <after.json>`: validates both reports and returns
  restricted population deltas, including equal totals with different categories.
  Same local root and selection tokens identify a local selection only; no sites
  are matched, no decisions carried and no score credit assigned. Changed/lower
  coverage remains visible and deltas are not evidence of remediation.
  Restricted reports cannot establish same-root identity. Older v1/v2 reports
  lack the required static facts; regenerate from approved inert sources.
- `worksheet <inventory.json>`: restricted grouped review questions, all
  decisions pending. No proposed source edits, automated migration or approval.
- `explain <local.json> <zero-based-row>`: local row-level closed facts, allowed
  next question, and ordinal/coordinates. Source purpose is unknown unless a
  future independent contract establishes it.
- Text output is concise, contains no source text and limits the category listing
  to 100 rows. JSON preserves the bounded population. `--output` writes a complete report via exclusive hard-link publication to a
  new file only, outside the scanned root (requires local filesystem hard-link support). Output format follows `--format`.
- Exit 0 complete bounded observation or no applicable files, 1 invalid/unusable
  (generic error, no untrusted details), 2 valid partial/unavailable. Runtime
  evidence is always not collected. Use `--no-color` if preferred; output is
  already plain. The CLI does not accept stdin or URLs. It rejects unknown
  switches or repeated single-valued options and never overwrites an existing file.

## Limits and semantics

Source traversal is bounded to 4,096 entries and depth 24. The default scanner's
credential, VCS, dependency and build exclusion names are reused, plus explicit
reserved/holdout/evaluation/private-review exclusion names. Whole scanner checkout
and ancestor roots are rejected; `--exclude`
accepts repeated relative names or paths. Symlinks and special files are not
followed. The scanner operates on explicitly approved, stable local development
directories; it is not a security sandbox for concurrent hostile mutations.
Python admission is at most 128 files, 512 KiB per file, 1,500,000 source bytes
total (JSON request independently capped at 2 MiB). JS/TS at most 64 files,
180,000 bytes each and 800,000 total. Unsupported source-file counts are visible;
configuration and dependency metadata are not promoted into API facts.
Workers have independent parser/graph/record limits. Python subprocess timeout
10 seconds, child output cap 4 MiB. Report input/output cap 4 MiB, combined row
multiplicity cap 8,192; local locations may exceed the byte cap and that operation
then fails safely rather than emitting a truncated inventory.

The closed shape is `schemas/pq-inventory-1.0.schema.json`. The independent
semantic reader in `src/lib/pq-inventory-report.ts` additionally rejects
duplicate keys, noncanonical/noninteger JSON number tokens (including rounded
fractions), unknown fields, unsafe totals, invalid provider/family/operation
combinations, ordering and multiplicity contradictions, invalid local ordinal
ranges and disclosure contradictions. Schema alone is not the semantic reader.
Missing parser observations are null; measured zero is 0. Record totals are
lower-bound observed counts, not an estimate of unseen occurrences.

Rows are sorted by language, provider, provenance, family, parameter, role,
state and reason. Same dimension at the same file ordinal/line/column collapses;
distinct locations remain distinct. Reference, configuration, resolved static
call, unknown call, ambiguity and unsupported evidence are independent states.
Weak text-file counts are separate; they do not enter the operation population.
The only resolved count credited here is a documented, static, exact operation;
experimental facts remain separately labeled. See provider support documents
for offline provenance and unavailable declarations. No name alone proves
standard conformance, validated implementation, actual invocation or negotiated
TLS. The contract carries no source data, arbitrary labels, private names,
source hashes, key-derived IDs or verified runtime claim.

## Separate offline viewer

```sh
node --disable-warning=ExperimentalWarning scripts/build-pq-inventory-viewer.mjs /tmp/qs-pq-viewer.html
```

Use a fresh output path outside the source tree (on Windows, e.g.
`$env:TEMP/qs-pq-viewer.html`). Open the resulting HTML offline and select a
PQ JSON report. The builder accepts only a fixed allowlist of checked-in trusted modules,
uses a deterministic script/style hash CSP, embeds no inventory or external
assets, and leaves the comparison-only viewer unchanged. The reader validates old and explicit project wrappers
and discards local scope, project tokens and coordinates before displaying closed categories.
The global coverage panel is always independent of family/evidence/provider
filters. Clear resets all state. Download creates a fixed-name restricted JSON inventory
validated by the same closed reader; no storage, clipboard or network features
are provided. Browser verification is a separate gate; successful build
and source assertions do not prove keyboard, narrow viewport or zoom behavior.

Cleanup: remove only your disposable demo directory and the explicitly generated
report/HTML paths. Output collisions are intentional failures; choose fresh names.
Rollback: stop using the opt-in files/command. Existing report schemas, default
scan invocation and ReviewPair outputs are not changed by this contract.

For additive explicit project roots, see [PQ project roots](pq-project-roots.md).
