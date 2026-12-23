# Explicit project roots for the PQ source inventory

This additive project mode explains static module bindings within a developer-selected
source directory. It does not execute analyzed code, establish installed provider
availability, resolve package managers, or measure runtime protection. Default
`scan` output stays the existing PQ inventory 1.0; legacy scanner reports, v1/v2
readers and ReviewPair's four-file format remain unchanged. No scores or approvals
are updated.

## Two-minute controlled walkthrough (inert source only)

Run from the verified scanner checkout. Use an OS-selected temporary directory,
not a real repository. Do not execute the source examples or install their imports.
Node 24 native stripping and an explicit trusted Python interpreter outside the
selected source root are enough for the Python example. The JS/TS lane also needs
the existing trusted TypeScript parser. No installation is attempted.

POSIX:

```sh
DEMO=$(mktemp -d)
mkdir -p "$DEMO/workspace/app/src/pkg"
: >"$DEMO/workspace/app/src/pkg/__init__.py"
cat >"$DEMO/workspace/app/src/pkg/helper.py" <<'PY'
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
def make():
    return MLKEM768PrivateKey.generate()
PY
cat >"$DEMO/workspace/app/main.py" <<'PY'
from pkg.helper import make
make()
PY
cat >"$DEMO/workspace/roots.json" <<'JSON'
{"version":1,"pythonRoots":["app/src"],"node":{"roots":["."],"aliases":{},"packages":{}}}
JSON
PYTHON=$(command -v python3)
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan "$DEMO/workspace" --python-syntax "$PYTHON" --format json --output "$DEMO/before.json"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts plan-project "$DEMO/workspace" --project-config roots.json --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan "$DEMO/workspace" --project-config roots.json --python-syntax "$PYTHON" --local --format json --output "$DEMO/after.json"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts explain-resolution "$DEMO/after.json" 0 --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts compare "$DEMO/before.json" "$DEMO/after.json" --format json
```

PowerShell (from the verified checkout):

```powershell
$demo = Join-Path ([System.IO.Path]::GetTempPath()) ("qs-root-" + [guid]::NewGuid())
$workspace = Join-Path $demo "workspace"
$pkg = Join-Path $workspace "app/src/pkg"
New-Item -ItemType Directory -Force $pkg
New-Item -ItemType File (Join-Path $pkg "__init__.py")
@'
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
def make():
    return MLKEM768PrivateKey.generate()
'@ | Set-Content (Join-Path $pkg "helper.py") -Encoding utf8
@'
from pkg.helper import make
make()
'@ | Set-Content (Join-Path $workspace "app/main.py") -Encoding utf8
[System.IO.File]::WriteAllText((Join-Path $workspace "roots.json"), '{"version":1,"pythonRoots":["app/src"],"node":{"roots":["."],"aliases":{},"packages":{}}}', [System.Text.UTF8Encoding]::new($false))
$python = (Get-Command python.exe).Source
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan $workspace --python-syntax $python --format json --output (Join-Path $demo "before.json")
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts plan-project $workspace --project-config roots.json --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts scan $workspace --project-config roots.json --python-syntax $python --local --format json --output (Join-Path $demo "after.json")
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts explain-resolution (Join-Path $demo "after.json") 0 --format json
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts compare (Join-Path $demo "before.json") (Join-Path $demo "after.json") --format json
```

The verified native Python example with the wrong root has no definite operation
and a partial receipt (exit 2); the explicit configuration recovers one
documented static key-generation operation (exit 0), one import, and three
admitted files. The dry plan selects one Python and one Node root, without
running analysis. The old-to-new comparison says `configComparison:"not-selected"`,
`comparable:false`, `siteContinuity:"not-established"` and
`remediationDirection:"unavailable"`.

The native reader assertions can be replayed with the checked-in integration
test (run using the absolute trusted Python executable):

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-pq-project-cli.ts "$PYTHON"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-pq-project-report.ts
```

Deliberate collision: create `other/src/pkg/__init__.py` and a new
`other/src/pkg/helper.py` with inert text `def make(): return unrelated()`,
then change `pythonRoots` to `["app/src","other/src"]`. Rescan to a new file;
the two logical candidates must not yield the previous definite call. The native
integration test verifies exit 2 and zero resolved operations. An omitted
`--python-syntax` gives a separate unavailable receipt and not a measured
zero. A physical root that does not exist gives partial project evidence. An
existing but empty root has a separately counted zero with-admitted units.

## Explicit configuration

The selected JSON file is relative to the scan root, never ambient. It is
limited to 32 KiB, strict UTF-8 and closed JSON with no duplicate keys. The
version-1 object has exactly `version`, `pythonRoots`, and `node`. Node
contains exactly `roots`, `aliases`, and `packages`.

- Python and Node selectors admit 1–16 distinct, nonoverlapping roots per
  language. A root `.` selects the scan root as a module root. Actual scans
  retain the scanner-approved source snapshot, not a second filesystem traversal
  from module roots.
- Relative slash-separated NFC paths only. No traversal, absolute paths,
  escaping symlinks, reserved or credential directories, duplicate case aliases,
  arbitrary hooks, shell commands, or package dependency resolution. Config and
  physically selected roots are checked without following symlinks. A physically
  absent root is reported separately from an existing empty root. Configured
  roots conflicting with explicit exclusions fail safely.
- Node supports explicit exact aliases and single-wildcard mappings with bounded
  targets under selected roots. Static package entries use a closed
  `{entry,kind}` object, where kind is `runtime`, `type-only`, `browser`,
  `development` or `ambiguous`. This is an explicitly declared local lookup
  hint, not executed package metadata or proof of runtime selection. No ambient
  tsconfig, package.json script, inheritance, plugin, environment search path,
  arbitrary export condition, remote registry or node_modules is inspected.
  Unsupported dynamic loaders and conflicted candidates remain unknown.
- Discovery and source admission retain existing bounded budgets. Project mode
  additionally rejects unsafe Unicode/path spellings and case conflicts at any
  admitted path prefix. Explicit excluded source files are counted as omitted
  without reading them. An opaque excluded directory, traversal bound or
  competing omitted path can obscure a provider candidate: affected-lane
  resolved facts are conservatively withheld. Other language observations
  remain isolated. `withheldResolved` counts those removed rows, not findings
  claimed to exist. Worker-internal supported/partial facts remain subject to
  worker limitations; no arbitrary raw error or module string is emitted.

## Commands and receipts

`scan --project-config <relative-json>` produces
`quantumsafe-pq-project-inventory` version `1.0`. The nested `inventory` is
the unchanged strict PQ inventory. The closed `project` summary has selected
roots, roots with and without admitted language units, alias/package counts,
source-unit denominator and incomplete flag. `coverage` adds per-language
physical missing roots, graph incompleteness and withheld resolved operations.
The existing receipt identifies parser status, file admission denominator and
actual observed records (null means unavailable). No source-derived hash is
present. A local report has a private digest of canonical selected configuration
and the nested local scope/ordinals; do not share local reports.

`plan-project` validates configuration without reading source, gives safe
selected counts, physical missing-root counts and `sourceAnalysis:"not-run"`.
`explain-resolution <project-report.json>` gives language-neutral controlled
limits and unresolved categories; add a zero-based local row only on a local
report. `worksheet` keeps all decisions pending. `compare` accepts project and
older PQ reports: old/old remains unchanged, mixed old/new is explicitly
not-selected, restricted project configuration identity is unknown. Comparable
means same local selection, same explicit config token, matching coverage and
no reported incompleteness; even that does not establish site continuity.
Missing coverage is not remediation. All reports have zero score credit and no
runtime evidence. No approvals are propagated.

The structural shape is `schemas/pq-project-inventory-1.0.schema.json` (uses
the existing `pq-inventory-1.0.schema.json` registered as
`urn:quantumsafe:pq-inventory:1.0`). The strict semantic reader
`src/lib/pq-project-report.ts` cross-validates summary totals, bounded reasons,
local disclosure and impossible graph/operation combinations. Schema alone
cannot establish arithmetic or semantic validity. The old reader does not
accept the new envelope; use the version-aware opt-in reader.

Exit 0 complete, 1 unusable/invalid, 2 valid partial/unavailable. JSON stdout
is a single bounded object; error messages omit paths and metadata.
Use absolute trusted tool paths, quote spaces and Unicode, select one source
root, and choose a fresh output file outside it. Publication uses a private
temporary stage and exclusive hard link; the tool cannot guarantee crash
cleanup or safety against a concurrent hostile filesystem. Only scan stable,
approved inputs. There is no process of reading or modifying private
review/evaluation/holdout paths.

## Offline viewer

```sh
node --disable-warning=ExperimentalWarning scripts/build-pq-inventory-viewer.mjs "$DEMO/project-view.html"
```

Open the generated local HTML and select `after.json`. The same validated
projection displays explicit project root counts and global coverage regardless
of filters. Importing a legacy inventory clearly shows configuration not
selected. Invalid or canceled imports clear the state, and overlapping reads
cannot replace newer state. A fixed-name restricted JSON download removes
local tokens, ordinals and coordinates before rendering/export. No source
paths, snippets, private metadata, browser storage, external assets or network
requests are included. The separate comparison-only viewer remains unchanged.
Static build/reader checks and actual installed browser checks are separate;
without Chromium no keyboard, download, 320px or 200%-zoom claim is made.

Cleanup: remove only your temporary demo directory and its generated files,
not the scanner checkout. Rollback: omit `--project-config` and use the old
report/commands; no source edits or external records need undoing.
