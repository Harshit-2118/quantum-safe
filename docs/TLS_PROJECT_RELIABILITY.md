# Project TLS source reliability

This is opt-in local static configuration inventory. It does not run scanned
programs, resolve an installed dependency graph, negotiate TLS, infer deployed
protection or change a score, approval or migration decision. Browser uploads
remain independent single inputs, with no project root or admission ledger.

For a complete before/after walkthrough with a redacted excerpt, private pair
lookup and release-gate commands, see [TLS release candidate](TLS_RELEASE_GATE.md).

## Two-minute demo (installed CLI, offline)

From a development checkout with its normal dependencies already present:

```sh
demo=$(mktemp -d)
mkdir "$demo/app"
: > "$demo/app/__init__.py"
cat > "$demo/app/client.py" <<'PY'
import requests
def get(check=True):
    return requests.get("https://example.invalid", verify=check)
PY
cat > "$demo/app/main.py" <<'PY'
from .client import get
get(True)
get(False)
PY
npm run scan -- "$demo" --source-tls --source-tls-project --python-syntax python3
```

The supported correlation shows two calls on lines 2 and 3 with
`trust-chain=enabled` and `trust-chain=disabled`, attributed to the provider’s
line 3. The displayed file ordinals only identify inputs in that report.
Add an unavailable dependency to see partial analysis:

```sh
printf 'from .absent import get\nget(False)\n' > "$demo/app/missing.py"
npm run scan -- "$demo" --source-tls --source-tls-project --python-syntax python3
```

Expect exit 2, valid incomplete output with `local-missing`, and retention of
the supported calls where the graph can still resolve them. Add the actual local
provider, or scope a new scan to a source root that includes the desired callers,
initializers and providers. Do not infer a runtime default from an unknown row.
The guarded terminal-only pair lookup remains an explicit, fresh, complete-scan
operation; redirects and CI cannot disclose paths. Neither scan writes reports
automatically.

## Coverage glossary

- **Discovered:** enumerated Python/JS/TS-looking entries within this walk, not
  an estimate of the repository. Unopened directories contribute no descendants.
- **Unsupported:** discovered entries outside the analyzer's input definition
  (e.g. declaration-only JS/TS). **Eligible** is discovered minus unsupported,
  including eligible files that could not be opened or exceeded a bound.
- **Admitted** is eligible files supplied to scoped TLS analysis; **skipped** is
  the rest, including when Python syntax is disabled.
- **Parsed** is a confirmed syntax check; **failed** is a diagnosed parser
  rejection. **Not parsed** is unavailable or unconfirmed, not proof of invalid
  input. **Analyzed** is the confirmed lower bound of parsed admitted inputs
  inspected by TLS analysis; **not analyzed** includes unconfirmed/limited
  inputs. In Python a per-file limitation can include dependency uncertainty
  even when direct evidence was independently retained. Counts are reconciled
  and do not imply all paths, calls or graph edges were checked.
- **Incomplete** marks a coverage loss or other scan failure. An empty walk
  has its historical exit 2; a successfully checked project can have zero TLS
  evidence. Baseline exits 0/1/2 otherwise keep their meanings. Counts and
  closed reasons survive restricted export, not graph membership or locations.

## Engineering decisions

- Project walks sort names by exact code-unit order. Streaming directory
  collection stops at 4,096 entries (never selects a filesystem-order prefix
  of an overflowing directory), depth 24 and 24 MiB actually read, in addition
  to the file limit. Lexical inventory retains at most 2,048 findings per file
  and 16,384 total and marks exhausted scope partial. Admission stops at 128 Python files, 512 KiB per file and
  4 MiB total; JS/TS uses 64 files, 180,000 UTF-16 units per file and 800,000
  total. An oversized file does not prevent unrelated later files from fitting.
  Python applies further graph caps (64 graph files, 384 edges, depth 8, plus
  token/context/row bounds) and may continue directly across still-admitted
  eligible sources. The opt-in Python general context is batched. No extra
  per-file subprocess is added by TLS analysis.
- The explicitly selected Python `--batch-v1` has a 24 MiB raw request cap and
  128 inputs. An invalid envelope (including a non-string source) is rejected
  as a whole with no fabricated file rows; source syntax or analysis limits
  among valid records can produce partial results. Counts and status are closed.
  Legacy `--batch` returns its historical array, including the ambiguous empty
  array for an oversized request; the CLI uses v1 for opt-in projects.
- Python v1 treats admitted virtual names as relative to one explicit scan
  root. A package ancestor needs its admitted `__init__.py`. Namespace paths,
  ambiguous module/package candidates and unavailable paths cannot establish
  definitive imported provenance. This is not an import emulator or a
  sys.path/install-root guess. Do not use scans of separate roots as one graph.
  A real POSIX filename containing a backslash cannot pose as a virtual directory.
- When the CLI knows the JS/TS admitted list is incomplete, it retains bounded
  single-file evidence but withholds cross-file attribution rather than letting a
  missing exact candidate silently select a fallback. Incomplete Python path
  metadata can also force a direct-only pass. Graph reasons are separate from
  accounting. TypeScript binder-dependent results require real installed tests.
- Protected output contains closed counts, reasons and opaque local references.
  Redacted and browser exports do not reveal local paths or private pair data.

## Reproduce and roll back

```sh
python3 -I -S -B scripts/test-python-tls-reliability.py
python3 -I -S -B scripts/test-reliability-dev.py src/lib/python-tls-flow.py --self-test --no-transport
python3 -I -S -B scripts/test-tls-worker-recovery.py src/lib/python-tls-flow.py
python3 -I -S -B scripts/benchmark-tls-reliability.py src/lib/python-tls-flow.py --flag=--batch-v1
```

Use the same worker benchmark with baseline worker and candidate worker under
`--flag=--batch` for a like-for-like legacy comparison. The optional Linux
`scripts/benchmark-tls-reliability-cli.py --baseline-root <clean-baseline>
--extended` runs identical project CLI flags at 18, 128 and 129 inputs and
reports cold elapsed times, child peak RSS and coverage. Separate runs are not
proof of a small speedup.

For CI with existing dependencies, run the focused Python commands above and
`npm run test:tls-reliability` plus `python3 -I -S -B scripts/test-tls-admission-cli.py`.
Mark an unavailable Python/TS/Next/Ajv runtime skipped rather than substituting
semantic success. Do not use broader evaluation jobs as a substitute. The
developer corpus is synthetic and separate from prior evaluation artifacts.
To roll back, omit `--source-tls-project` or reverse the incremental patch
against its declared baseline. Readers still accept reports without admission
metadata; old readers may reject the new optional section and should update
before exchanging project reports.
