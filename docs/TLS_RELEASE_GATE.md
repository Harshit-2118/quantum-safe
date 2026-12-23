# TLS release candidate: offline developer gate

This is a local candidate, not a release or a deployment recommendation.
The scanner reads source and reports static configuration. It does not import
scanned modules, run their hooks, contact endpoints, perform TLS negotiation,
or verify host identity, deployment or post-quantum protection.

## Two-minute offline walkthrough

From a disposable scanner development checkout with its normal dependencies
already installed, use a POSIX shell. Use the same fixture contents and flags
in PowerShell if needed. A Python executable name or path must not contain
extra command-line arguments.

```sh
demo=$(mktemp -d)
mkdir -p "$demo/input/app"
: > "$demo/input/app/__init__.py"
cat > "$demo/input/app/client.py" <<'PY'
import requests
def fetch(check=True):
    return requests.get("https://example.invalid/", verify=check)
PY
cat > "$demo/input/app/main.py" <<'PY'
from .client import fetch
fetch(True)
fetch(False)
PY
npm run --silent scan -- "$demo/input" --source-tls --source-tls-project --python-syntax python3 --format json > "$demo/first.json"
npm run --silent scan -- "$demo/input" --source-tls --source-tls-project --python-syntax python3 --format json --redact > "$demo/restricted.json"
```

For this exact input, the provider at input 2, line 3, column 12 has separate
caller rows at input 3, lines 2 and 3. Their `trust-chain` values are
`enabled` and `disabled`. There is also a lexical provider row without that
caller-specific proof. The restricted report only reports aggregates; an
excerpt from its static TLS section is:

```json
{
  "evidenceKind": "static-configuration",
  "scope": "local-project",
  "counts": {
    "observations": 3,
    "explicitReview": 1,
    "unknownOrConditional": 1
  }
}
```

To find the disabled call on your own machine, replay this exact **complete**
scan in a trusted interactive terminal:

```sh
npm run --silent scan -- "$demo/input" --source-tls --source-tls-project --python-syntax python3 --lookup-tls-pair '2:3:12@3:3:1'
```

The pair locator prints the current provider and caller positions, not source
values or a stored mapping. It refuses redirected streams, CI, incomplete
scans and ambiguous or missing pairs. Do not reuse ordinals after input order
or membership changes, and don't use a terminal recorder or shared screen
when disclosing paths. A report match is not review authority, and a static
setting is not proof of runtime behavior.

For a fictional follow-up, change the explicit disablement and preserve an
unknown policy supplied by the caller. Add an unresolved dependency to make the
coverage limit visible:

```sh
cat > "$demo/input/app/main.py" <<'PY'
from .client import fetch
fetch(True)
fetch(True)
fetch(check_at_runtime)
PY
cat > "$demo/input/app/missing.py" <<'PY'
from .absent import fetch
fetch(False)
PY
status=0
npm run --silent scan -- "$demo/input" --source-tls --source-tls-project --python-syntax python3 --format json > "$demo/second.json" || status=$?
printf 'second scan exit: %s\n' "$status"
```

Expect exit 2 **with valid JSON**: the two explicit calls now show
`enabled`, the runtime-selected call remains `unknown`, and the Python
project graph reports `local-missing`. Next, inspect where the application
gets `check_at_runtime` and decide whether the missing import should be
included in the admitted root. No scanner output proves the new configuration
has ever been used. If exit 2 has no JSON report, do not interpret it as an
empty result; check for a rejected invocation, missing dependencies, or a
failed validation.

## Supported routes and limits

| Input | Static TLS scope | Explicit limits |
| --- | --- | --- |
| Python with `--python-syntax <executable>` and `--source-tls` | Bounded supported ssl, requests, HTTPX and urllib forms | Missing parser, opaque calls or uncertain context remain unconfirmed. Python package ancestors require a known admitted initializer for definitive cross-file resolution. |
| Node JS/TS with local TypeScript and `--source-tls` | Bounded Node TLS and HTTPS consumers and local settings | Type-only imports, shadowed authority, escaped values and uncertain custom checking do not establish runtime behavior. |
| CLI with additional `--source-tls-project` | Admitted virtual project files and supported local bindings; caller/provider attribution is closed metadata | No installed dependency resolution; incomplete candidate sets can force direct-only analysis. Check the language reasons and graph before treating paths as relevant. |
| Browser JS/TS uploads with static TLS enabled | Single-file static syntax, when the local parser is available | Uploads do not establish a shared root. Identical filenames do not join files. Pasted text stays regex-only; the browser does not analyze Python TLS. |
| Default scan without static TLS opt-in | Existing inventory only | No project TLS graph, runtime test, action approval, or readiness grade inferred from these features. |

The [coverage glossary and admission caps](TLS_PROJECT_RELIABILITY.md#coverage-glossary)
are the definitions for discovered, unsupported, eligible, admitted, parsed and
analyzed. In particular, analyzed is a confirmed count within the admitted
scope, not evidence that the whole project was inspected. A malformed scan
envelope and a valid partial report are different outcomes.

## Local verification and troubleshooting

Use Python 3.11 or later for the release gate and the locally installed scanner
toolchain (Node 24 is used in the repository's Windows workflow). Verify the
chosen Python with `--version`; on Windows, use the actual executable path
for `--python-syntax` if `python` points elsewhere. No packages are needed
on the *scanned* project. Run only scanner-owned tools:

```sh
python3 -I -S -B scripts/run-release-gates.py
python3 -I -S -B scripts/test-tls-v1-conformance.py
node node_modules/tsx/dist/cli.mjs scripts/test-project-tls-browser.ts
```

On a fully installed development stack, also use the launcher's
`--require-installed-stack --scoped-build` in a disposable scanner checkout
to check the real TypeScript binder, Ajv, Next handler, lint, typecheck and
Webpack build. Its execution record option, `--json <new-file>`, is
explicit and should target a path outside the scanned fixture roots. A
native Next handler test is not an interactive browser render. A validator or
parser stand-in verifies only the surrounding boundary and does not clear the
installed-stack gate. Interactive private pair checks use a real Linux PTY
via `python3 -I -S -B scripts/test-project-tls-terminal.py` and are separate
from Windows transport checks.

## Decision record and draft release notes

- **RWT11:** the historical development oracle expected a partial response
  for a mixed list with a non-string source. The selected v1 protocol rejects
  the entire invalid envelope without emitting rows or reflecting any source
  value. A valid string containing malformed Python syntax is a different
  case and can retain unrelated evidence in a partial response. The versioned
  conformance gate checks both and keeps the historical disagreement visible;
  it does not filter a generic class of failures. Historical PJC11 and PJC27
  remain separate from current scoped and transport checks.
- **Transport:** production invokes the scanner-owned worker with fixed
  arguments and bounded I/O. Portable failure fixtures are test-only. Reject
  malformed, missing, truncated, oversized or contradictory responses rather
  than manufacturing a clean scan. The old `--batch` entry point retains its
  historical response shape; use the explicit versioned route for project work.
- **Evidence ledger:** historical rows are reconciled separately from current
  scenario outcomes. Provider, setting, caller binding, expected outcome and
  the controlled change determine equivalence. Repeated transports, extra
  assertions, ambiguous groups and unavailable runtimes do not increase the
  verified unique count. The offline benchmark uses only original development
  fixtures. No reserved sources, frozen evaluation, population accuracy, or
  readiness percentages are represented.
- **Draft changes:** added release conformance and recovery checks; tightened
  CommonJS authority controls; added a reproducible combined development
  gate and independent browser transport/privacy controls. Static TLS, reviews,
  migration actions and readiness remain separate. This does not change public
  release metadata or certify a Windows or installed-stack run that was skipped.

Older valid reports remain readable; readers predating the optional graph and
admission fields may reject those opt-in reports. To roll back graph behavior,
omit `--source-tls-project` while keeping single-file static TLS opt-in. To
roll back this candidate, reverse its delta against the stated clean reviewed
baseline. Do not rewrite saved reviews or old evidence; metadata-only matches
remain non-authoritative. Publication and independent human review are pending.
