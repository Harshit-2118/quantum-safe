# Application TLS configuration inventory

Opt in to bounded, static analysis with the existing local scanner:

```sh
npm run scan -- ./app --source-tls --python-syntax python3
npm run scan -- ./app --source-tls --python-syntax python3 --format json
npm run scan -- ./app --source-tls --python-syntax python3 --format json --redact
```

Use an installed, trusted Python executable. Python code is parsed, never executed.
Without `--python-syntax`, an in-scope Python input is reported as not analyzed
(partial coverage); inspect reasons even when no rows are emitted. A CLI exit of
2 can mean a **valid, incomplete report**, not just failure before a report.
The browser option inspects eligible JS/TS uploads one file at a time, not
pasted text, Python, cross-file packages, or browser fetch. Browser static TLS
coverage is separate from general scan coverage and the detected-pattern score.
CLI and web report the actual mode, not an assertion of equivalent reach.

Rows identify the consumer, its role, a report-local input number and source
coordinates, and closed setting/value codes. A high-confidence row confirms a
bounded source binding, not execution. Conditional rows may represent a branch
or unresolved input. Context or Agent construction is not a connection. A default
or omitted value is not a statement about the effective runtime policy.
Trust-chain and endpoint-name checks are separate. Syntactic server hostname
presence does not show that a name was validated. A custom CA or hostname
callback calls for an ownership and implementation review, not a bypass finding.
A contradiction may make the configuration invalid; it does not show acceptance.

### Local helper observations

When analysis can trace a recognized provider through an explicit local helper
call, a row can also carry an `invocation` coordinate. The row's primary
coordinate still points to the provider call; the invocation points to the
outermost supported call in the same input. It is not an execution trace.
For example, two calls to a same-file helper that passes a verification
parameter to a recognized HTTP client may produce separate configured rows,
one per caller. A fresh returned options object passed directly to a provider
can instead refine the direct provider row. No function names, argument values
or source excerpts enter this metadata. The optional field is additive: older
reports still validate; readers of new wrapper rows need the updated contract.

Equivalent rows at the same provider and invocation coordinates collapse.
Distinct caller coordinates remain separate; they do not share policy
evidence. An unresolvable setting stays unknown. An incompatible duplicate
that cannot be reconciled at the same coordinate is omitted and the affected
analysis scope is partial. A declaration is not proof its body ran. Limits on
local calls, alternatives and output can also mark coverage partial.

Wrapper support is deliberately limited to modeled same-file bindings and
call shapes. Do not infer semantic coverage for decorated or arbitrary
callbacks, dynamic imports, getters, proxies, shared mutable defaults,
cross-file wrappers, or unsupported recursion. The opt-in and report/privacy
rules are unchanged; restricted export still returns counts, not coordinates.

The supported subset covers common Python SSL contexts, direct requests and
selected Session/HTTPX/urllib clients, and selected Node TLS/HTTPS APIs with
proven bindings. Runtime wrappers, custom pools and adapters, dynamic imports or
options, complex control flow and unrecognized receiver escapes may be
unmodeled. A blank result is not evidence of no TLS. Follow up on the intended
runtime's configuration and independently verify negotiation, trust chain and
endpoint identity through an authorized process. Source rows cannot establish
provider capability, a certificate signature, hybrid negotiation, deployment,
migration verification, or readiness. They never generate migration actions or
join endpoint probes by hostname. The original explicit probe interface remains
separate; static mode refuses simultaneous probes and runtime evidence collection.

## Disclosure and lookup

Static inventory deliberately restricts the whole input scope. Filename
ordinals are local to the report. Closed metadata can retain API families and
explicit settings; no excerpts, CA contents, URL components, environment values,
or raw source/path fingerprints are added by the static TLS section. Restricted
JSON further reduces TLS rows to scope, boundaries and counts. Counts and
coordinates can correlate reports, so this export is not anonymous. CLI reviews
or actions in metadata-only scope remain history only. Ordinary source-bound
review behavior is unchanged outside a protected scope.

For a protected **finding ID** in a normal local inventory (not a static TLS
configuration row), rerun in the same project with the same options and
analyzer, for example:

```sh
npm run scan -- ./app --python-syntax python3 --lookup-private-site qs1-<64-hex-digits>
```

Supply the exact ID, not a file ordinal. This standalone local command writes
one escaped relative filename and coordinates to the terminal, not a file or
report. It refuses redirects, known CI, incompatible report/runtime options,
incomplete scans and absent or ambiguous IDs. It is a current locator, not
proof of historical source. Only use a trusted terminal: screen captures,
terminal recorders, PTY wrappers and other viewers can still capture the
intentional disclosure. Static TLS rows deliberately add no filename-derived
IDs or private mapping.

## Checks with the existing installed stack

```sh
python3 -I -S -B scripts/test-python-tls-flow.py
npm run test:tls-source
python3 -I -S -B scripts/test-python-tls-wrappers.py
python3 -I -S -B scripts/test-python-tls-wrapper-challenge.py src/lib/python-tls-flow.py candidate
npm run test:tls-wrappers
npm run test:aes:pipeline
npm run schemas:check
python3 -I -S -B scripts/benchmark-source-tls.py --files 6 --pairs 4
python3 -I -S -B scripts/benchmark-tls-wrappers.py --baseline-root /path/to/reconstructed-baseline
npx --no-install tsx scripts/test-aes-pipeline-cli.ts --case=D07
```

The independent smoke, `npm run test:tls-source:focused`, exercises the
static report boundary and terminal guard without launching Next or scanning JS.
The AES gate uses the same 20 inert cases in parser, CLI and actual web handler
checks. Never execute fixture source.

## One local project across files

Enable project analysis explicitly. Plain scans and `--source-tls` without
`--source-tls-project` retain their previous behavior.

```sh
npm run scan -- ./app --source-tls --source-tls-project --python-syntax python3 --format json
```

Scan **one deliberately selected project root**. The analyzer resolves only
already-admitted source paths inside it. It never asks the filesystem or an
installed package for imports and never executes application code. Browser
uploads have no trusted shared root, so they retain single-file analysis.

A row's `input:line:column` identifies the provider operation. The invocation
coordinate identifies an explicit outer call. An optional invocation `input`
names a **different** admitted file in the same language; without it the
invocation remains same-file. Different callers stay separate; settings with
conflicting supported alternatives can become unknown. There is no path or
source-name evidence, derived private identifier or persisted project cache.
Absolute and escaping references are refused. Ambiguous extensions, index
competition and duplicate normalized aliases do not resolve. A JavaScript
specifier's same-stem emitted-extension fallback is used only when unique and
without a competing exact file. Python supports a bounded local-module subset
and does not infer a package installation from directory contents.

### Two-minute inert example

Save these three text snippets plus an empty `demo/__init__.py`. **Scan the
files; do not run them.** All data are placeholders, not credentials, and no
TLS endpoint is contacted.

`demo/net.py`
```python
import requests as client
def send(flag=True):
    return client.get("https://example.invalid", verify=flag)
```

`demo/app.py`
```python
from .net import send
send(False)
send(True)
```

`demo/unresolved.py`
```python
from .not_present import send
send(False)
```

Invoke the command above from a project containing only the example, with
`./app` replaced by the directory that **contains** `demo`. Expect a valid
incomplete report (CLI exit 2), `local-missing`, and two caller-specific
settings on the same provider operation: `trust-chain=disabled` and
`trust-chain=enabled`. In text output the coordinates look like
`file-0003:3:12 … via local call at file-0002:2:1`. They are current report
ordinals, not stable identities. Leave out the unresolved example to see the
complete subset.

To locate a cross-file observation privately, rerun a **complete** scan of
the same unchanged project and flags on a trusted local terminal, with a
numeric provider/caller pair copied from that scan, for example
`--lookup-tls-pair 3:3:12@2:2:1`. Drop the `file-` prefix and padding.
This standalone option prints one currently matched pair of escaped relative
paths. It refuses redirection, CI, incomplete scans, unmatched or ambiguous
pairs, and simultaneous output/review/template options. It writes no file and
creates no reusable mapping. Do not reuse a pair after changes or combine
results from different projects. A recorder or screen viewer can still see
the intentional local disclosure. The separate finding-ID lookup is unchanged.

| Boundary | What the report means |
| --- | --- |
| Path and graph limits | Bounded admitted sources, edges/resolutions, depth, callers and rows. Exhaustion or missing, cycling, unsupported or ambiguous local resolution can make this language partial without erasing unrelated valid rows. |
| Dynamic and external effects | Dynamic imports, wildcard bindings, receiver dispatch, escaped or mutated state, decorators and runtime behavior are not resolved without strong evidence. Missing evidence is not a safe default. |
| Deployment and claims | Static source configuration does not establish execution, certificate or hostname validation, negotiation, a verified migration, or post-quantum readiness. |
| Version and rollback | The project graph and caller input are additive to `tls-source-1`. Current validators accept prior reports; older strict validators need the updated schema to read new rows. Disable the project flag to emit the previous cross-file-free shape. Keep the current validator if archived project reports must still be readable. Restricted exports retain aggregate observation counts only. |

Checks with the project's existing installed toolchain:
```sh
python3 -I -S -B scripts/test-python-project-tls.py
python3 -I -S -B scripts/test-project-tls-hostile-python.py src/lib/python-tls-flow.py
# Blinded envelope/caller challenge (includes documented raw oversize probe):
python3 -I -S -B scripts/test-project-tls-blind-python.py src/lib/python-tls-flow.py candidate
npm run test:tls-project
python3 -I -S -B scripts/benchmark-project-tls.py --baseline-root /path/to/reconstructed-baseline
# Optional real Linux terminal check, separate from CI:
python3 -I -S -B scripts/test-project-tls-terminal.py
```
