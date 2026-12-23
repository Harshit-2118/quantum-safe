# QuantumSafe implementation sprint

The scanner reports static source evidence. It does not execute projects, verify
a deployed endpoint, approve work or prove that cryptography is secure.

| Feature | Supported in this scope | Not inferred |
| --- | --- | --- |
| PyJWT settings | Bounded explicit positional and keyword binding, string-key dictionary expansions and locally controlled options at each call | Runtime defaults, token validity, provider version, claim verification from absence |
| Python state | Straight-line lexical declarations and writes to a uniquely held local mapping, shallow copy semantics, supported reads | Mutation through opaque aliases, re-entrancy, async state, arbitrary helper semantics |
| Saved reports | Local comparison of validated inventory 1.13 or same-format restricted 1.0 inputs | A migrated, fixed or approved finding, a deployment change or reassignment of review records |
| Evidence | Measured development cases paired on a pinned baseline and exact candidate bytes | A population accuracy estimate or external human validation |

A supported PyJWT binding observes **explicit syntax**, not the result of a
library call. Duplicate call keywords and positional collisions stay unknown;
duplicate keys in a *literal dictionary* have last-write semantics. A known
inline dictionary can be expanded, but an unresolved outer expansion may
collide with any keyword. Local supported reads preserve the dictionary under
the scanner's source model, not as a blanket guarantee about all provider
versions. Opaque escape, dynamic mutation, closure and unsupported control
flow may discard precision. Bounds include 64 mapping properties, depth six,
an overall local work budget and explicit partial status when exhausted.

## Run local verification

Use a disposable LF tree reconstructed from the pinned public commit plus the
exact supplied `coverage-base.patch` once. Use `git apply --check --whitespace=error`
then `git apply --whitespace=error` for each patch. Verify all 180 baseline target
hashes before applying the implementation delta. Use installed dependencies
only, never those of a scanned project.

```sh
python -I -S -B scripts/run-release-gates.py --fast
python -I -S -B scripts/run-development-evidence.py --output-dir ../registry --baseline-patch ../input/coverage-base.patch --baseline-manifest ../input/coverage-base.json --delta-patch ../result/implementation.delta.patch --delivery-manifest ../result/manifest.json
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ../strict.json
python -I -S -B scripts/test-implementation-mini-apps.py --baseline ../baseline --candidate . --output ../mini-apps.json
python -I -S -B scripts/run-implementation-challenge.py ../baseline . ../jwt-challenge.json
```

Use a fresh path outside scanned trees. The gate uses scoped byte identity
internally; artifact mode binds both actual patches and target hashes. Gates
return 1 for current failure or unusable evidence, 2 if a required runtime is
unavailable, otherwise 0. The historical RWT11 exit 1 is separate from current
checks. The exact legacy Node EVD-N06 outcome may explain its child's exit 1
only when the other 11 registered cases and all 14 auxiliary controls pass.
A new retirement discrepancy or any other failure remains current. PJC11 and
PJC27 are separate historical limitations. Do not substitute a module
resolution or validation adapter for native installed checks.

## Two-minute local demo

From the reconstructed scanner with Node/tsx/Ajv already installed, run:

```sh
python -I -S -B scripts/demo-implementation.py --output-dir ../demo-output
```

The harness writes a short inert two-language project to a temporary directory.
It scans a JWT claim setting, AES use and a Node scrypt call whose unknown
spread prevents a definitive cost. It flips the explicit JWT expiration option,
rescans, adds a syntactically unmodeled Python file and scans again. It will not
execute imports, provider calls or a package hook. The scratch project is
removed on exit. Expect `before.json`, `after.json`, `partial.json`,
`comparison.json`, `partial-comparison.json`, and a separate sanitized ordinary
`site-comparison.json` outside the tree. Scan exits are 0, 0, 2; successful
comparison exits are 0. The partial comparison stays aggregate and marks `partial-after` and `coverage-lost`;
`noLongerObserved` remains zero. The ordinary, secret-free PyJWT contrast demonstrates changed evidence.
Restricted inputs lack safe site identity
even when their reported counts are stable. A reviewer uses preserved ordinary
local reports for declared exact-coordinate evidence, never re-identifies a
restricted result.

```sh
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts ../before.json ../after.json --text
```

**Glossary:** *Persisted* means matching observed evidence at an exact supported
site; *changed evidence* is a change in closed static facts; *no longer observed*
means a comparable source scope had no current observation there, not fixed.
*Unmatched* includes unknown coverage, uncertain movement and ambiguous
duplicates. Sources with no comparable identity are *aggregate* only. No
comparison grants readiness credit or transfers a prior decision.

## Replay timing and rollback

Use `python -I -S -B scripts/benchmark-implementation-jwt.py --baseline-root ../baseline`
for native CPython timings (scanner-owned parser/AST only). It measures
8/64/128/160-file synthetic inputs with 12 calls per dense file, independently
from report comparison. `scripts/benchmark-releasegates.py` measures the
separate Python TLS worker at its 128-file budget boundary. Compare timings
only with the same runtime, settings and machine. The full release ledger
makes comparator, web, installed dependencies and platform skips explicit.

Uninstall by reversing only `implementation.delta.patch` in a disposable tree
with `git apply --reverse --check --whitespace=error` before actually reversing.
Verify the 180 baseline hashes. No normal scan defaults or existing report
versions changed. A comparison output has its own version 1.0.

**Changelog draft:** Bounded PyJWT explicit state; precise legacy runner
accounting; local report comparison and private-safe evidence; reproducible
paired cases, mini-apps and a short offline demo. Independent human review
remains pending.
