# Coverage development and release replay

Use a disposable LF checkout of the pinned scanner commit. Apply the supplied
`evidence-base.patch` once with `git apply --check --whitespace=error` then
`git apply --whitespace=error`; verify the 159 baseline target hashes. Apply
`coverage.delta.patch` normally with the same two commands. Do not stack older
sprint patches. Do not scan this checkout, fixtures, reports, or private data.

Use Python 3.11 or newer. The full consumer lane requires locally installed
Node, TypeScript, tsx, Ajv and Next; additionally ESLint, tsc and Next webpack
are required for the full build check. Never populate these from an inspected
project. Run offline from the disposable scanner root (paths are examples):

```sh
python -I -S -B scripts/run-release-gates.py --fast
python -I -S -B scripts/run-development-evidence.py --output-dir ../coverage-replay --baseline-patch ../input/evidence-base.patch --baseline-manifest ../input/evidence-base.json --delta-patch ../delivery/coverage.delta.patch --delivery-manifest ../delivery/manifest.json
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ../installed-gate.json
python -I -S -B scripts/coverage-crosswalk.py ../input ../historical-and-current.csv --current ../coverage-replay/results.json --delta ../delivery/coverage.delta.patch
```

Use fresh paths every time. Every lane is measured on an explicit scanner-owned
scope file list. No dependency trees are included. Hashes bind exact LF bytes,
selected commands, cohort, reported runtime versions and outputs; they do not
sign provenance or attest the installer. Paths, runtime facts and status
remain separate from public reports. Without artifact flags the launcher uses
the scoped content hash, not a caller-supplied label. It exits 1 for unusable
evidence or failures, 2 for a required unavailable cohort (with any available
results still written), and 0 only when required lanes produce usable results
with no failures. The two overlapping Python namespace disputes never count.
The independent challenge and overlapped regressions are separate denominators.

| Capability | Supported evidence | Not established |
| --- | --- | --- |
| Python static configurations | Selected JWT options, password/KDF parameters, AES and binding context | Runtime policy, dynamic option resolution, cipher correctness |
| Node KDF | Literal named scrypt witness in development; effective options remain unknown across unresolved alias conflicts | Runtime acceptance, security strength, readiness change |
| Mixed exports | Scoped CLI inventory and restricted checks, real Next/reader for designated cases when installed | Deployment, successful migration, complete coverage of every file |
| TLS source | Static caller and scope controls only | Actual negotiated protocols, deployed certificates, PQ readiness |

## Synthetic two-minute demo (when the installed consumer stack is present)

In a fresh external project, save two inert snippets for inspection only:

```python
import jwt
jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": False})
```

```typescript
import { scryptSync } from "node:crypto";
scryptSync(password, salt, 32, { N: 16384 });
```

1. Scan the directory with `node node_modules/tsx/dist/cli.mjs scripts/cli.ts ../demo --format json --python-syntax python`. Save separately; use `--redact` for a shareable report. Inspect the explicit claim setting and the scrypt configuration separately. A measured Python-only example in the authored cohort is a static PBKDF2 derived length of 32 bytes; this is not runtime validation.
2. Decide to remove the explicit false expiration option, change the snippet to `options={}`, and rescan. Absence is not a claim that the installed API verifies expiration. Do not run either file. Do not interpret the inventory as a completed action.
3. With installed dependencies, reproduce cold scan timings using `python -I -S -B scripts/benchmark-coverage-cli.py --baseline-root ../baseline`. Keep compatibility-adapter timing separate from the installed gate.

## Decisions and release troubleshooting

- EVD-N06 historical truth conflated explicit source syntax with effective options. Keep original history and count only versioned replacement COV-K01; see [KDF semantics](KDF_SOURCE_AND_EFFECTIVE.md).
- Treat RWT11 as the exact historical process exit 1 only, and keep PJC11/PJC27 separate from v1 conformance. Do not waive any new mismatch.
- A mixed analyzer projection is not a whole consumer result. Wrong consumer scope, missing transport and real partial data have different statuses.
- **Compatibility:** No public report schema or readiness change. Older public reports are consumed as before. Coverage receipts are development-only and are not interchangeable with the earlier launcher or evaluator matching version.
- **Rollback:** In the disposable candidate tree, reverse only this delta (`git apply --reverse --check --whitespace=error` then `git apply --reverse --whitespace=error`). Verify the 159 baseline target hashes again. Keep old reports as historical, not current proof.
