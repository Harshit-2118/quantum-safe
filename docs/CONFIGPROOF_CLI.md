# Configuration proof (source inventory, v1)

This optional sidecar describes finite categories of JavaScript and TypeScript
configuration **syntax** at exact source positions. It does not expose
configuration values or establish actual enforcement, installation, caller
identity, runtime state, key material, migration credit, protection or risk.
Standard source inventory, precision/authority views, comparison and existing
schemas remain unchanged. The sidecar is not an additional legacy finding
and must not be summed into legacy inventory counts.

## Two-minute local example

Save this inert **text** as `example.js` in an otherwise empty local folder.
Do not execute the example.

```js
import { createHash } from "node:crypto";
createHash("sha256");
```

From the scanner checkout (with its existing dependencies available):

```sh
npm run source-inventory -- --root ./example --file example.js --config-proof
npm run source-inventory -- --root ./example --file example.js --config-proof --redact
```

The first command uses the existing ordinary offline entry point,
`node scripts/recovery-inventory.mjs`, with the new explicit flag. The local
report contains an exact algorithm-selector argument proof for the public
lexical module request. Its scope is `local-configuration-proof`. The
restricted report instead gives closed groups and counts. In either report,
`authenticatedAuthority` and `runtime` are `not-established`. A literal digest
selector is not proof that a cryptographic operation succeeded.

Use repeated `--file` to admit a fixed source set, and optionally
`--mode isolated|project`. Project mode follows only the analyzer's admitted,
bounded relationships; incomplete graphs and unsupported mechanisms remain
partial. Project mode is not an installation resolver. No recursive project
enumeration, target code execution, target imports, network, runtime Python
or package probing occurs. `--output NEWFILE` writes only to a new file using
exclusive creation. The exit codes are 0 (parsed), 2 (partial, unsupported,
unavailable, rejected or input/contract error); partial reports can still
contain valid unrelated facts.

## Contract and privacy

The closed Draft-07 output contract is
`schemas/configproof-v1.schema.json`; the CLI validates with real Ajv. The
optional input contract is `schemas/configproof-manifest-v1.schema.json`.
No legacy schema is modified.

| Field | Local | Restricted | Meaning |
|---|---|---|---|
| version, mode, scope | yes | yes | Versioned opt-in; incompatible with old view |
| runtime / authenticatedAuthority | fixed not-established | fixed not-established | No execution or authentication claim |
| enrollment | not-supplied / asserted-content-match | absent | Optional byte-copy assertion only |
| file id / sourceSha256 | opaque and exact digest | absent | Identity and byte check; digest is sensitive correlation metadata |
| language / status / reasons | finite per file | finite status counts | Coverage, not completed security checks |
| fact id | opaque | absent | Stable source-local syntax identity |
| start/end, anchorStart/anchorEnd, configStart/configEnd | numeric | absent | Half-open Unicode code point positions, BOM included |
| operation / operationKind / relation / category | finite | grouped | Configuration role rather than actual value |
| basis, completeness | finite | grouped | Evidence source and visible/default/uncertain syntax |
| count | implied by records | finite integer | Inventory groups, not risk counts |

Local report omission of source values is **not anonymization**: exact file
digests and positions permit correlation if the recipient already has the
same code. Use `--redact` for sharing aggregated groups; it removes exact site
identifiers, source hashes, enrollment, positions and file paths. Neither
mode includes source fragments, arbitrary keys, source paths, full values,
payloads, tokens, credentials or runtime metadata. A parser/input/contract
failure emits only the existing generic source-inventory error on stderr.

File IDs derive from canonical admitted relative path and exact UTF-8
source bytes; fact IDs derive from the file identity, exact site/selector/
configuration spans and closed semantics. IDs are stable under admission
order changes, but not under path or byte changes. They are not signed claims.
Coordinates are code-point offsets; consumers must explicitly convert UTF-8,
UTF-16, line and column positions, and must not proximity-match. Inline
configuration spans are within the operation span; a `forwarded` relation
may refer to earlier syntax in the same admitted source. Static object field
proof does not imply an effective value, successful validation or future
configuration state.

## Optional source-copy enrollment

For operators who already possess a trusted source snapshot, a canonical
compact JSON manifest (not an identity certificate) may accompany
`--config-proof --config-manifest MANIFEST`. Its exact fields are:

```json
{"version":1,"files":[{"path":"example.js","sha256":"<64 lowercase hexadecimal UTF-8 source digest>","claim":"source-copy"}]}
```

The placeholder must be replaced by the actual SHA-256 of the exact admitted
file bytes. Every admitted path must appear exactly once and match its
digest. Missing/extra members, duplicate rows, unknown/authentication
fields, stale digests, wrong relative paths and noncanonical JSON fail
closed. Even a valid manifest supplies no evidence of vendor identity,
package installation, effective settings or caller identity.

## Operational boundaries

- `--config-proof` is exclusive with `--precision`, `--authority`, `--graph`,
  `--authority-manifest`, runtime Python collection and legacy `--compare`.
- `--config-manifest` requires configuration proof.
- Legacy comparisons reject configuration-proof reports; no silent
  cross-version projection or security rating.
- Configuration proof supports JavaScript and TypeScript only. Other
  admitted languages report unsupported; declaration-only TS files do
  not produce operation evidence.
- File/byte/binding/AST/fact budgets and unresolved syntax are explicitly
  bounded; no promise of complete static evaluation.
- Windows path semantics have not been independently executed on Windows.
  The actual scanner path with spaces, Unicode, hash and percent characters
  is tested on the current native platform.
- The bundled parser/validator kit is partial. Actual TypeScript and Ajv
  are exercised where available; lack of the parser must produce explicit
  unavailable coverage rather than successful detection.

For reproduction, the scoped native suite is
`node scripts/test-configproof-cli.mjs /path/to/pristine-supplied-baseline`.
It uses inert synthetic inputs and an independent disposable directory.
To roll back, restore the one original CLI entry file from the supplied
baseline and remove the additive ConfigProof modules, schemas and tests
listed by the incremental manifest. Verify all restored source hashes.
