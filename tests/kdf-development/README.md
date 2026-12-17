# Original development source for KDF propagation

These original MIT-licensed fixtures contain five API attempts: three Node and two
Python. They are parsed, never imported or executed by the tests. Constants and
arithmetic should produce PBKDF2 count 10000, output length 32, digest sha256 and
scrypt N=16384/r=8/p=5. Passing a listed policy configuration does not prove runtime
success, valid inputs or application security. Password-storage purpose remains
unknown. Fixtures are development material, not independent accuracy evidence.

`test:kdf` checks the extracted values and provenance. The separate pinned Node
workload in `tests/api-sources` continues to check existing real-source behavior.
No held-out source was used to create these files.

The scrypt fixtures also exercise private options-object/dictionary alias chains.
Python dictionaries now capture named constants (`N`, `LENGTH`) alongside arithmetic;
target code is never executed.


Verified with the CLI on 2026-12-16:

```powershell
node_modules/.bin/tsx.cmd scripts/cli.ts tests/kdf-development --python-syntax "C:/Program Files/Python311/python.exe" --format json
```

The scan emitted five KDF locations: Node PBKDF2/scrypt/HKDF and Python
PBKDF2/scrypt. Both scrypt alias chains resolved `N=16384, r=8, p=5` and
`outputBytes=32`. Both PBKDF2 sites resolved 10000 iterations, SHA-256 and 32
output bytes. HKDF resolved SHA-256 and 32 output bytes. Password-storage purpose
remained unknown at every site. No fixture code was executed.

Both scrypt fixtures now exercise resolved object spread / dictionary unpacking
before the final alias. Expected parameters and purpose status remain unchanged.

The scrypt fixtures now pass their aliased copies into a named helper. Source-only
caller statements exercise that path; tests parse them and never execute them.
Expected KDF counts and numeric parameters remain unchanged. Literal fixture salts
can now be traced through the callers; password-storage purpose remains unknown.

Both scrypt fixtures now obtain their mapping from a named factory with constant
arguments, then pass the result through an alias into a helper. Factory-return
provenance is asserted in regression tests. Counts and numeric expectations stay
unchanged; target code is never executed.

The December 17 providers.py fixture adds ten Python API calls, including two
KDF sites, to the original five KDF sites. Run npm run test:api for the
provider assertions. The fixture is parsed as source and needs no installed
crypto packages.
