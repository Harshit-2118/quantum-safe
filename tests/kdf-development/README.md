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
