# XXL static PQ inventory extensions

The existing closed worker receipts and public schemas remain unchanged. Offline
provider authority is still the reviewed Node declaration mapping and the
pinned Python cryptography public declarations in `docs/pq-node-support.md` and
the worker header. No new third-party API is inferred.

The Node analyzer now accepts a bounded top-level TS string enum with unique
non-exported member names and literal initializers. Numeric/reverse maps,
ambient/merged/computed enums, whole-object escape, export lists, assignments,
increment/delete/destructuring, unknown member access and unsupported forms
do not create extra algorithm-specific facts. Literal ternaries preserve
authority for identical selections and emit unknown when two literal branches
differ. A direct or parenthesized eval invalidates local authority on every
mode, not only rooted projects.

KeyObject.export argument expressions are visited once in language order: this
finds nested bound operations and avoids retaining authority after a tracked
argument escapes. An unrelated export member with a tracked argument has the
same conservative invalidation as ordinary unknown calls. The already-selected
receiver's export operation is source evidence, not proof of returned key
encoding, secret exposure or runtime success.

The Python worker supports simultaneous flat arity-matched tuple assignment of
lexical names/constants. The RHS is captured before any target assignment,
preserving exact aliases through swaps. Function-returned tuples, calls in
the tuple, starred patterns, arbitrary iterables and mismatched arities remain
unknown rather than guessed. The literal tuple is not stored in the environment.

## Verification

From the scanner-owned tree with the supplied parser kit and trusted Python:

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/test-xxl-pqc.mjs "$(command -v python)"
```

One actual TS parser and one CPython batch (fresh Scanner instance for every
synthetic fixture) test 81 named task controls and additional independent
adversarial checks. Only exact documented operations carry operation-specific
source evidence. Some task controls demonstrate a bounded unknown, not support:
Python ML-KEM-512 and SLH provider APIs are unavailable in the pinned declaration
mapping; Node SLH signature operations are not verified offline. The scanner
does not infer application purpose from wrapper names (release/document/token/
CSR), real provider presence or version, prehash context values, hybrid
negotiation, runtime crypto execution, standard conformance, or deployed
protection. Experimental synthetic configurations remain experimental.
