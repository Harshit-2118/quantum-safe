# Scrypt: a visible property is not an effective cost

For `scryptSync(password, salt, 32, {...runtime, N: 16384})`, the final
explicit **named** own property is syntactically `N: 16384`. The scanner
cannot establish an effective cost: the earlier spread could also supply
`cost`. Node accepts either form but rejects the incompatible pair when
both are defined. The same distinction applies to `r`/`blockSize` and
`p`/`parallelization`. A trailing opaque spread can also replace the
same named property. No source observation proves that a getter ran safely,
that validation succeeded, that defaults were used, or how the resulting
bytes were used.

The old EVD-N06 oracle expected effective `parameters.N = 16384`; the
installed reviewer recorded its failure. The pre-existing
`scripts/test-kdf-spreads.ts` expected unknown, and remains untouched.
COV-K01 supersedes the old expectation for current measurement without
rewriting its outcome. It checks both an absent effective `parameters.N`
and a closed development-only AST witness for the final numeric property.
A known clean spread and a conflicting alias are separate controls.
A repeated explicit key can still be a valid source witness without
improving the scanner's conservative configuration resolution.

The witness is limited to finite integer literals with fixed scrypt
parameter names on a scanner-identified call, and does not persist in the
product, inventory JSON, redacted reports, review records, or schemas.
It adds no score effect. No product contract or report consumer changes.
The native CLI projection gate separately checks standard output, restricted
output and rejection of an injected witness field.

On a disposable development checkout with dependencies already installed:

```sh
node node_modules/tsx/dist/cli.mjs scripts/test-kdf-spreads.ts
node node_modules/tsx/dist/cli.mjs scripts/test-coverage-node.ts
node node_modules/tsx/dist/cli.mjs scripts/test-coverage-kdf-consumer.ts
```

Do not count the projection gate as another semantic scenario. Installed
TypeScript/tsx and real Ajv are required for its verification.
