# Post-exposure HMAC source-family projection, v2

The first-look predictor projects the legacy finding rule label, SHA-256 or
SHA-512, even for a bound WebCrypto HMAC key generation. D067 therefore has a
family mismatch in the original projection; the original first-look outcome
and predictor are immutable. The actual scanner finding is already a distinct
static symmetric-key-generation operation, inventory-only, with explicit HMAC
algorithm evidence and authentication-purpose advice. This correction adds no
scanner operation, runtime proof, score or migration claim.

The separate v2 predictor uses a closed helper: exact native JavaScript
binding method, resolved-call context, legacy algorithm/rule agreement, known
family, exact callee/role, HMAC algorithm and call evidence; sign and verify
also need the tracked key-provenance trace. Only SHA-256/512 are admitted.
Other rows retain their legacy labels. The existing operation enum remains
unchanged. D069's setAuthTag is a legitimate distinct source operation and
must not be removed merely to satisfy a narrower frozen oracle.

Run the supplemental predictor independently from the original comparator:
```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/fieldproof-challenge/predict-node-v2.mjs "$PWD" "$(command -v python)" "$PWD/scripts/fieldproof-challenge/challenge-public-v3.json"
```
Output is version 2, projection post-exposure-webcrypto-hmac-family-v2; this
is a projection-only result, not the original all-language prediction score.
Keep raw original and supplemental projection results separate.
Native controls: test-fieldproof-hmac-projection.mjs (17/20 legacy, 20/20 v2)
and original native test-fieldproof-webcrypto.mjs (18/18 unchanged).
No public report/schema/redaction changes; no target source execution.
