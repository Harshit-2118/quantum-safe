# Advanced source-only key/managed cryptography inventory

The optional Python worker `scripts/xxl/key_inventory.py` accepts a strict
digest-bound batch of explicit Python source bytes. It never imports the
scanned SDK, executes expressions, reads referenced files or environment
variables, or contacts cloud services. A KMS client is bound only to an
explicit non-shadowed boto3 import and literal service selector, with closed
caller keyword shapes. Provider SDK version/availability, actual account,
region, endpoint ownership, authorization and effective deployment remain
unverified. A custom endpoint is conditional evidence. Exact SDK source
roles include GenerateDataKey, Encrypt, Decrypt, Sign, Verify, key provision,
enable/disable, rotation requests and policy, alias requests, public key
metadata and deletion scheduling/cancellation. Delete requests are not
destruction, cancellation is not restored state, and grant revocation is
not key revocation. No cloud resource identifier, token, credential, key
bytes, endpoint, account, region or value-derived identifier is exported.
A recognizable literal alias/multi-region reference shape is configured
evidence only, never identity equality or actual region verification.

Key origins are opaque admitted source coordinates. Closed local propagation
covers exact aliases, tuple destructuring, literal dictionary lookup, a
single direct local constructor field capture and a bounded simple
zero-argument factory. Opaque calls, mutations, ambiguous branches,
lexical shadowing, malformed arity, recursive factories and unsupported
forms withhold authority. A factory returned handle can be reanchored to
separate caller sites rather than merging distinct invocations. No runtime
identity or persistence is implied by a source key record. Environment,
file and synthetic literal markers, user arguments, imported/public
keys, generated and derived keys remain distinct. Symmetric construction
and consumers can use the exact generated data-key source site; a wrapped
ciphertext blob is not the generated plaintext key. Missing KeyId on
Decrypt produces no fabricated key reference. Purpose mismatch and unknown
algorithm remain explicit. Unknown external SDKs (including Azure/Google
without locally verified API contracts), broad cross-module/callback
lineage, runtime injection, provider version selection, actual policy
precedence, escrow and deployed lifecycle confirmation remain open.

The optional `java_keystore_inventory.py` launches only the trusted
`JavaKeyStoreInventory.java` source worker using the existing JDK. The
JDK parser consumes virtual in-memory units, with target compilation,
class loading, annotation processing and external classpath resolution
disabled. Local shadowing and admitted same-qualified-name declarations
defeat provider authority. KeyStore setup, PKCS12/JKS/PKCS11/Android
type references, configured unselected provider, truststore reference,
opaque getKey result, certificate/public-key reference and source handle
consumer initialization are bounded. An opaque entry is not a proven key.
Unknown aliases or malformed arity never imply hardware/session capability.
Actual PKCS11 token state, module content, slot, label, device-binding,
exportability, user authorization, effective trust and SSL deployment
remain unmeasured. Java KeychainStore/Windows format hints are not native
Apple/Windows runtime proof. No store or module is opened.

Replay from the verified integrated scanner root with fresh external outputs:
```sh
python -I -B scripts/test-xxl-key-inventory.py --model scripts/xxl/inventory_model.py --output /fresh/key-python.json
python -I -B scripts/test-xxl-java-keystore.py --model scripts/xxl/inventory_model.py --output /fresh/key-java.json
```
Both suites use inert synthetic source only. A passing test validates
static behavior and bounded unknowns, not real-world SDK availability or
human-reviewed migration readiness. Restricted and local graph replay
is required separately; graph edges distinguish generated keys, produced
handles, source uses and configured references. Revert the new five
scanner/test files and this document to remove the opt-in lanes; do not
change prior scanner or frozen evaluation.
