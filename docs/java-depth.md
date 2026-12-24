# Opt-in Java source-only sidecar (M4 development lane)

The adapter is deliberately separate from the default scanner. It accepts an
explicit approved development-data manifest, parses only admitted Java source
bytes with the local JDK compiler tree API, and emits source observations. It
does not compile, link, analyze types, import, load or execute the target. The
Java launcher compiles the trusted worker itself in memory, not the input.
Annotation processing is disabled (`-proc:none`, `-implicit:none`). No project
classpath, compiler flags or build scripts can be supplied by the caller.
Input identities are synthetic file ordinals used in memory; no target file
name is sent to the worker.

## Run

Create an explicit manifest outside restricted/evaluation roots. The following
is a synthetic example; compute SHA-256 from the actual admitted raw UTF-8 file:

```json
{"version":1,"files":[{"path":"Case.java","sha256":"<64 lowercase hex chars>"}]}
```

Then run (POSIX, observed Linux JDK):

```sh
python -I -S -B scripts/java-depth-scan.py \
  --enable-java-source --manifest /absolute/path/approved.json \
  --data-root /absolute/path/approved-java \
  --output /absolute/path/fresh-java-report.json
```

A Java executable can be supplied as an absolute `--java` location. Use a
trusted JDK, not a target project's launcher. OpenJDK 21 was available even
though standalone `javac` was not; no external dependency was installed.
PowerShell can invoke the same Python script with quoted absolute paths
(`py -3 -I -S -B ...`); Windows has not been tested. The sidecar requires
explicit opt-in and a previously nonexistent output path outside the admitted
data root. It will not enumerate or glob a project. It rejects path traversal,
symlinks, reserved roots, duplicate paths, invalid source hashes/UTF-8, unknown
manifest keys and oversized input. POSIX source opens use no-follow directory
file descriptors. The output contains no real source filenames or path strings.

For synthetic dependency-injection tests only, an optional manifest field
`"syntheticProfile":{"explicitSynthetic":true,"activeProfiles":["sample-a"],"properties":{"crypto.mode":"AES/GCM/NoPadding"}}`
supplies bounded explicit strings. The adapter never reads actual environment
variables or application configuration files to infer values. An absent profile
or property remains unknown. Explicit empty profiles are treated as unknown.
Safe YAML parsing/relaxed property mapping are not implemented in this lane.

Exit 0 means every admitted file had parsed coverage under this bounded lane;
exit 2 means partial/unsupported/unavailable/timeout or canceled; exit 1 means
invalid request or inability to create fresh output. Python argparse errors
also return nonzero. A complete parse does not demonstrate runtime success.
Partial coverage is not a clean result. No source observation is migration,
readiness, successful crypto or verified deployment evidence.

## Report contract v1

Top-level `version:1`, `adapter:"java-source-only"`, `status`,
`coverage:{requestedFiles,parsedFiles,partialFiles,unavailableFiles,observations}`
and ordered `files`. Each file has `ordinal,sha256,status,reasonCodes,observations`.
Each observation contains raw-source one-based UTF-16 `start` and exclusive
`end` coordinates, `family,api,role,certainty,evidence:"source-only",context,configuration`.
Locations preserve CRLF and supplementary characters. Family, API identity,
role, configuration and ambiguity codes are closed enums; approved bounded sizes
or protocol lists may occur as static configuration, never arbitrary input.
Provider selection status may be specified-unverified, not actual provider.
No compiler messages, raw identifiers or user-supplied configuration values
are exported. The host validates exact file identity/membership, spans,
role-family consistency, non-duplicated observation sites, output caps and enum
shape before admitting a response. Unavailable/invalid worker responses retain
requested-file coverage with zero credit.

The worker's declared protocol is `QSJAVA/1` ASCII framing with consecutive
ordinals, SHA-256 and canonical Base64 UTF-8 payloads; bounded profile/property
records; exact end marker and EOF. Each input file ≤256 KiB, combined input
≤2 MiB, ≤64 files, AST visitor ≤50k nodes/depth128/file, ≤2048 observations/file,
output ≤2 MiB, subprocess wall limit 15 seconds. The source launcher uses a
fixed 256 MiB heap limit, private working directory, fixed arguments and a
minimal tool-launch environment. A timeout/cancel kills the trusted worker;
stdout/stderr are bounded separately and raw stderr is not returned. The
adapter API has an explicit `scan(..., recover=True)` option to restart at
most once with identical full request bytes after timeout or invalid response.
It never retries cancellation, unavailable tools or a valid partial response.
The recovery budget is at most two 15-second attempts; a recovered complete
worker result is still reported partial with `worker-restart-after-*` reason.
A failed restart preserves the first cause marker and second failure, without
admitting failed-response observations. The regular CLI remains no-retry.

## Supported and deliberately unresolved behavior

The source-only JCA/JCE inventory recognizes exact imported, statically
imported or fully qualified provider APIs; local shadowing/competing imports
are conservative. Simple literal fields/local values, equal/unequal branch
joins, alias-receiver use and a unique static single-return factory can flow.
Known operation roles are distinguished from factory and initialization
configuration for Cipher, Signature, KeyPairGenerator, KeyAgreement,
MessageDigest, Mac, SecretKeyFactory, SecureRandom, SSLContext and SSLParameters.
Supported algorithm labels are a closed limited set. Unknown algorithms,
overloads, reflection, opaque/escaped receivers, unsupported control flow and
classpath or annotation effects do not imply definite provider/algorithm.
The visitor inventories supported field initializers and lexical initializer
blocks in separate static and instance declaration-order phases. Only unmodified
final literals and exact declared-type receiver identities carry across
method boundaries; mutable fields and illegal static accesses remain unknown,
and unsupported initializer/expressions keep explicit partial reasons. Nested
member classes use separate lexical type-shadow scopes and can inherit only
outer static final literal facts; local class bodies and anonymous class
factories remain unsupported source regions when potential operations are
present. Static helper summaries use bounded prior static facts, not a
caller-specific instance field. A parser-tree guard still marks unsupported
subtrees that could conceal a provider operation as partial. No operation is
invented from that guard. Known-invalid literal provider overload shapes and unresolved provider argument
types remain unknown/possible. JSSE source configuration also recognizes
SSLParameters endpoint identification, bounded literal cipher-suite choices,
client-auth flags, SSLContext/SSLEngine parameter factory references, and
SSLEngine client mode/parameter selection. Unknown strings are not exported,
and parameter association does not establish actual applied configuration.
No provider parameter correctness, authentication success, randomness quality,
cryptographic operation success or negotiated connection is asserted.

FieldProof post-unblind correction: exact SHA-224 is a closed MessageDigest
factory family and local digest/update receiver family only, with host and
Depth vocabulary validation. Cipher.initialize direction is known only for
mode values 1/2 (including provider-bound encrypt/decrypt constants and safe
static-import aliases); unresolved/dynamic/conflicting modes, lookalike
strings, and unmodeled modes leave directionStatus unknown and static
initialization certainty unknown. Invalid arity remains unresolved-overload.
These are source configuration facts, not proof of successful initialization.
Same-start constructor/lifecycle observations are not duplicates when API or
role (or call span) differs. Run test-fieldproof-java-postblind-mode.py and
test-fieldproof-java-postblind-receipt.py for the new controls.

Spring is a source-declaration and static candidate slice, not a Spring runtime
model. Imported @Configuration/@Bean, simple PasswordEncoder direct or
delegating factories, constructor injection with one direct final field
assignment, qualifier/primary, profile candidates, @Value synthetic explicit
properties, test and conditional declarations, and JwtDecoder builder are
bounded. Selected candidates remain possible; competing, missing, duplicated,
unparseable, named/conditional or unknown profiles are unknown. Generic
ConfigurationProperties mapping, complex bean names, runtime component
scanning, proxies, external providers, YAML precedence and actual injection
are intentionally unresolved. Core Java vs Spring are separate denominators;
these synthetic cases are not real Java corpus evidence.

## Replay and maintenance

```sh
python -I -S -B scripts/test-java-depth.py --output /tmp/fresh-java-development.json
python -I -S -B scripts/test-java-depth-hardening.py --output /tmp/fresh-java-hardening.json
python -I -S -B scripts/test-java-depth-boundary.py --output /tmp/fresh-java-boundary.json
python -I -S -B scripts/test-java-depth-coverage.py --output /tmp/fresh-java-coverage.json
python -I -S -B scripts/test-fieldproof07-java.py --output /tmp/fresh-fieldproof07.json
python -I -S -B scripts/test-fieldproof07-java-scope.py --output /tmp/fresh-fieldproof07-scope.json
python -I -S -B scripts/test-fieldproof07-transport.py --output /tmp/fresh-fieldproof07-transport.json
python -I -S -B scripts/benchmark-java-depth.py --output /tmp/fresh-java-benchmark.json
```

The sealed development plan digest is
`29ad723d39428b879653dfd153f16c0d9fd5d84553382e32b3148057fd8fcc37`.
It contains 39 Java core and 15 Spring synthetic behaviors; exact source-span
and role/family/context/config/uncertainty comparisons are one-to-one. The
explicit unsupported reflection control has a conservative partial-coverage
status rather than the preregistered parsed status; preserve this disagreement
instead of silently changing frozen expectations. The original coverage guards
COV01/03 expected partial for initializer scopes; the new lexical models
intentionally replace those two unknowns with source-only invocation inventory.
Keep their original frozen controls/results and compare newer FieldProof07
controls separately; COV05 unsupported conditional expression is unchanged. Hardening controls challenge
false binding, injection ambiguity and negative paths. Boundary controls cover
transport, parser availability, malformed response, caps, traversal/symlink,
unknown version, timeout/cancel, source canaries and actual opt-in invocation.
Benchmarks use fresh worker launches even for repeated input; no warm worker/server-cache claim. Keep real-development absence explicit. No installed browser, Ajv, TypeScript
or external Java project dependency is implied by these native JDK tests.
Rollback: remove the separate Java sidecar scripts/fixture/docs and disable any
explicit integration flag; existing default scanning remains unchanged.

### XXL bounded Java authority and Spring candidate refinement

The source-only JDK parser now refuses a static imported provider name when
the same fully qualified owner is declared inside admitted source; this is
not a classpath lookup. A method reference is an explicit unsupported
expression, not a factory invocation. Simple zero-argument static wrappers
can select a unique arity when there is no varargs ambiguity; arbitrary
generic/overloaded provider factories remain unresolved. Exact scalar literal
switch expressions may select a literal rule arm, without evaluating target
code or treating dynamic selectors, guards, statements, fall-through or
runtime expressions as constants. A direct one-constructor assignment from
an exact imported JCA parameter to an exact final receiver can retain the
owner, never an algorithm family or deployed identity.

Spring candidate construction retains explicitly typed PasswordEncoder
factories with opaque return expressions. Otherwise a known bean could
incorrectly look like the sole candidate. A class-level simple literal profile
may narrow a candidate only under explicitly synthetic active profiles; method
and class profile conflicts remain unknown. Scope and proxy annotations
withhold selection. No value, bean identity, profile string, endpoint or
external service is exported. No actual framework runtime is loaded.
Configuration precedence, YAML documents/profile groups, relaxed binding,
WebClient/RestTemplate and managed deployment remain unverified.

Run the distinct inert source-only controls with
`python scripts/test-xxl-java-authority.py --scanner . --output /fresh/xxl-java.json`.
The test helper batches compatible unique-package authority cases and
isolates Spring project graphs (only actual native compiler parsing, no
annotation processors or target compilation). A provider spoof group
explicitly declares an inert local class with a JCA-looking owner; the
analyzer never invokes that source. The original Java regression expectations
remain unchanged. Go host-only checks do not establish native Go support;
a genuine explicitly supplied compiler root and compiler replay are required.

Multiple constructors on an explicitly typed final PasswordEncoder field now
retain source ownership with unknown selection, rather than silently omitting
the consumer call. Direct constructor assignment of a final exact
`java.util.List<PasswordEncoder>` may preserve only the declared element type.
A `get(index).encode(...)` / `matches(...)` chain remains unknown with
`ambiguous-injection`; no collection ordering or selected identity is inferred.
Wrong operation arity stays unknown, and local/wildcard/generic lookalikes are
not treated as an exact collection binding.

Explicit synthetic @Value property lookup remains exact. Potential collisions
between two ASCII spellings folded by dropping period/hyphen/underscore and
case are withheld when their values disagree. This is a conservative
ambiguity signal, not Spring relaxed binding or precedence resolution. A
missing exact key is never filled from its folded alias; an equal-valued alias
does not turn a static candidate into runtime proof.
