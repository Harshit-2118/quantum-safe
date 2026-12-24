# Java source coordinates and optional JDK symbol corroboration

The existing Java source scanner uses JDK parsing only. Its default version-1 report keeps the original display span. It does not compile target classes, verify classpath bindings, observe runtime provider selection or establish protection.

The version-2 source-only report is opt-in:

```sh
python3 -I -S -B scripts/java-depth-scan.py --enable-java-source --canonical-anchors --manifest APPROVED.json --data-root LOCAL_SOURCE --output java-v2.json
```

The approved manifest has version 1 and explicit relative Java paths plus exact SHA-256 values, and is subject to the existing path, digest, size and scope checks. In V2, `start`/`end` remain 1-based UTF-16 source display coordinates. `canonicalAnchor` is the raw spelling of the AST member-name token (or constructor type name); it is null if no exact token exists, for example Java Unicode-escaped identifiers. The anchor is not an identity replacement. A single leading U+FEFF is replaced by one same-width space only in the V2 parse input, with `leading-bom-normalized` partial coverage and the original source digest/spans retained. Multiple leading BOMs remain an error. No raw code or names are exported.

The separate JDK-only symbol corroborator is opt-in, and more expensive:

```sh
python3 -I -S -B scripts/java-jdk-symbols.py --enable-jdk-symbols --manifest APPROVED.json --data-root LOCAL_SOURCE --output java-symbols.json
```

It first runs the V2 parser, then uses a separately launched trusted JDK worker and in-memory approved source to corroborate JDK API method ownership. It uses Java compiler `parse()` and `analyze()` only, never `generate()`, target class loading or target execution. Annotation processing and implicit source generation are disabled. The class path, source path, external module path and processor path are empty, and the compiler system-module view is limited to the installed `java.base`. No host project classpath, dependency fetching, module resolution outside the JDK, environment capture, target build hooks or external services are used. Public type names needed by javac are computed inside the worker from the in-memory AST, never a host path or output field.

An error-free batch can corroborate an allowlisted exact JDK API method at a canonical source anchor; `jdkSymbolStatus: confirmed-jdk-symbol` is a compile-time ownership statement only. An unresolved or unconfirmed match never upgrades the original source observation. An erroneous compilation unit or partly unavailable batch withholds all new symbol credit while preserving parser facts. Supplemental JDK symbol sites with no matching parser observation remain explicit `unmatchedJdkSymbols`, and force partial status; they are not automatically operations, roles, or deployment evidence. The worker does not resolve arbitrary provider libraries, infer effective algorithm or method execution, or validate TLS negotiation. Runtime provider verification is always false.

Limits: at most 64 approved files, 256 KiB each, 2 MiB total source, 200,000 AST nodes per parse batch, depth 128, 4,096 diagnostics or output symbol rows, 1 MiB symbol transport, 256 MiB JVM heap and bounded subprocess timeout. Invalid, incomplete or unavailable inputs return partial or reject rather than clean. The original source-only report remains independent and available. Use existing v1 invocation to roll back to its previous report shape; remove this opt-in adapter and its tests to roll back symbol corroboration entirely. Release review requires native tests and inspection of the actual environment.

Replay synthetic controls without executing fixtures:

```sh
python3 -I -B scripts/test-closure-jvm-semantic.py --output java-semantic.json
python3 -I -B scripts/test-closure-java-anchor-contract.py --output java-anchor.json
python3 -I -B scripts/test-closure-jdk-symbols.py --output java-jdk-symbols-tests.json
```
