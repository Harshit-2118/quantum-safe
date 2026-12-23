# Go source-only adapter scaffold — disabled, uncompiled, no native credit

This is an isolated authored scanner-owned standard-library front-end scaffold,
not a working/mature Go analyzer. The available /usr/bin/go is a desktop
two-player Go board game, not a compiler. No genuine compiler or gofmt/gccgo
was found; no toolchain was downloaded, installed, compiled or used to parse
target Go source. Do not invoke the board game as a compiler. All native Go
synthetic cases are explicitly skipped. The actual Python host protocol tests
and manually sealed labels below do not prove Go semantics.

## Future opt-in replay (only after a genuine authorized local toolchain exists)

Supply an operator-trusted absolute GOROOT with VERSION, bin/go,
src/go/parser/parser.go and the local pkg/tool/<platform>/compile binary.
The host preflight verifies the genuine layout before invoking a version or
compiler-version probe. It never searches PATH for go, and never runs a
target project's launcher. Current implementation accepts verified Linux
amd64/arm64 layouts only. No default Go scanning or runtime credit.

Manifest format {"version":1,"files":[{"path":"Case.go","sha256":"<raw SHA256>"}]}
lists explicit allowed UTF-8 files. No project enumerations, package manifests,
compiler flags or dependency config. Example future command:

    python -I -S -B scripts/go-depth-scan.py --enable-go-source \
      --go-root /absolute/trusted/GOROOT --manifest /absolute/approved.json \
      --data-root /absolute/approved-go --output /absolute/fresh-go.json

The host only builds the scanner-owned worker file with standard-library
imports, GO111MODULE=off, GOTOOLCHAIN=local, GOPROXY=off, GOSUMDB=off,
GOENV=off, GOVCS=*:off, no inherited build options, private caches and
CGO_ENABLED=0. No target compilation, package loading, imports, type checking,
module resolution, network or execution. The worker source has not been
compiled or syntax-verified on Go in this delivery. Any future build failure
is incomplete coverage, not an auto-enabled parser. Cold trusted build cap
60s; worker deadline 15s. Request max 64 files, each 256KiB, total 2MiB; 50k
visited AST nodes/2048 observations per file; bounded output 2MiB and bounded
stderr. Kill trusted process group on deadline or cancellation.

The worker input is strict framed QSGO/1<TAB>count, consecutive file
ordinal/sha256/canonical Base64 UTF-8 source records, END and EOF. Only in-memory
synthetic names enter go/parser.ParseFile (with object resolution skipped).
Response JSON uses version/status/file ordinals and source-byte hashes,
closed family/API/role/evidence/context/configuration, raw byte offsets and
one-based UTF-16 coordinates; original source, private path, provider
identifiers and error text never exported. The Python host validates exact
membership/digests, closed role/config values and byte/code-unit span mapping.
Missing tool, timeout, malformed response/parse errors or unsupported regions
are non-clean coverage; no migration, execution, readiness or negotiated TLS
claim.

## Authored bounded subset — not verified native coverage

The uncompiled scaffold recognizes direct imported stdlib selectors with
explicit/default aliases, conservatively suppresses an alias if any competing
identifier exists in the file (not precise lexical resolution), and records
direct Go source calls for crypto/tls, x509, crypto/rsa, ecdsa,
ed25519, aes, cipher, hmac, SHA-256/512, crypto/rand and the unrelated
math/rand lane. Intended tls.Config/x509 composite declaration/known
literal configuration and pointer-inner spans are represented. Multi-return,
error guards, package-local wrapper calls and build constraints explicitly
partial; no receiver/return propagation, actual package/type resolution,
platform selection or runtime context. Unknown imports, module dependencies,
arbitrary config strings, dynamic values and duplicate config keys cannot
support stronger claims. Cross-file Go inference, full lexical shadowing,
reachable control flow, malformed-source behavior and actual compiler offsets
remain unverified.

Twelve manually authored inert source labels (11 expected observations) are
pinned in scripts/fixtures/fieldproof07-go-labels.json for future native
replay. Source-level labels are synthetic expectations, not actual parser
predictions. Replay native only with explicit trusted toolchain:

    python -I -S -B scripts/test-go-depth-scaffold.py --output /tmp/fresh-go-host.json
    # Future, after verifying real local Go:
    python -I -S -B scripts/test-go-depth-scaffold.py \
      --native-go-root /absolute/trusted/GOROOT --output /tmp/fresh-go-native.json
    # Optionally --case F07-G01 for a bounded initial parser smoke.

Default current checks exercise actual unavailable-tool CLI, genuine-layout
preflight (zero board-game commands), manifest traversal/opt-in, host
protocol doubles for malformed/timeout/identity/privacy/offset, synthetic
trusted process deadline, and bounded framing. They earn host-only evidence,
never Go parser credit. No source from an actual Go corpus is admitted.
Rollback: remove the five new Go-only files and retain Go disabled.
