# Systems reliability (FieldProof track 09)

The production change is private Python context batch protocol v1 (explicit request ordinal, source SHA-256 and exact serialized request SHA-256; exact response membership, deterministic reorder, fail-closed malformed transport). Existing public finding/report APIs remain unchanged. Ordinary source annotation recovers through the same bounded legacy per-file path; strict TLS batch retains fail-closed behavior. Fatal UTF-8 decoding rejects invalid worker bytes instead of replacement. A larger serialized envelope may reach the existing transport cap earlier; no cap was increased, and ordinary source retains legacy fallback. Near-limit strict batch remains conservatively partial.

The cache helper is **synthetic development only**, not connected to default scans, final gates, benchmark timing, private projects or future human evaluation. It stores only validated complete restricted reports in an explicit single-owner scratch cache. Cache keys include root/nonce, ordered case-preserving membership and content digests, options, config, scanner/parser/toolchain identity. The bounded reader verifies envelope/hash/report; atomic replacement prevents incomplete writes from becoming hits. Unexpected temp files block writes until the owner removes the generated scratch artifact. No concurrency or multi-user cache guarantee. Cache tests use actual native restricted reports, not mocked report projections.

## Replay (disposable approved checkout only)

Use explicit trusted Python and Node; no target execution, installs or external calls. From the scanner root on POSIX:

```sh
PY="$(command -v python)"
ROOT="$(pwd)"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/test-depth-systems-batch-identity.mjs "$ROOT" "$PY"
"$PY" -I -S -B scripts/test-depth-systems-cache.py --checkout "$ROOT"
"$PY" -I -S -B scripts/test-depth-systems-resilience.py --checkout "$ROOT"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/benchmark-depth-context.mjs "$PY" 100 3
"$PY" -I -S -B scripts/benchmark-depth-systems-rooted.py --checkout "$ROOT" --sizes 100,1000,10000 --runs 2
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/benchmark-depth-systems-native.mjs "$ROOT" "$PY"
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/systems-memory.mjs "$ROOT" "$PY"
```

General rooted CLI measurement requires the already installed approved TypeScript and Ajv packages. With tsx absent, this is the actual CLI via scanner-owned native Node type-strip registration, not a default installed-tsx invocation:
```sh
"$PY" -I -S -B scripts/general-rooted-benchmark.py --checkout "$ROOT" --sizes 100,1000,10000 --timeout 60 --runs 1
```
The general runner invokes actual Ajv/TypeScript dependencies, no substitute validator. Stop on per-run cap; timeouts are not throughput. The opt-in depth CLI admits at most 128 files per rooted manifest, rejects larger requests before analysis, and emits no observations. The existing segmented benchmark intentionally uses independent <=128-file context chunks; do not equate its 1000/10000 completion with one rooted graph:
```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/benchmark-depth-context.mjs "$PY" 1000 3 auto-only
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import "$ROOT/scripts/pq-test-register.mjs" scripts/benchmark-depth-context.mjs "$PY" 10000 1 auto-only
```

The fault-injection executable tests are POSIX only, with controlled mutated trusted worker replies. Windows executable shims and actual Windows filesystem behavior are unmeasured. Timeout process-group cleanup is tested; external cancellation of the production CLI is not claimed. NFC/NFD distinct filenames were admitted on the measured Linux host; canonical-equivalence across filesystems is unmeasured. Node memory snapshots are not peak child-process memory or proof of no leak. Timings use first/repeated cold subprocesses on a shared host; OS caches are not cleared and concurrent tasks may affect wall time. No global performance claim.

Rollback: reverse only the track 09 incremental patch after reversing later dependent patches, restoring the pre-track Python context file and removing these optional development tools/tests/docs. Re-run the native legacy/batch parity controls. No cache is required for operation.
