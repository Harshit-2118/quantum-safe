# Phase 5 differential evidence procedure

This is a development-only comparator. It compares the entire structured
output of the same approved command under pinned conditions; it does not
evaluate detection accuracy, runtime protection, or the sealed evaluation.
Never run scanned source. Use only inert fixtures and previously approved
development files.

## Short check

From the reconstructed candidate, with the supplied parser kit installed in
both scanner roots and the original kit verifying each root first:

```sh
python3 -I -B scripts/test-phase5-differential.py \
  --baseline ../p5-baseline --other ../p5-clean \
  --output ../comparator-short.jsonl
```

This rehearses the unchanged-vs-unchanged case across independent scanner
roots, with an identical fixture and fresh isolated Python children plus
public CLI commands. The Node path uses the supplied offline loader, not an
installed tsx claim. The source-inventory command may be an accepted exit-2
partial. It remains a partial report, not a successful worker claim. Use
`--other ../p5-work --other-tree <exact candidate tree>` to repeat the
same five actual lanes against the candidate. The original kit's tree
verification and full independent corpus/real-source suites are additional
requirements; this is not a replacement.

## Comparison command

`scripts/phase5-differential.py` can be imported with `runpy.run_path` under
`python3 -I -B`. For a capture, compute the receipt identity independently:

- exact lane, fixture manifest digest (relative paths and exact bytes), command
  specification digest (including flags and explicit root roles), runtime and
  environment digest, source tree digest, scanner-worker bytes digest, native
  schema digest when present;
- compute the worker digest before and after the child; compare the pinned
  root to the actual root rather than accepting a receipt's claimed location;
- run the trusted scanner command with sanitized environment and resource
  bounds; retain the exact output bytes and child outcome. Record timeout,
  overflow, spawn failure or crash as unavailable, never as an empty result.

Call `capture(identity, stdout, stderr, exit_code, state=..., schema_root=...)`
to create a private receipt. For explicit JSON files, anchors are a separate
object with exact `baseline` and `candidate` identity objects. A receipt's
self-reported identity is not its own anchor. Tree and worker byte identities
can differ between anchors; fixture, runtime, command/environment, schema and
lane must match. Then:

```sh
python3 -I -B scripts/phase5-differential.py \
  --baseline private-baseline.json --candidate private-candidate.json \
  --anchors independent-anchors.json --schema-root schemas
```

Exit 0 = equal structured semantics and child exit/stderr identity; exit 1 =
semantic or observed exit/stderr delta; exit 2 = invalid evidence/schema/
identity; exit 3 = unavailable prerequisite/child. Hashes do not authenticate
an untrusted producer. They bind the digest-only output to independently
measured inputs and raw captures.

Native inventory, optional source inventory and aggregate scale report schemas
are the unchanged supplied schemas; public report validation uses the
environment's existing Python `jsonschema` implementation (not a production
dependency). If that implementation is missing, report unavailable; the
scanner's own supplied Ajv validation is still required independently. Scale
counter consistency is also checked arithmetically. Direct flow/project and
adapter-context/batch envelopes have exact top-level fields and required
structural checks. Worker-specific optional call metadata is not projected or
masked; it remains completely comparable, although its nested evidence is not
a second independent reimplementation of each native contract.

The only semantic normalization is inventory-1.13's exact JSON pointer
`/generatedAt`, a mandatory millisecond UTC ISO timestamp generated at report
creation. It is validated and separately hashed. No other fields, nulls,
optional values, key types, arrays, list orders or omission statuses are
ignored. Object member order and whitespace are not structured semantic
ordering; raw bytes still have their own digests. Every changed ordered list
reports matching or differing multisets, and each diagnostic pointer is hashed
so a private path or source cannot appear in the review bundle.

Use `cache_key(identity)`, `store_cached_receipt`, and
`load_cached_receipt` only within caller-owned private scratch. The key
includes comparison-script bytes, full identity, source/fixture/command and
environment; the file is created exclusively at mode 0600 on POSIX and is
revalidated before reuse. No overwrite, current-directory cache, ambient
cache, target import or persistent application state is introduced. Delete
the disposable cache with the rest of the scratch workspace. Do not place
private raw receipts (which contain base64 stdout/stderr) in any review
archive. Package only hash/metric receipts from the comparison and tests.
Windows ACL behavior is not established by the POSIX creation mode.

The mutation suite covers rehashed valid altered reports (not merely changed
hash strings), displaced identities at equal counts, order-only changes,
duplicate keys, invalid versions, missing/null, boolean/integer, graph
and privacy counters, stale anchors, forged raw/normalized hash fields,
two consistently forged fixtures and crash-vs-empty distinction. It checks
actual comparison command exits 0/1/2/3. Passing these controls verifies
the comparator's discrimination, not the truth of fixture labels or a
human review decision.
