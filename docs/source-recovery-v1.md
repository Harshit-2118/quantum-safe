# Optional source-only cryptographic inventory (v1)

The existing `npm run scan`, inventory and restricted-report contracts,
scoring, reviewed actions and native CBOM are unchanged. Use the complementary
product command when syntax-level facts are useful even when a binding cannot
be established:

```sh
npm run source-inventory -- --root ./review-copy --file service.py --file handler.js --python /absolute/path/to/python3
npm run source-inventory -- --root ./review-copy --file handler.js --redact --output source-only-restricted.json
npm run source-inventory -- --root ./review-copy --file handler.js --graph --output source-only-graph.json
npm run source-inventory -- --compare before-restricted.json --compare after-restricted.json
```

The command takes explicit admitted files, not recursive discovery. Supply a
trusted absolute Python syntax interpreter for Python; no scanned Python package
or JS code is imported or executed. TypeScript is the native static parser.
Default `scan` is unchanged. The optional source-only command includes no
migration score, approved review, cryptographic strength measurement, runtime
key material, TLS negotiation or automatically recommended action. Keep its
results alongside, not in place of, the existing bound inventory. An operation
may have both source-only and bound evidence; a stronger bound observation
must not be relabeled or counted again for the historical benchmark.

## Evidence contract

See `schemas/recovery-source-v1.schema.json`. Facts describe explicit
syntactic calls, declarations or configuration actions with a recognized
source-level API or module-specifier owner. They have the closed evidence tier
`source-only` and carry uncertainty and a short explanation. They do not
establish library installation, a callable's runtime identity, execution,
effective TLS settings, key origin, or deployed protection. Generic signatures
and unknown algorithms remain generic or unknown. Configuration such as
verification options, allowlists and key preparation is not verification or
negotiation. TypeScript declaration files are execution-negative controls.
Comments are not native calls.

The file record's `parsed` means its source-only syntax pass completed,
not that all crypto operations were recognized. The precision revision may follow bounded, exact admitted named ESM re-exports
inside one root only; project mode remains `partial` (including successful
syntax parsing), not a complete graph. See source-precision-v2.md for scope. It does not override any
existing analyzer's incomplete project status. Unsupported syntax, dynamic
owner, shadowing, missing runtimes and budget failure may cause absence or
explicit partial/unavailable status. Never interpret absence as proof of no
crypto. File-level and total byte/count bounds and a Python worker timeout apply;
no complete-project performance or security guarantee is made.

Source spans and selector spans are zero-based Unicode code points on the exact
UTF-8 source (exclusive end). Identity hashes use the group namespace,
relative path, exact source digest, operation/selector extent, provider, family,
role and origin, not caller-assigned input ID or absolute root. An edit
invalidates the old source identity. This report has no import for approval
records, so existing review decisions do not transfer to source-only facts.
Unsupported legacy flags are rejected.

Restricted output contains only closed taxonomy group counts and file-status
counts. It omits paths, source digests, IDs, offsets, raw values and free-form
diagnostic strings. Comparison accepts canonical compact JSON emitted by the command (rejects duplicate JSON keys or altered formatting). It shows group-count changes including equal-total
semantic shifts, only marks coverage comparable when both reports have complete
syntax-pass counts, and never states a security direction. It rejects malformed
or duplicate categories. Do not rely on it as a proof of identical input scope.

The source-only graph export attaches each operation to its single admitted
file and excludes cross-file runtime/authority edges. It is deliberately a
separate supported versioned representation, **not native CBOM or CycloneDX**:
the native CBOM component/algorithm contract does not encode unbound syntax
without risking an incorrect asset or deployment claim. No source-only fact
is added to native CBOM/readiness totals. Graph identity and edge closure are
validated on generation; restricted exports do not expose the graph.

## Recovery evaluator

The versioned recovery adapter, separate from the historical V3 launcher,
projects native source facts only after product extraction. It retains
historical bound and text rows, reports any companion suppression with the
native ID and preserves the old strict scorer. Any compatible display
diagnostic is separate from the strict endpoint. No label, expected family,
historical prediction answer or split answer is read by the source extractor.
The expansion set is exposed development source; it is not independent human
review or unseen repository generalization.
