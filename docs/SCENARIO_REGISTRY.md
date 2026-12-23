# Development scenario accounting

This registry is outside scanner scoring and release decisions. A row identifies one behavior by language, provider, operation, scope, decisive source property, caller-policy relationship, and predeclared truth. Use semantic labels, not source filenames, raw values, test spellings, or a generic “same test” placeholder. Harness and fixture paths are identities, not the definition of a distinct scenario. Registry validation rejects duplicate semantic keys with differing or repeated expectations, non-flat duplicate relationships, unsafe paths, malformed records, missing artifacts, and changed file hashes. A reviewer still must decide whether differently worded rows express the same behavior.

Schema v1 registry: `{version:1,scenarios:[...]}`. Each row has `id,language,provider,operation,scope,sourceProperty,callerPolicy,expected,capability,fixture,harness,testCase,review`. Each file reference is `{path,sha256}`; a relative, hash-verified path under `scripts/` is required. Set `review` to `pending`, `challenged` (internal only), or `disputed` (with `reason`). A duplicate row points directly to its representative using `duplicateOf` and explains why. Preserve exact expected behavior; rename IDs only in a subsequent versioned registry.

Evidence schema v1: `{version:1,revision,runtime,lane,results:[...]}`. Revision is the exact bound release delta identifier verified alongside the parent and file digests in the manifest. Runtime specifies `engine,version,platform`; lane is `native`, `adapter`, or `historical`. An exact row includes `id,status,fixtureSha256,harnessSha256,missed,unexpectedDefinite`, and a `reason` when not passing. Skipped/unusable evidence has null counts. Repeated results for the same representative and runtime do not accumulate. Conflicting native pass/fail results and unresolved semantic disagreements are excluded from the lower bound. A valid registry validates evidence integrity and consistency, not the identity or attestation of the person supplying a JSON file. Never attach native status to a log from a different tree.

The separate historical audit reads all 413 supplied accounting rows and maps the 81 Windows per-case outcomes without granting current native passes. It preserves the 14 old duplicate groups. RWT11, PJC11 and PJC27 remain historical records, not disagreements to suppress. RGC03 historical Windows skip is not an OS result from this session. No historical source or blind oracle is rewritten.

Run from the candidate root, keeping outputs elsewhere:

```sh
python -I -S -B scripts/test-scenario-registry.py
python -I -S -B scripts/evidence-cohorts.py . DELTA_SHA256 ../registry-python.json ../native-python.json --python-results ../python-final.json
python -I -S -B scripts/scenario-registry.py --root . --revision DELTA_SHA256 --registry ../registry-python.json --evidence ../native-python.json --output ../results.json --csv ../scenarios.csv
python -I -S -B scripts/audit-scenario-history.py . ../supplied-development-history ../audited-history.json
```

The CLI prints a language/capability table and writes deterministic JSON/CSV. A native exact measured negative control is a result; an unavailable runtime is not. Passing cases exclude unresolved disputes, which remain visible and produce nonzero locale-independent gate status. Counts describe the declared development corpus only. Even an internally challenged case is not an independent human review.

For a fresh combined case registry and scoped per-case evidence in one command,
use the patch digest from the handoff and a new sibling output path:

```sh
python -I -S -B scripts/run-development-evidence.py --revision DELTA_SHA256 --output-dir ../scenario-run
```

This runs the authored Python scenarios and attempts native Node through the
local installed scanner dependencies. Missing native tools and the unexecuted
end-to-end mixed consumer scenarios are recorded, never counted as clean
negatives. The raw child files and the final `results.json`/`scenarios.csv` are
written only to the new outside-the-tree directory. The CLI keeps a nonzero
result if a dispute, failure or unusable case remains.
