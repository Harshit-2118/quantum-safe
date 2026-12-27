# Legacy controls (separate from ConfigProof)

The legacy strict and JSBench diagnostic controls are **not** alternative
ConfigProof scores. The source supplied in this assignment is the 1,063-file
JSBench tree `e70b6442a80838b395413fb6479d35e4551a649e60f839e21ff11598474ec852`.
The earlier JSBench baseline replay expected the 1,025-file JSProof tree
`f15f42adc50873ec9a948c49392a2baa09d1e41e6dc6ea94150ec4e0d8c2750c`
and a different handoff folder. The 38 additive JSBench files are removed
from a **derived compatibility manifest**, not deleted from the baseline or
candidate. The derived file-map digest must equal the earlier pinned tree.
A sibling scratch view maps the exact supplied `jsproof-history/` members
to the historical `prior/` names. The historical checksum list is not
supplied and is never fabricated. The wrapper verifies the current handoff
using the original xxl tool and current pinned checksum list, all 1,063 pinned
baseline files, the exact 1,025 ancestor manifest, the protected scorer
scripts, and each source, license, Git blob and split. The legacy adapter's
obsolete top-level archive gate alone is adapted at runtime to the verified
compatibility view. Its original source-reader seals, semantic transformation,
authority checks and matcher remain untouched. Both original and adapted
function digests are recorded. No old source, label, schema, evaluator,
matcher or report is rewritten.

## Reproduction

From the verified handoff directory, initialize a separate pristine source
copy and the approved parser kit; reconstruct the final candidate with the
original review tool. Change to a directory disjoint from both source trees.
Supply absolute interpreter paths (`PY` and `NODE`); use fresh output folders.
Replace HANDOFF, BASE, CANDIDATE and output names with your local approved
paths. Only the explicit source files in the supplied expansion/reference
manifests and locally authored inert controls are read. No target import,
execution, package installation or network.

~~~sh
"$PY" -I -B CANDIDATE/scripts/configproof-legacy.py stage --handoff HANDOFF --baseline BASE --candidate BASE --phase base --out legacy-base --python "$PY" --node "$NODE"
"$PY" -I -B CANDIDATE/scripts/configproof-legacy.py stage --handoff HANDOFF --baseline BASE --candidate CANDIDATE --phase final --out legacy-final --python "$PY" --node "$NODE"
"$PY" -I -B CANDIDATE/scripts/configproof-legacy.py assemble --handoff HANDOFF --baseline BASE --candidate CANDIDATE --base-replay legacy-base --final-replay legacy-final --out legacy-assembly --python "$PY" --node "$NODE"
"$PY" -I -B CANDIDATE/scripts/configproof-legacy-sites.py --handoff HANDOFF --assay legacy-base --out legacy-sites.jsonl
"$NODE" CANDIDATE/scripts/configproof-legacy-overlap.mjs BASE
"$NODE" CANDIDATE/scripts/configproof-legacy-overlap.mjs CANDIDATE
"$PY" -I -B CANDIDATE/scripts/test-configproof-legacy.py --handoff HANDOFF --baseline BASE --baseline-assay legacy-base --out legacy-wrapper-controls --node "$NODE"
~~~

The stage commands run the native V3 extractor+protected projection, native
V2 scans, independent legacy cardinality recount, 12 ordinary authority CLI
group/mode launches, actual legacy JSBench adapter+contract, and actual Ajv
schema smoke. Assembly uses both actual seals and the unchanged V2 scorer,
outputs the original required detail-v3 and detail-v2 rows, and requires
legacy diagnostic files byte-identical to the supplied historical results.
The wrapper retains local full native output for review, but only redacted
receipts and original permitted comparison ledgers should be packed. The
scratch scan pointer is local only. Missing absolute interpreters return 2.
Windows runtime is not inferred from a POSIX execution.

## Interpretation

Each mode retains 315 eligible frozen V3 targets, 123 JS and 192 other
targets. The strict split counts are repair 26/125/144 and replication
51/39/94 (TP/FP/FN), unchanged controls, not a scanner population census.
Original JSBench operation, provider and lexical authority each have only
4/123 JS references evaluable; the four are not installed/authenticated
authority. Configuration has 26 evaluable references in that historical
syntax view, no supported predictions, and 26 misses. Caller identity has
zero evaluable references and undefined rates. The actual pristine V2
control reproduced raw 157/24/16 and normalized 172/9/1 against the 173
reference labels, including all 758 raw/normalized pair rows.

The independent pre-ConfigProof raw/site join has an important distinction:
only one repair site exactly coincides with an existing raw native
configuration fact. That fact already survived the strict projection but the
old JSBench configuration field was explicitly withheld. The other six repair
and 19 replication references have no overlapping native span, nor equal
selector in either mode. Lack of a raw match is not proof that the source has
no visible syntax. A new relationship/category at the former exact site is an
existing-operation/new-field observation, not a newly found operation.
Classify newly emitted sidecar facts separately from the legacy scorer and
adapter. The approved files are exposed development sources; no general
precision or whole-language accuracy follows.

Historical negative case JP-046N deliberately asserts both geometries.
The whole-interval negative remains false: target [62,80) lies inside a
legitimate outer call [39,81). The outer selector is [39,49), so the
target-anchor negative remains true in both native modes. The targeted test
records both outcomes; it must not turn this historical whole-interval
failure into a pass claim about the original assertion.
