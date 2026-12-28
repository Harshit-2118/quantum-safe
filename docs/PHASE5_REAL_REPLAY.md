# Phase 5 real-source differential replay

This is a development-only comparison of the exact 31 exposed source files in
the supplied reference, not a new accuracy evaluation. The pinned Phase 3
provenance, matching, staging and coverage projection code and Phase 4 scale
runner remain unchanged. Their historical tree pins are not bypassed; the new
runner independently verifies the new original-kit tree identity, then calls
the unmodified runner components. The ordinary and opt-in evidence lanes are
not pooled.

## Worker routes

```text
CLI (offline Node type-stripping loader; not installed tsx)
  ├─ automatic scan    → regex-only Python inventory; no explicit interpreter
  ├─ --python-syntax  → scanner-owned python-source-context.ts
  │    ├─ single: read python-flow.py, append fixed context adapter
  │    ├─ project: read python-flow.py, append ProjectFlow request adapter
  │    └─ batch: read python-flow.py, append ordinal/digest context adapter
  │        send { program, request } on stdin → Python -I -S -c fixed bootstrap
  └─ --scale-project  → bounded graph units/index (same Python flow worker)
       └─ --scale-summary (JSON): aggregate-only, no source re-identification

Optional source-inventory (native Node .mjs + supplied offline local parser kit)
  └─ explicit --python → recovery-python.py with -I -S -B
       separate source-only taxonomy, does not use python-flow.py
```

No scanned target code, target imports, configuration execution or live runtime
probes are performed. Direct worker tests elsewhere use isolated Python flags.
The diagnostic interpreter witness in `phase5-real-controls.py` verifies the
scanner-owned source prefix and fixed bootstrap before forwarding the unchanged
bytes to the real interpreter. The witness is an adapter test, not native-only
runtime introspection. It also verifies the separate optional recovery path.
Wrong-root mismatches must fail closed after a changed core file. On this
host process tracing was unavailable (PTRACE denied); there is no claim that a
kernel-level tracer witnessed every native invocation.

## Reproducible roots and cache boundaries

Raw public `provenance.projectIdentity` is the digest of the absolute scanned
root and is **review-significant**, not volatile. A first unchanged run on
random temporary roots revealed expected-but-non-equivalent raw identities
(and one load-sensitive parser-status discrepancy). Do not normalize these
away. Instead create an empty private, external stage parent. Each command key
gets a fresh exclusively-created subdirectory, removed after its invocation.
Use the same parent in *sequential* baseline, clean-repeat, candidate, and clean
reconstruction runs; do not run two captures concurrently against one parent.
The harness independently witnesses the exact project-identity value and
source bytes before/after each accepted child. Different commands still have
distinct stage directories. Captures keep raw JSON only in private scratch;
only sealed hashes, route/exit/status receipts and source-safe projections
are intended for distribution.

From the candidate scanner root, example (set TREE to the exact submitted tree,
BASE to `c638ddce5253a98a2594b2ff5ab67aa3faee4b01d1071543f62cfca355b58ef1`):

```sh
python3 -I -B scripts/phase5-real-replay.py --handoff ../p5-reference --outer ../input \
  --source ../p5-baseline --tree "$BASE" --output ../real-stable-baseline \
  --stage-root ../real-stages --workers 2
python3 -I -B scripts/phase5-real-replay.py --handoff ../p5-reference --outer ../input \
  --source ../p5-clean --tree "$BASE" --output ../real-stable-repeat \
  --stage-root ../real-stages --workers 1 --sample
python3 -I -B scripts/phase5-real-replay.py --handoff ../p5-reference --outer ../input \
  --source . --tree "$TREE" --output ../real-final --stage-root ../real-stages --workers 2
python3 -I -B scripts/phase5-real-compare.py --baseline ../real-stable-baseline \
  --candidate ../real-final --output ../real-final-compare.jsonl
python3 -I -B scripts/phase5-real-controls.py --baseline ../p5-baseline \
  --candidate . --output ../real-controls-final.jsonl
python3 -I -B scripts/phase5-real-aggregate.py --handoff ../p5-reference --outer ../input \
  --source . --tree "$TREE" --stage-root ../real-aggregate-stages \
  --output ../real-aggregate-final.jsonl
```

Use the same aggregate-stage parent for a baseline aggregate capture too.
Replay command identity includes fixed flags, exact fixture manifest and stage
bytes, source tree, parser kit/runtimes, sanitized environment and hashed stage
and source root identities. A cache output is private immutable by convention:
a fresh run must use a new output directory. The comparison revalidates each
raw digest against the capture, command population and source identities; hashes
are binding evidence, not proof of an untrusted producer. Exit 2 from a child
is accepted only with a validated partial report; it is never a complete
inspection. Comparator retains every ordered field except one typed UTC wall
timestamp. Source inventory and aggregate reports have no such exception.

The repeated 60-command sample includes every repository in project mode for
all five command families and one isolated source per repository per family.
Full baseline and candidate targets are 185 invocations each (111 ordinary,
74 opt-in); aggregate is a separate 12 project invocation lane. Project file
attribution remains intentionally withheld. Geometry/operation-family site
agreement is not provider/runtime equivalence or strict accuracy. The zero
evaluated default project denominator remains undefined, and precision is
unknown. No held-out data or target programs are used.

Qualification checks the fresh receipts again (including the raw schemas) and
emits one distinct outcome assertion per Phase 5 source/CLI task ID:

```sh
python3 -I -B scripts/phase5-real-qualify.py --baseline ../real-stable-baseline \
  --repeat ../real-stable-repeat --candidate ../real-final --reference ../p5-reference \
  --outer ../input --baseline-aggregate ../real-aggregate-baseline.jsonl \
  --candidate-aggregate ../real-aggregate-final.jsonl --controls ../real-controls-final.jsonl \
  --command-seal ../real-command-seal.json --output ../real-qualification.jsonl
```

The command seal is a separate predeclared evidence file in the return bundle.
The qualification's `--case ID` filter can repeat a distinct assertion without
reinterpreting a failing full run. A comparison discrepancy remains visible in
the original full receipt.
