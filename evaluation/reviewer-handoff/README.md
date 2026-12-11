# Independent reviewer handoff - prepared, not started

Independent review is **pending**. Nobody is assigned by this packet, it has not
been sent to a reviewer, and no holdout source has been fetched, inspected,
scanned or labeled. `projects.json` covers all 40 pinned repositories (20 Python,
13 JavaScript, seven TypeScript intended source scopes). Pinned source links are
navigation aids for a future authorized reviewer; generating them does not open them.

The [frozen protocol](../../docs/EVALUATION_PROTOCOL.md) is authoritative. This
handoff explains how to follow it; it does not amend its scope or metrics. The
packet pins the freeze ID, detector commit, protocol and holdout hashes, label
schema, these instructions and each repository commit. A protocol change requires
a new experiment identity, not an informal change to these instructions.

## Before any source access

1. Nominate a reviewer who did not implement or tune the detector, and an adjudicator
   for unresolved disagreements. Record relationships, conflicts, prior familiarity
   and prior access honestly in a copy of `intake.template.json`; do not predeclare
   independence. CI cannot verify these claims. No appointment or outreach occurs here.
2. Reviewer and project owner accept the frozen scope, source-file exclusions,
   operation definition, family ontology, negative-context rubric and sample gates.
   Record acceptance evidence and explicit source-access authorization first. The
   current packet supplies neither authorization nor a completed acceptance.
3. Run `npm run evaluation:freeze -- --check`,
   `npm run evaluation:handoff -- --check`, and `npm run test:handoff` in a clean
   tooling checkout. Keep hashes and the packet ID. Use detector commit `53c9027`
   separately when the approved experiment eventually runs; the tooling checkout
   is not proof of running that detector revision.
4. Copy templates into a separate reviewer workspace. Never fill or overwrite the
   committed skeletons. Record every source/output access in the access log. Do not
   fetch source, follow source links or run the detector merely to validate this
   handoff. Check exact upstream licensing before copying source later.

## Blind labeling phase - only after the opening gate

- Fetch the exact approved commit, never a moving branch. Record license review,
  access evidence, source/archive identity and the complete file inventory with
  UTF-8 source-byte hashes, lengths, exclusion rules and reasons. Include unsupported
  in-scope source; do not drop it because the detector cannot model it. Intended
  language tags are not independently verified source coverage.
- Label source before seeing detector output. Use the [rubric](RUBRIC.md), draft
  row and label-set templates. Include every in-scope operation and negative
  contexts; search for missed operations independently of the scanner. Different
  same-line calls need separate non-overlapping spans. Preserve unknown purpose.
- Freeze the exact file-list and blind-label hashes, reviewer, timestamp and
  disagreements before releasing detector output. Validate completed rows with
  `label-row.schema.json`; the all-null draft intentionally fails that schema.
  Schema validation is structural, not independent adjudication or complete coverage.
- A reviewer cannot know source coverage/family quotas from repository names alone.
  Document shared dependencies/implementations and selection bias. Forty reserved
  names do not complete Q2 operation/negative quotas or establish statistical
  independence. If a target is unsuitable, log it; do not silently replace it after
  seeing results. Preserve the reservation and pre-register any amendment.

## Frozen scan and reconciliation - a later, separate phase

1. Only after blind labels are frozen, run the approved detector checkout/configuration.
   Retain Node/Python versions, clean-checkout evidence, lockfile, source file list,
   exact command and raw-report SHA-256. Do not execute target application code.
2. Map **every emitted candidate**, including references and unknowns, to a frozen
   label ID using `candidate-map.template.csv`. Collapse overlapping rules at the
   same construction; do not collapse distinct operations on one line. Reference
   false positives also need labels; unmatched candidates must not be discarded.
3. Preserve initial decisions. Record missing labels or disagreements separately in
   `disagreements.template.csv` with both decisions, evidence and adjudication.
   Any post-output label amendments require a versioned delta and visible rationale;
   they cannot be represented as initial blind labels. If the blind dataset was
   incomplete, keep coverage/review pending and disclose the limitation.
4. Convert reviewed rows and mappings to the frozen reporter input described in the
   protocol. A `resolution` is the detector's evidence, not a declaration of valid
   runtime cryptography. Keep absent actions/unknowns explicit. Completed independent
   review, clean checkout and coverage are declarations backed by artifacts, not
   flags to turn on to obtain scores. Pending review leaves metrics null.
5. Run `evaluation:report` on JSON only. Report TP/FP/FN, precision/recall intervals,
   per-language/family results, unknowns, family disagreements and advice errors
   separately. Review weakest groups and sample counts; no overall 95% certification
   or PQ-protection claim follows from this packet or from passing CI.
6. If results guide a detector fix, preserve the first result, log contamination,
   move that repository to development and reserve a fresh untouched repository.

## Included files and current state

| File | Purpose | Current state |
|---|---|---|
| `projects.json` | All pinned assignments and evidence slots | 40 unassigned, pending, no access |
| `intake.template.json` | Independence, acceptance and authorization evidence | Null declarations |
| `labels.template.json` | Per-project blind-label envelope | Empty draft |
| `label-row.template.json` | Reporter-compatible label fields | Null draft; not a completed label |
| `label-row.schema.json` | Completed-row structural contract | Frozen family enum; no real labels |
| `file-inventory.template.csv` | Complete source/file scope and exclusions | Header only |
| `access-log.template.csv` | Source and detector-output access history | Header only |
| `candidate-map.template.csv` | All emitted predictions to adjudicated labels | Header only |
| `disagreements.template.csv` | Separate decisions and resolution trail | Header only |

`evaluation:handoff -- --write` regenerates metadata/template skeletons only. It
replaces draft files; reviewer submissions belong elsewhere. `--check` fails if
identities, pins or draft states change. It does not prove no access occurred
outside these records. No source download or scan functionality is provided.
