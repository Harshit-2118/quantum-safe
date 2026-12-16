# Reviewer calibration - development cases only

Status: prepared, no reviewer assigned, independent review pending. The holdout
remains unopened. These eight original MIT-licensed synthetic snippets were written
for calibration; no source, labels or detector output from the 40 repositories
was used. They are development material and must never enter an untouched holdout.

Give the reviewer this README, `cases/`, `manifest.json`, a copy of
`worksheet.template.json`, and the existing source-labeling rubric and row schema
in `../reviewer-handoff/`. Keep the facilitator directory separate during the
first pass. The answer key is public in this repository: technical blindness is
not enforced. Ask the reviewer to disclose prior access honestly; do not describe
the exercise as blind if they saw the key or detector output.

1. Record reviewer identity and prior answer-key exposure in a worksheet copy.
   Leave the committed blank worksheet intact. No acceptance or independence
   declaration has been made on the reviewer's behalf.
2. Read each snippet as source, without importing or executing it. Identify crypto
   operation attempts and algorithm-bearing references. Include unsupported or
   ambiguous calls. Generic provider imports alone need not be separate labels;
   additional reasoned reference labels are welcome and should be discussed.
3. Fill reporter-compatible label rows: id, `synthetic/calibration` repository,
   relative case path, manifest source SHA-256, half-open UTF-8 byte offsets,
   language, frozen canonical family, operation/reference, expectedAction,
   purpose and rationale. Preserve unknown family/purpose/action. Use separate
   callee spans for distinct operations; do not equate a keyword with execution.
4. Record questions and confidence separately in the worksheet. Do not run the
   detector to discover the intended answer. Preserve and hash the first worksheet
   before discussing the proposed key. This is a practice process, not an attested
   independent result.
5. Discuss disagreements with a facilitator. Preserve both original decisions,
   evidence and the agreed interpretation; leave unresolved questions explicit.
   A defensible alternative is not automatically wrong because it differs from
   the implementing agent's proposal. Never edit the initial worksheet to make it
   appear that agreement existed before discussion.

The cases exercise several separate judgments: discovery versus purpose, source
configuration versus valid runtime behavior, reference metadata versus active
operations, and unknown provider identity. Merely using classical cryptography
does not establish a justified replacement. Invalid-input tests and decorated
bodies remain source attempts, not deployed vulnerabilities or verified protection.

Readiness to proceed is a human decision: can the reviewer explain these
distinctions, use byte spans correctly, preserve uncertainty, and document
disagreements? Do not set a numeric agreement threshold or claim precision/recall
from these eight synthetic snippets. If the exercise exposes a protocol ambiguity,
resolve it explicitly before any holdout access; changes to the frozen protocol
require a new experiment identity. Completing calibration does not authorize
opening the holdout or satisfy independent evaluation.

`npm run test:calibration` checks fixture integrity, draft state and proposed-key
schema/spans with synthetic data only. Python syntax is also checked with AST
parsing in Linux CI. The checks do not execute snippet bodies or mark a reviewer
complete. Proposed labels, imports and crypto calls are never used as evidence
that the target applications run successfully.
