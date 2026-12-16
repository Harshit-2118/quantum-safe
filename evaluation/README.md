# Frozen evaluation tooling

Independent review: pending. Holdout: reserved and unopened. No real holdout
results or labels are shipped here. `freeze.json` pins detector `53c9027`; the
reporter code is separately hashed because it was added afterward.

```sh
npm run evaluation:freeze -- --check
npm run test:evaluation
npm run evaluation:report -- --input evaluation/synthetic-example.json --output example-report.json
```

The example contains invented source identities and pending review; the resulting
metrics are null. `synthetic-example-report.json` demonstrates that state, not
scanner accuracy. The test suite exercises completed synthetic fixtures with known
counts and rejects malformed/stale runs without touching holdout source.

For input fields, scoring rules, opening gates, limitations and contamination
handling, read [the protocol](../docs/EVALUATION_PROTOCOL.md). Report review routing
separately from discovery, retain unknowns, and use per-language/family results.
The reporter groups predictions using adjudicated label IDs; matching spans to
labels is a separate, reviewed task. A supplied complete/independent declaration
is an operator attestation, not something this program can independently verify.

`evaluation:freeze -- --create --commit <full-commit>` is for explicitly creating
a new experiment. It replaces this manifest: preserve prior experiments, identities
and results first. Never regenerate it merely to make an unexpected hash change
pass. The checker verifies pinned Git objects and reporter/protocol files; it does
not assert the current working tree is a clean checkout of the detector. Run the
detector separately from the pinned checkout and retain runtime/artifact evidence.

The active reservation is 20 Python plus 20 JS/TS projects. The original four-pin
experiment is preserved in `archives/reservation-01/`; its reporter code is at
commit `be42665`. Expanding the reservation changed the freeze identity, not the
detector. Synthetic examples use the new identity; no holdout results were created.

The [independent reviewer handoff](reviewer-handoff/README.md) covers all 40 pins
with blank templates and an opening/blind-labeling/reconciliation workflow. Run
`npm run evaluation:handoff -- --check` and `npm run test:handoff` to validate the
prepared packet without fetching source. Nothing is assigned or sent by these tools.

A [development-only calibration exercise](calibration/README.md) lets a future
reviewer practice labeling before any holdout access. Its answer key is proposed
by the implementation team; no session or independent result has been recorded.

[Reviewer outreach drafts](../docs/REVIEWER_OUTREACH.md) introduce the project and
bounded development calibration scope. They are prepared text only: no recipient
has been contacted, assigned or represented as an independent reviewer.
