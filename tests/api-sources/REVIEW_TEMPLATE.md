# Independent API corpus review

Status: pending. This blank template is not review evidence.

- Reviewer name/handle and relationship to implementation:
- Date, detector commit, manifest hash and commands:
- Reviewed source files, excluded spans and reason:
- All emitted candidates reviewed? Missed operations searched for?

| Source span | Proposed label | Reviewer operation/family | Purpose (test/production/unknown) | Review action and rationale | Confidence | Agreement/resolution |
|---|---|---|---|---|---|---|

Include references/non-operations and extra or missed findings. Keep unknowns
explicit. Distinguish discovery, review routing and recommendation correctness.
Record disagreements before adjudication and link the resolution. Keep precision
and false-recommendation fields null until the evaluation scope is fully labeled.
These development files cannot become an untouched holdout after detector tuning.

Use `current.json` or a fresh evaluator report: inspect all `reviewCandidates`
and `negativeSites`, and search the source for missed operations. All decisions
start null; generated candidate records are not independent labels. Record the
manifest SHA-256 and detector commit before reviewing.
