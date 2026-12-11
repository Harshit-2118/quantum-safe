# Reserved repository holdout - unopened

The manifest reserves 40 exact commits: 20 Python and 20 JavaScript/TypeScript
intended source projects, using public commit-list metadata only.
No repository source was fetched, inspected, labeled or scanned during this work.
The repository-count reservation target is met. Q2 is not complete: operation
counts, negative-context quotas, crypto-family coverage, independence and labels
have not been established. Language tags state intended evaluation scope; they
are not source inspection or verified semantic coverage. Prior model exposure or
external contributors' prior familiarity cannot be established.

Do not download source, add fixtures, scan these repositories or tune rules against
them while the detector is under development. The automated gate checks metadata,
repository disjointness and the absence of source files in this directory. It
cannot enforce source access elsewhere; record all accesses honestly.

Before opening:

1. An independent reviewer accepts the scope and protocol; independent review is
   currently pending. Check exact upstream licensing before copying any source.
2. Freeze the detector commit, dependency lockfile, configuration, exclusion rules,
   operation-span definition, purpose/action rubric and supported-family scope.
3. Have the reviewer label full in-scope source, including negative contexts and
   missed operations, without viewing detector output first. Keep labels separate
   from development fixtures; publish source/label provenance and disagreements.
4. Run the frozen detector once under the declared protocol. Count all in-scope
   unknown/unsupported operations in recall; review every emitted candidate for
   precision, collapse overlapping rules by operation span, and publish per-language
   and family results, sample counts and confidence intervals. Report recommendation
   correctness separately from discovery. Do not infer accuracy from selected matches.
5. If results inform a fix, that repository becomes development data. Reserve a
   fresh repository before the next untouched evaluation claim. Preserve the first
   result and update access/contamination records, never silently reset status.

No labels, scores, source contents or accuracy results are present in this holdout.

The initial four pins are preserved. The prior reservation, freeze and protocol
are archived under `evaluation/archives/reservation-01/`. The expanded reservation
has a new freeze identity. Multiple libraries share organizations and dependencies;
40 repository names do not establish 40 statistically independent implementations.
Selection is purposive, not a representative random sample. Archive/fork status,
license eligibility and source language/family coverage await independent review.

The [reviewer handoff](../../evaluation/reviewer-handoff/README.md) contains draft
assignments and labeling/access/disagreement templates for all 40 pins. It is
prepared only: independent review is pending and source access is not authorized
by generating or checking the packet.
