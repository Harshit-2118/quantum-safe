# Compare two existing reports locally

Run from the scanner checkout with its existing installed dependencies. The command does not rescan a project or contact a service.

```text
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE.json AFTER.json
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE.json AFTER.json --text
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE.json AFTER.json --output NEW.json
```

Give it two inventory 1.13 reports or two restricted reports derived from 1.13. Mixed formats are refused. Use the same intended project and scan configuration; a report's project label is not independent proof that its producer inspected the intended source. Exit 0 means a valid comparison, including aggregate-only results. Exit 2 means refused input or output, with no successful report. The output path must be new and must support hard links for atomic, non-overwriting publication. With no output path, redirect stdout yourself if desired. Ordinary scanning, report formats and CI thresholds are unchanged.

| Output | Meaning |
| --- | --- |
| Appeared / no longer observed | A catalog observation appeared or was absent at a comparable source site in a file positively represented on both sides. Absence is not a fix, a review or a security result. |
| Persisted / changed evidence | An unambiguous source-bound site occupied the same report-relative path, line, column and closed catalog bucket. Compare recognized static evidence, not source text or hashes. It is a **site** observation, not proof that the underlying code or runtime is unchanged. |
| Unmatched | Opaque IDs/ordinals, version or configuration changes, missing coverage, disjoint files, disjoint candidate sites, ambiguous repeated sites, or unmodeled evidence prevent a reliable individual comparison. Equal rule names on different lines do not establish continuity. |
| Aggregate | Counts by report, with observations separate from distinct algorithm buckets. Counts can change when coverage, rules or configuration change. Two restricted reports do not establish project or site identity; two metadata-only inventories do not grant continuity. The metadata counters are fixed at zero in v1. |

A public-safe example of a restricted result (with one fewer observation):

```json
{
  "schemaVersion": "1.0",
  "format": "quantumsafe-comparison",
  "mode": "aggregate",
  "reasons": ["restricted-input"],
  "before": { "observations": 3, "algorithms": 2, "filesScanned": 2, "incomplete": false },
  "after": { "observations": 2, "algorithms": 2, "filesScanned": 2, "incomplete": false },
  "counts": {
    "appeared": 0, "persisted": 0, "changedEvidence": 0, "metadataMatch": 0,
    "metadataChanged": 0, "noLongerObserved": 0, "unmatchedBefore": 3, "unmatchedAfter": 2
  },
  "observationDelta": -1
}
```

Comparable locations still use scanner-reported context, not executed behavior. Version, profile, parser or scope changes can make two numbers incomparable. A complete-to-partial run is explicitly labelled `coverage-lost`; unknown direction is never upgraded to remediation. The comparator does not read source or follow paths from the reports, evaluate review notes, transfer an action, or compute a readiness score. Output contains no site names or IDs; aggregate counts can still identify a small project and are not guaranteed anonymous.

Inputs are capped at 8 MiB per file and 3,000 finding locations per report, with bounded JSON nesting and members. If valid files exceed these limits, use smaller scoped report pairs. Verify the committed output schema with `node node_modules/tsx/dist/cli.mjs scripts/generate-comparison-schema.ts --check`; downstream code should also use `readComparison` to validate cross-field totals. For the installed pipeline run `python -I -S -B scripts/test-report-comparison-cli.py`. No new dependency or report migration is required; rollback is simply to stop using the opt-in command.
