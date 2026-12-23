# Explanation vocabulary and scope

The explanation is a deterministic projection of the validated PolicyDiff v2 model. It does not alter comparability, scores, findings, review decisions, or evaluator scope. It never counts settings as unique sites or migrations.

| Input state | Observed populations | Direction | Paired transitions | Explanation |
|---|---|---|---|---|
| Detailed, comparable, complete sides, unequal row counts | Before/after count (including a genuine zero) | Actual v2 delta only | Only explicit v2 site rows | Unequal row and setting counts; comparable distribution change |
| Detailed, comparable, equal distributions | Equal measured counts; empty row set means no visible rows | Zero for visible comparable rows | Explicit site transitions may still exist | No unequal visible rows, not proof of no changes |
| Detailed, limited, both sides available (complete or partial) | Independent visible populations, not a matched population | Null only | None | Count inequalities are visible but no direction inferred |
| Detailed, limited, one side unavailable | Only known side; structural zero on unavailable side is not measured | Null only | None | Unavailable rows, not unequal observed counts |
| Both sides unavailable | No visible rows | None | None | Evidence unavailable |
| Restricted | Policy detail suppressed | None | None | Inventory totals only; all policy families limited |

Incompleteness is distinct from aggregate-only matching. A partially scanned inventory may still carry a comparable TLS subset if the existing contract permits it; do not invent or globally suppress that comparator result. A zero inventory count can carry nonzero TLS rows. Different project roots prohibit comparable directional changes. Aggregate mode alone does not prohibit all comparison (e.g. TLS when evidence profiles match); it cannot carry explicit paired site rows. Unknown and omitted values are separate visible row categories, not safe defaults. Bins can coexist for one descriptor.

- Inventory observations are the source report count; these are not counts of distinct vulnerable callers.
- Comparable/changed/limited families count the existing section statuses; they do not count affected settings.
- Distribution rows are value bins. Unequal rows require both sides available and unequal visible before/after counts. Unequal settings group by the exact ordered tuple (family, provider, operation, context, setting), with no aggregation across families or descriptors. A disabled bin declining and an enabled bin rising are two unequal rows of one setting.
- Paired transition rows count the explicit v2 site-change bins, not their multiplicities, migrations or unique sites. Paired settings count their descriptors separately from unequal settings; the sets can overlap. Equal distribution counts may conceal paired transitions.
- Unknown/omitted row counts overlap other categories by design. Unavailable rows have at least one unavailable side; unmeasurable rows have null delta. These are not additive partitions.
- Detailed local grouping uses only validated rows; no raw file names, paths, source text or invented site identity. Count-only summary export remains unchanged. Explanation JSON 1.0 is a separate, opt-in count-only envelope; a closed schema and semantic reader validate its own arithmetic. That does not authenticate an original comparison; always verify it against the source folder.

Filter predicates compose by intersection. Legacy changes-only keeps all null-delta rows as before, as well as nonzero delta rows. Unequal-only shows only unequal visible populations and never treats a structural missing-side zero as measured. Paired transitions remain independent of either row filter, subject to selected family/status. The latter filter removes sections with neither displayed rows nor paired transitions; an empty filtered view does not imply no evidence. Global interpretation and coverage warnings always reflect the full validated model.

Unsupported conclusion: “The application hardened two callers.” Supported replacement: “Across different roots, two visible JWT value-bin counts differ, representing one setting descriptor. Because direction and site continuity are unsupported, investigate source and runtime behavior before deciding whether protection changed.”
