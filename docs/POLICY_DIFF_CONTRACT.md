# Detailed comparison contract (v2)

The opt-in command is:

```text
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE.json AFTER.json --policy-diff
node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE.json AFTER.json --policy-diff --text
```

Omitting `--policy-diff` still returns the existing v1 comparison. Both detailed forms validate the two inputs using the existing scanner report validator. Inventory-to-restricted comparisons are rejected. With `--output NEW.json` the file is saved only when the complete result is valid, without clobbering old files; the destination filesystem must support hard links. Valid comparisons, even if inconclusive, exit 0. A rejected report or output exits 2 and does not reveal the supplied paths or file contents.

## How to interpret a result

- **Observed distribution changed:** At least one permitted histogram bin changed under comparable scanner-reported family coverage. For example, `trust-chain=disabled` going from 2 to 1 is a population difference, not a paired transition or proof of remediation.
- **Comparable distribution unchanged:** The measured bins agreed. Same-count bins can hide swapped values between sites.
- **Coverage changed:** At least one side lost a supported analysis scope, or the covered populations differ. Before and after counts are retained only as observations from their respective scopes; the delta is null.
- **Insufficient evidence:** The detail is unavailable or comparability cannot be established. A zero in a bin whose side is tagged `unavailable` is a placeholder, not a measured zero; text renders it as “unmeasured”. A measured empty family, by contrast, has comparable coverage and no rows.

One consumer can contribute several settings. Sum only observations of an individual setting where applicable; the sum of all bins is not the number of findings or unique sites. Source TLS uses closed consumer, role, invocation-context, confidence and setting labels, separate from ordinary inventory. Direct and uncalled forms are grouped when indistinguishable. The lexical declaration and explicit invocations are different contexts, not evidence of multiple network connections. TLS compares no sites across inputs.

Closed JWT, password, KDF, AES and PyNaCl facts follow the provider projection already allowed by the inventory. A numeric source property is not always an effective setting, and a larger value is not a universal improvement. A transition to unknown can be loss of information. If two source-bound locations have the same existing identity, exact unique source coordinates, and compatible admitted scope, a section may report an anonymous count of matched setting changes. It never prints the coordinate, the ID, or an operator decision.

Full metadata-only inventories may expose distributions only: no ordinal alignment or identity inferences. Different roots, tool/rule versions, profiles, known source file sets, omitted scopes and mismatched settings can prevent directional claims. For TLS, independent comparable language coverage can preserve a measured slice even if the ordinary inventory is incomplete elsewhere. Restricted JSON has no setting facts and this command cannot reconstruct them. Its ordinary v1 aggregate summary remains available.

## Consumer and operational checks

- JSON shape: `schemas/policy-diff-2.0.schema.json`; use `readPolicyDiff` for ordering, totals, membership, and cross-record checks not captured by the shape alone.
- Drift: `node node_modules/tsx/dist/cli.mjs scripts/generate-policy-diff-schema.ts --check`.
- Fast pure checks: `node node_modules/tsx/dist/cli.mjs scripts/test-policy-diff.ts`.
- Installed pipeline: `python -I -S -B scripts/test-policy-diff-cli.py` (uses local tsx, Python and Ajv; no fixture is executed). If they are unavailable, do not interpret the missing gate as a clean negative.

Each input is subject to the existing 8 MiB, depth, token and 3,000-location caps. The detailed view caps per-family bins at 16,384, total rows at 24,576, per-setting multiplicities at 3,000, and the final bytes at 8 MiB. Failures do not publish a successful file. No path named *inside* either report is opened. There is no new viewer, network activity, site approval or readiness score. To roll back, omit the opt-in flag.
