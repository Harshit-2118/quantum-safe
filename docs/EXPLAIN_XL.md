# Explain XL — development and review index

## Which command?

- **Local development:** `npm --silent run explain:doctor -- --python ABSOLUTE_EXECUTABLE --out-parent EXISTING_DIR --json`, then `npm --silent run review-pair -- --demo --python ABSOLUTE_EXECUTABLE --out NEW_DIR --detailed --json`.
- **Review a prepared result:** `npm --silent run explain -- NEW_DIR --detailed`. For a bounded count-only contract use `--json`; add `--closed-only` only to explicitly omit installed Ajv. The terminal and viewer distinguish unequal visible counts from justified directional changes.
- **Independent review:** use the separately reviewed offline `scripts/review-explain.py intake` against the result ZIP and trusted supplied baseline ZIP; then `summarize` a fresh verified receipt against the historical reference. Never execute downloaded archive tools. Run focused on known scoped development changes and strict on immutable candidate bytes before a release decision. See [review tool](REVIEW_EXPLAIN_TOOL.md).
- **Full installed gate:** `python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ABSOLUTE_FRESH_EXTERNAL_FILE`. The validated current workflow ledger records child execution once: mapped legacy gate rows identify their shared execution. An unresolved child is not a passing workflow. Keep the 101 workflow IDs separate from the development behavior registry.

## Evidence and disclosure consistency

| Evidence | Terminal default / JSON explanation | Explicit detailed local text / viewer | Count-only summary / verified folder |
|---|---|---|---|
| Equal inventory, unequal bins | Counts and distinct setting groups, not migrations | Before and after bins; null means direction not inferred | Summary omits settings; comparison file retains only closed detailed evidence |
| Distinct roots or incomplete evidence | Limited families and aggregate / coverage caveat | Null direction; no synthetic matched sites | Same disclosure mode, no new identity |
| Equal distributions but paired transitions | Separate transition-row and setting counts | Show only validated explicit transitions | Summary counts only; no identifiers |
| Restricted | Detail suppressed; zero disclosed rows is not measured absence | No settings or selected detail | Restricted comparison stays restricted after filters/export |
| Unknown, omitted, unavailable | Separate measured/limited context | Unknown or omitted not safe; unavailable side not observed zero | No source snippets, paths, arbitrary values or action decisions |

A historic 3→3 synthetic example had one each of PBKDF2 API, PyJWT API and SHA-256 inventory observations per the supplied Windows audit. These are **three inventory observations**, not three policy settings or applications. An actual constrained CPython replay of the Python-only component gives one PyJWT API observation. Regex-only JS and TS in the inert PBKDF2 sample can observe SHA-256 without a parser; no claim that the PBKDF2 call was bound. The all-capable Node parser evidence is historical, not fresh. If Python syntax is unavailable, explicit doctor/coverage status tells the reviewer to select the existing supported Python; missing Node syntax requires the locally installed TypeScript/tsx stack. Never infer improved security from a smaller inventory.

Illustrative worksheet, all states pending: JWT identity (distinct roots, require evidence of same scopes), parser coverage (compare observed analysis), configuration (inspect the actual signature-check option and caller), runtime (verify enforcement independently). Restricted example: all four remain pending, details intentionally withheld. This is not a review decision.

## Development decision record

- Shared explanation operates only on the validated v2 model. Keep v2 comparator, scanner rules, scores, review state and frozen labels unchanged.
- A new viewer build is byte-identical across inputs; an old folder verified by a trusted old checkout can have a different viewer hash. Do not rehash or execute untrusted old HTML. Verify with that old trusted checkout, then locally build a fresh viewer and choose the validated comparison.
- Strict final verification admits no local reuse. Use the explicit installed schema check `node --import ./scripts/review-desk-register.mjs scripts/test-explanation-ajv.ts --historical ABSOLUTE_HISTORICAL_JSON` only with the trusted supplied sanitized fixture; it does not grant native scanner credit. Focused deterministic stdlib reviewer checks can reuse only an explicitly owned cache with full identity; all scanner/race/browser/unknown/shared changes rerun. Compare receipts by equivalent scope; historical Windows is not current Linux evidence.
- Human review, installed-stack execution on the revised source, and a working isolated browser are required for release-level confidence. This sprint's test outputs preserve skips, alternate validation and simulation separately.
- Rollback product changes by reversing the incremental patch in a disposable reviewed copy. To remove only the optional reviewer, revert its files/tests/docs and its scoped gate wiring; clear only explicitly owned digest cache files. Never modify the accuracy freeze or remove someone else's output.
