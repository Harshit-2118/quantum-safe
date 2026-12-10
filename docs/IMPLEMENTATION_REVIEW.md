# Implementation-team review and holdout reservation

December 11, 2026. Independent review remains **pending**. The implementing agent
inspected source around all 189 emitted candidates in the preserved
[before report](../tests/api-sources/review-before.json). The separate
[review record](../tests/api-sources/implementation-review.json) contains one entry
per original candidate, with pinned source, span, source line, disposition,
purpose, rationale and before/after routing. Its baseline report hash is checked.

| Disposition | Candidates |
|---|---:|
| Operation attempts/configurations with bound flow | 100 |
| Algorithm configuration requiring purpose review | 34 |
| References | 52 |
| Type metadata | 2 |
| Incorrect algorithm-family match | 1 |

The fixes downgrade 39 reference/metadata review warnings to inventory-only and
remove one incorrect family match: JWT HS256 inside `A128CBC-HS256`. The remaining
149 candidates retain their assessment. References remain visible for triage;
the current queue has 188 candidates. Switch labels, diagnostic strings, vector
filenames and inspected Python type/key-format metadata no longer create these
review warnings. Bound source API calls remain reviewable; input validity and
runtime execution are not inferred. Generic strings and unresolved algorithm
configuration are not automatically declared harmless.

The review is not independent ground truth or an exhaustive missed-operation audit.
Test fixtures, provider checks and invalid-input tests are operation attempts,
not successful runtime protection or production vulnerabilities. Recommendation
accuracy and discovery precision remain unmeasured/null. The original generated
reviewer decisions remain blank; the authored implementation-team record is separate.

Regression tests cover the reviewed contexts, retention of actual RSA generation,
retention of an explicit `algorithm='ssh-rsa'` signing argument, the HS256 boundary,
all 189 record identities and source lines, and a metadata-only disjoint holdout.
Existing selected API matches remain 32/32 and negative spans 17/17.

Four new repositories are pinned in the [holdout manifest](../tests/holdout/manifest.json).
Only commit metadata was fetched. Their source has not been downloaded, inspected
or scanned in this work; labels/results remain null. The
[opening protocol](../tests/holdout/README.md) requires an independent reviewer,
frozen detector and rubric before access. This starter reservation does not fulfill
the full Q2 project/sample-size or Q4 independent accuracy gates.
