# Review Desk: explain observed counts

Open a newly generated local ReviewPair folder's trusted `review.html`, choose its verified `comparison.json`, and read the first-screen explanation.

- Equal inventory totals and unequal observed counts are separate facts. The number of unequal distribution rows counts value bins; **distinct setting groups** count family/provider/operation/context/setting combinations. Neither measures migrations or changed sites.
- Select **Show unequal observed counts** to reset family/status and show the bounded unequal rows directly; details expand automatically. The checkbox is independent of the original **Changes only (keep unmeasurable rows)** filter. Both selected means intersection, with explicit paired rows retained regardless of unequal/changes-only filtering.
- Reset filters to view all nine families and all row values, including unknown and omitted. An empty selection is not evidence of no differences. Global verdicts and coverage warnings never depend on filters.
- The aggregate-only notice rules out site continuity. The incomplete/lost coverage notice is separate; observed populations cannot establish completeness. A row's numeric zero is displayed only when its side is available; an unavailable side is not a measured zero. Null delta remains **Not inferred**. Neither a count difference nor an equal histogram establishes runtime behavior or hardening.
- Explicit local summary download retains the existing count-only format; detailed setting names or values are never included. Restricted inputs hide detail, including after a prior detailed import. Clear removes visible results, invalidates pending loads, resets filters and revokes summary URLs; memory erasure and deletion of an already downloaded file are not guaranteed.

## Existing folders and integrity

PolicyDiff v2 and count-only summary contracts remain unchanged, but trusted viewer bytes change. Verify an older folder with the explicitly trusted reconstructed checkout that generated its viewer; the new verifier deliberately rejects old viewer bytes even when public digests are consistent. Do not execute programs or HTML from an untrusted folder and do not overwrite an old manifest to make verification pass. Use the exact prior source and runtime when necessary; if it is unavailable, describe old-folder integrity as unverified. Build a fresh viewer from the current trusted checkout outside source, then independently validate/reopen the old comparison with its strict reader. An old comparison is still inert data, not permission to run its HTML.

```sh
node scripts/build-review-desk.mjs /tmp/fresh-review.html
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/review-desk-register.mjs scripts/test-explain-viewer-compat.ts /absolute/trusted/prior/checkout
node scripts/test-review-desk-ui-adapter.mjs
```

The compatibility test uses only the trusted prior builder and verifier, current readers and a synthetic comparison, never executes prior viewer HTML, and removes both scratch folders. The DOM adapter executes the generated first-party bundle, not a real browser. Use the installed offline Chromium harness for actual keyboard, viewport, zoom and download evidence; report absent capabilities as skips.
