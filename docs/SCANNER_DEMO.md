# Two-minute scanner walkthrough

**Just trying the scanner?** [Run the no-clone smoke test](phase12/FIRST_RUN.md) on seven bundled development files. It requires no evaluation data or npm installation.

Install first using [the quickstart](INSTALLATION.md). This walkthrough evaluates
the scanner against pinned public source; it does not migrate a deployed app.

1. Run `npm run evaluate:real -- --output benchmark.json` with Python available
   (set `QS_TEST_PYTHON` if its executable is named `python3`). Read the short console
   summary, then inspect the JSON `metrics`, `operations` and `findingSites`.
2. Open the Requests case's pinned `sourceUrl`. Its SHA-512 construction at line
   203 was missing in [the baseline](../tests/real-sources/baseline.json). The current
   scanner discovers it. Overlapping generic/API rules count once per algorithm/line.
3. Read its assessment: inventory-only. Discovery of a digest does not prove a
   vulnerability or require migration. Compare Django's cache MD5 with Requests'
   authentication MD5; both set `usedforsecurity=False`, yet purpose still needs review.
4. Run `npm run test:quality`. It checks source integrity, selected-call discovery,
   web/CLI JS/TS syntax consistency, conservative parser fallback and inventory-only
   SHA-512 behavior, including Python aliases and constructed algorithm names.

For a local project, run:

```sh
npm run scan -- /path/to/project --python-syntax python3 --format json --output inventory.json
```

Use your Python executable/path on Windows. Read coverage and unresolved analysis
before deciding what to change. Exit 2 means incomplete coverage/error. Share only
an intentionally redacted export as described in [Reports and actions](REPORTS_AND_ACTIONS.md).
No secrets or private app source are included in this benchmark report.

The demonstrated outcome is a verified scanner inventory fix on public source.
Independent accuracy and a genuine deployed PQ migration are still pending.
See [coverage, limitations and the quality gates](SCANNER_QUALITY.md).
