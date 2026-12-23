# Verify mixed consumer evidence offline

With existing project dependencies and Python 3.11+, use a fresh output path outside this checkout:

```text
python -I -S -B scripts/test-mixed-coverage.py --output /path/to/new/emx.json
python -I -S -B scripts/test-mixed-coverage-transport.py
```

On Windows, use a fresh full path such as one in a disposable directory under your user temporary directory. No path is automatically created outside the test's disposable workspace. Do not use a real project, service credentials, URL endpoints or reserved fixtures. The scanner receives source text as data; nothing in an inspected project is imported or executed.

| Scope | Required evidence |
| --- | --- |
| EMX01–08 | Both existing analyzer projections, actual mixed CLI, saved inventory and restricted JSON accepted by installed Ajv; exact declared site fields and counts, redaction and no applied approvals |
| EMX04/06/08 | Installed in-process Next POST with real multipart uploads, checked web reader and four projections; no Python or cross-upload TLS attribution |
| EMX06 | A valid partial report, with unaffected typed Python observations and supported TLS observations preserved despite malformed Node source |
| Harness controls | Negatives for duplicate or missing records, bad JSON/UTF-8, contradictory exits, validator failure, process timeout and wrong scope; no scanner behavior credit |

A clean run uses code 0; semantic mismatch uses 1; skipped/unusable work takes precedence at 2. Individual result records distinguish the cases. A syntactically invalid project may yield a valid partial report. A process failure without such a report is not equivalent. If installed tsx, TypeScript, Ajv or Python cannot operate, do not infer a negative detection. If only Next is missing, the three cases requiring its handler cannot pass; unrelated CLI and projection checks continue.

The runner's fixture and entrypoint hashes identify its raw output. Use the verified development launcher to bind all scoped helper/parser files, baseline/delta bytes and arguments to a revision before importing that output. Do not treat local hashes as signatures or equate a reader/transport pass with a new detection behavior. Older evidence formats remain separate historical data. Neither source inventory nor these development checks establish actual TLS negotiation, deployment state or complete migration.
