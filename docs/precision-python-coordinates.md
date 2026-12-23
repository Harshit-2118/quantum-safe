# Python display and analyzer coordinates

A source finding's **display location** is its one-based line and Unicode UTF-16 code-unit column. LF and CRLF delimit logical lines; a tab is one code unit, not a visual tab stop. Older findings without a column retain that omission. The regex scanner uses JavaScript string offsets. CPython AST offsets are UTF-8 byte offsets: the worker decodes the line prefix and converts it to UTF-16 units. An AST call span is start-inclusive/end-exclusive. An independently recorded call-start anchor is not the same thing as the lexical member or algorithm selector token displayed by a merged finding. The same-pass `boundSourceSites` sidecar maps output ordinal to that call start.

For fixed digest constructors, lexical merging is limited to the callable name/member token; for dynamic `hashlib.new` and `hmac.new` it is limited to the known explicit algorithm selector token. Complex selectors without one supported token produce a separate bound finding at call start. A lookalike in nested calls or message/data does not inherit the outer binding. Other operation families keep the existing merge contract. No call is executed.

Existing source-bound CLI identity uses the file, lexical match, line hash and occurrence ordinal; development and metadata identities also include displayed coordinates. A true lexical member/selector location and its identity remain unchanged. When an earlier misleading text attachment is corrected, source-bound review evidence changes; the old review is stale. An untyped digest may retain the same restricted metadata-only fingerprint, but a metadata match is never approval and cannot authorize the corrected operation. The same source bytes still participate in the source-bound evidence fingerprint. A historical deserialized review is not proof of fresh source analysis.

CLI JSON inventory carries display line/column, source context and data flow; its legacy location is not rewritten to the call start. Web JSON likewise carries legacy finding locations. SARIF now supplies explicit `utf16CodeUnits` and a positive safe-integer `startColumn` when present; a missing or invalid column stays omitted. SARIF fingerprints are unchanged. Legacy CSV headers remain line-only; CBOM is an algorithm aggregate, not a per-call location format. Parser coverage and installed CLI validation must be measured separately.

Offline checks from scanner root:

```sh
node --import ./scripts/pq-test-register.mjs scripts/test-precision-python-coordinates.mjs /absolute/path/to/python
node --import ./scripts/pq-test-register.mjs scripts/test-precision-python-digest-selection.mjs /absolute/path/to/python
```

These checks use CPython AST plus Node's type stripping and a local resolver; they do not claim installed tsx, TypeScript, Ajv or browser coverage. They include nested/same-line, multiline, UTF-8/UTF-16, astral, tabs and CRLF positions; misleading tokens, stale review evidence, malformed export columns and export compatibility.
