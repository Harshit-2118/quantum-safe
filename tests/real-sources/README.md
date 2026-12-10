# Pinned real-source development inputs

These files are unmodified upstream source, used as scanner data. Do not import
or execute them. `manifest.json` identifies exact upstream commits and Git blob
hashes; the evaluator verifies the bytes before scanning. `.gitattributes` keeps
LF bytes on Windows and Linux. Original license text is adjacent to each file:

| Directory | Upstream | License |
|---|---|---|
| django-cache | django/django | BSD-3-Clause; copyright Django Software Foundation and individual contributors |
| requests-auth | psf/requests | Apache-2.0; includes upstream NOTICE, Copyright 2019 Kenneth Reitz |
| etag | jshttp/etag | MIT; Copyright 2014-2016 Douglas Christopher Wilson |
| cookie-signature | tj/node-cookie-signature | MIT; Copyright 2012-2024 LearnBoost and other contributors |
| oauth-sign | request/oauth-sign | Apache-2.0; original source/license and attribution comments retained; no upstream NOTICE found at the pinned commit |

The project MIT license does not supersede these upstream licenses. Files were
retrieved from the pinned GitHub sources on December 10, 2026. They are not installed
dependencies or evidence of the versions used by any application.

Labels are **agent-proposed and independently unreviewed**. The 12 selected labels
cover digest construction, not every cryptographic behavior or full repositories.
`baseline.json` records scanner `a443284` (Python 3.11.9 / TypeScript 5.9.3 locally);
`current.json` records the updated detector. Reports retain raw-site classifications
after deduplicating by algorithm/line, along with references outside the operation
labels. Precision, false migration recommendations and independent accuracy are
null because this starter does not establish them. Review routing/purpose labels
and a repository holdout are pending. Do not present 12/12 as general accuracy.

Regenerate the current report using:

```sh
npm run evaluate:real -- --check --output tests/real-sources/current.json
```

Set `QS_TEST_PYTHON` when needed. Preserve the historical baseline; do not overwrite
it with the current detector. See [the quality plan](../../docs/SCANNER_QUALITY.md)
for label review and holdout requirements.

The JS/TS increment `typescript-bindings-2` adds resolved binding evidence to
all three selected JS/TS constructions (two in etag, one in cookie-signature),
compared with zero at `bbb5bd3`. `current.json` now includes separate `javascriptFlow`
counters. Overall selected operation discovery stays 12/12; independent accuracy
and recommendation quality remain unmeasured.

`typescript-interprocedural-3` adds oauth-sign (146 lines) to the manifest. Its one
shared HMAC construction at line 4 has two selected algorithm-context labels:
HMAC-SHA1 linked to line 86 and SHA-256/HMAC linked to line 96. The expanded set has
14 algorithm-site labels across five files (1,067 lines), not 14 distinct physical
constructions. `interprocedural-baseline.json` was recorded with `5f36524` before
the detector change: 12/14 discovered. `current.json` records 14/14 after, including
the caller chains. `--check` also checks each expected caller line. The extra RSA
API in this source is outside the selected digest/HMAC labels; do not infer that
all cryptography in the file was inventoried. Preserve both historical baselines.
