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
