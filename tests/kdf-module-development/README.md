# Cross-module KDF development source

Original MIT-licensed fixtures authored for scanner development. They are not
independently labeled ground truth and contain no holdout source. Never import or
execute these files as tests; scan their source only.

Each language has config Ã¢â€ â€™ app Ã¢â€ â€™ helper paths for an exported mapping and a
factory-returned copy. Expected scan: two scrypt KDF locations (one per language),
`N=16384, r=8, p=5, outputBytes=32`, unknown password-storage purpose, and provenance
across config, app and helper. These are source configuration values, not proof of
runtime protection or policy suitability.

```powershell
node_modules/.bin/tsx.cmd scripts/cli.ts tests/kdf-module-development --python-syntax "C:/Program Files/Python311/python.exe" --format json
```

The 40-project holdout stays unopened and independent review remains pending.

Verified with the CLI on 2026-12-16: both expected scrypt locations and all three
source files per language appear in evidence; numeric values and unknown purpose
match the expectations above.

The CommonJS pair adds a third scrypt site in consumer.cjs. Its local
settings.cjs supplies N=16384, r=8 and p=5. Output length is 32 bytes.
The two original helper paths remain covered separately.

The factory.cjs example adds a fourth scrypt location. consumer.cjs calls
the renamed factory with exponent 14. The CLI resolved N=16384, r=8, p=5
and 32 output bytes with evidence from both files on 2026-12-17.
