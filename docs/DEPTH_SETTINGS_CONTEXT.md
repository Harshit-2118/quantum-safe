# Depth settings and Python framework context (experimental sidecar v1)

This is an **opt-in, static source context** lane for M1/M3. It neither executes nor imports sampled target modules, reads host/process environment values, opens real configuration files, resolves paths on disk or claims deployment/runtime verification. The normal scanner/report remains unchanged. The admitted synthetic profile is a hypothetical selection, not a real deployment profile. A completed scan is not a claim that every setting is known, every source region supported, or that a framework app is active. No readiness/scoring credit should be derived from these records.

## Running

```bash
python src/lib/python-settings-context.py --settings-context-v1 --redact < synthetic-request.json
python scripts/test-depth-settings.py
python scripts/test-depth-settings-challenge.py
```

The sidecar accepts only JSON on standard input. The command flag is required, and the optional `--redact` flag returns the same always-redacted response. Do not pass actual deployment environments or secrets. Example synthetic request (all paths virtual):

```json
{
  "version": 1,
  "files": [
    {"path": "demo/__init__.py", "source": ""},
    {"path": "demo/settings.py", "source": "DEBUG=False\nSESSION_COOKIE_SECURE=True\n"},
    {"path": "overlay.toml", "source": "DEBUG=true\n"}
  ],
  "selection": {"settingsModule": "demo.settings", "configFiles": ["overlay.toml"], "profile": "test"},
  "profiles": {"test": {"completeEnv": true, "env": {}, "settings": {"DEBUG": false}}}
}
```

- Each selected settings module is an exact admitted virtual module. Package ancestors must have admitted `__init__.py`. Ambiguous module/file-package collision, invalid local path, escapes, case-fold collisions and duplicates are refused or explicitly partial. No source module can access unadmitted data. No real `.env` or imports of target code.
- Explicit settings-module selection wins over selected synthetic profile module and then synthetic `DJANGO_SETTINGS_MODULE`. A source `os.environ.setdefault` is a declaration only; it cannot select a module. If no explicit/synthetic selection exists, selected-settings records are absent, not implicitly defaults. A missing selected root is partial.
- Settings precedence: selected Python module (source-ordered statically admitted imports/assignments), ordered explicitly selected data overlays, then selected synthetic profile overrides. Child profiles inherit one explicit parent with child settings/env keys winning; child explicit config list replaces parent list. Selection-level config list overrides profile list. An unselected profile has no effect; only selected inheritance is evaluated for cycles. Duplicate JSON keys, selected config paths and input files rejected; duplicate Python dict keys yield unknown; sequential known assignments take source-order last value. Missing/invalid higher overlay invalidates lower settings; explicit later layers may repair individual entries.
- `os.getenv`, imported aliases, `os.environ.get` and `os.environ[...]` use only synthetic profile data. An absent key in an open profile is unknown, even if a fallback exists; a closed `completeEnv:true` profile or explicit null (synthetic absent key) allows getter defaults. Direct indexing absent keys is unknown (may raise). Explicit source environment mutations invalidate this synthetic authority conservatively. No actual host variable, settings path or interpreter import resolution.
- Python literals, annotated assignments, local static mapping attributes, simple imported values, lists, literal dicts, bounded additive expressions, literal conditionals and equal definite joins only. Unknown calls, alias mutation, unsupported control constructs, class inheritance and unresolved module cycles lose authority instead of preserving false precision. Settings module cycles mark selected source values unknown. The result can omit settings never declared; defaults of installed frameworks are not inferred.
- JSON and TOML use standard library parsers; YAML is optional if safe PyYAML parsing is installed. YAML event scan rejects tags, anchors, aliases and multi-documents; safe compose nodes are interpreted only as bounded JSON-like scalars/sequences/maps (no constructors; unsupported implicit types rejected). No template, eval, execution or external filesystem. JSON/TOML/YAML map may be a direct static map or a sole `settings` table. Only fixed public setting keys are projected into the response.

## Framework declaration lane

Framework binding is lexical and conservative; common aliases, simple admitted local re-exports/imports, class/function-local scope, shadowing, app instance aliases, mutually equal joins and qualified provider names supported. Unknown package/module selection, star exports, dynamic namespace/mutation, late rebinding, unknown decorators, unsupported controls and inheritance may produce explicit partial/ambiguous outputs. File-level source graph is bounded and cyclic imports are partial. Framework package versions are **not installed or verified**; recognized API spellings correspond to common Django/Flask/FastAPI source APIs and are not a compatibility promise.

- **Django**: selected setting values and declared settings overrides/configure, app configuration and `ready` hooks, recognized middleware, installed-app classes and password hashers/signing backend taxonomy; custom values map to a generic category. Signing provider and setup call declarations have no claim of request use, production install or active middleware. Source setting-module environment declaration is ambiguous by design. Test overrides kept in separate configuration containers, never treated as global runtime settings.
- **Flask**: bound app/Blueprint declaration including factories, route and async route declaration, explicit local Blueprint registration across admitted modules, known extension declaration/`init_app`, fixed-key config update/from_mapping/direct assignment and safe local static class mapping via from_object. External/dynamic mapping updates invalidate previously-known setting values; from_pyfile/from_envvar/from_prefixed_env are unknown and not executed. No route activation or factory invocation is inferred.
- **FastAPI**: bound app/router and route declarations, admitted explicit cross-module router registration, bound dependency declarations in defaults/annotations, local callables and overrides, lifespan/event-hook declarations, async definition contexts and bound httpx client constructors including literal verify selection. Unknown dependency callable or decorator stays ambiguous. Constructor/dependency presence does not prove request dispatch, client connection, TLS verification, lifespan execution or override activity.
- Other framework clients, middleware, container factories, dynamic imports, full Python control flow, complex decorators, metaclasses, route activation, runtime dependencies and automatic framework configuration are unmodeled. No synthetic claim of actual production behaviour anywhere.

## Output contract, privacy and resource bounds

Response JSON has `version:1`, `status:complete|partial|rejected`, fixed reason codes, coverage counters, deterministic per-file virtual IDs, `selection`, `settings` and `frameworks`. Complete means the bounded analysis returned without a flagged parser/resource/scope limitation, not all values known. Unknown settings and ambiguous declaration counts are distinct; never score unknown as clean. Partial/rejected exit 2, complete exit 0. An invalid flag only prints usage and exits 2. Files are deterministic `input-N` IDs sorted by virtual path; no raw path, source text, comments, route, app/local/class name, profile name, env key or env value is emitted. Setting keys are fixed whitelist names; boolean/bounded policy numbers and recognized taxonomy values are public, unknown strings become generic categories, secrets are reduced to presence/count only. Position is file ID and 1-based UTF-16 column/line, JSON/TOML/YAML overlays have file-only position. Redacted and default outputs identical, no raw exceptions. Context and certainty describe declaration/conditional/ambiguous/synthetic-selection, never observed execution.

Bounds: 2 MB raw request, 64 files, 200 KB each, 18,000 AST nodes per file, 48,000 admitted AST nodes total, 64,000 aggregate counted AST admission visits (including refused partitions), 120,000 analysis traversal steps per file and 360,000 aggregate, value depth 24 and bounded items/string/value budget, 24 profiles and inheritance/module depth 8, 128 framework records and 512 settings records; limit exhaustion/rejection is explicit. FieldProof partitions admission by virtual file, reports incomplete files and retains admitted neighbors. Truncated analysis downgrades incomplete file facts and values; selected module authority is unavailable when its static traversal stops. The parent caller must still enforce process timeout/cancellation and outer report byte limits. No persistent cache or final gate reuse. Paths are validated as POSIX virtual paths only, with no traversal/symlinks, case-fold collisions or host I/O.

## Evidence and compatibility

The authored native CPython paired suite has 48 distinct positive/negative or ambiguity pairs (96 cases) plus one byte-identical deterministic replay. It includes multi-file Django/Flask/FastAPI fixtures, import negative twins, async/dependency cases, cross-module registration, profile precedence, closed/open env, unsafe config, path/duplicate/cycle, unknown mutations, parser recovery, and source canaries. Separate adversarial controls were pre-written against an earlier candidate and caught unhandled late rebinding, attribute/instance mutation, dynamic namespace and duplicate/class/env cases. First results remain separate from corrections; extended controls cover unknown decorator, mutable app configuration and unsupported env mutation. These are development controls, not a holdout or independently human-labeled real corpus. No target fixture ran.

Standalone sidecar output is not the existing production scanner report schema. Normal scanner, CLI/types, schema, policy compare, web UX, reports and other baseline files are intentionally untouched. A unified opt-in Depth orchestrator may consume the compact sanitized records; validate that integration independently. Do not treat this lane as installed framework or end-to-end CLI/schema/policy comparison parity. Rollback is removal of the opt-in sidecar and test/doc files only.
