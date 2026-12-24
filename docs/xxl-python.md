# XXL Python development notes

Scope: source-only synthetic controls, CPython AST, no fixture execution or real deployment evidence. The existing analyzer schema is unchanged. The eight additional framework declaration roles are opt-in settings-sidecar facts; aggregate consumers need these exact closed vocabulary additions:

- `test-client-declaration`, `management-command-declaration`, `database-tls-configuration`
- `request-hook-declaration`, `application-context-declaration`, `session-signer-declaration`
- `header-declaration`, `security-scheme-declaration`

## General repairs
* Bounded direct nested local-helper capture reads current lexical cells at the direct call, with unknown values masking the global. No escaping closure, sibling capture, formal-parameter capture, dynamic namespace or mutation expansion; the historical unsupported formal-parameter case remains unsupported. A pre-repair experimental formal-parameter probe was intentionally narrowed after detecting disagreement with the prior oracle.
* Assignment expressions retain immutable known values, unknowns shadow; assertions preserve optional optimized-away paths and never inspect a proven unreachable failure message; only independent closed name/literal/provider attribute straight-line try/finally reads are admitted. Comprehension iteration targets do not shadow external names; generator first iterable evaluates at construction, body stays unexecuted. No general execution model.
* Closed constant-key nonescaping map selection may carry a direct immutable supported callable. Restrict to direct call site and existing lexical dictionary authority; opaque escapes, dynamic keys, writes, multi-file exported dictionaries remain unresolved.
* The result of a modeled direct awaited provider becomes uncertain after it escapes to an opaque consumer. Stored coroutine/gather/task/loop-wrapper execution is not inferred.
* Settings literal mapping spreads use source order; unknown spread stays unknown, explicit duplicate key policy unchanged. Python keyword-expansion duplicates invalidate the framework declaration; positional mapping override by unique keyword remains legitimate.
* Framework source ownership withholds dotted external authority if an admitted local root can shadow it. Exact imported Django/Flask/FastAPI setup declarations never assert activation or authentication. The selected module's PostgreSQL DATABASES/OPTIONS `sslmode` declaration uses a closed enum only for the exact backend spelling. Other backend/absent engine is an ambiguous declaration; dynamic config is unsupported. No names, keys, host, connection data or source literals exported.
* A single leading UTF-8 BOM is parsed from bytes (conflicting encoding cookie rejected) while original UTF-16 source positions include its code unit. CR, LF and CRLF physical lines remain distinct; no source digest rewrite.

## Replay
Run trusted scanner test harnesses from the staged source tree:
```sh
python -I -B scripts/test-xxl-python-flow.py
python -I -B scripts/test-xxl-python-settings.py
python -I -B scripts/test-xxl-python-adversarial.py
```
Each JSON receipt includes exact case outcomes and nonzero exit for remaining failed authored expectations. Preserve original and new results separately. The initial budget fixture with 20,100 distinct variables was cancelled (setup overhead); changed to an equal-length repetition of one variable, and that revised workload is compared before/after. The first adversarial expected location for AD-AWAIT-NOESCAPE was off by one and was corrected from line 5 to 6 while retaining first evidence. The original namespace test 04-08 expected abstention, but the legacy generic module analyzer explicitly treats closed namespace-relative paths as source authority. This disagreement is not adjudicated by hiding the existing behavior. Distinct duplicate module collision has independent evidence.

Unsupported purpose classifications beyond narrow test context, arbitrary property/daclass injection, functools.partial, runtime request provider lifecycles, gather and event-loop wrappers remain limitations. Native AST checks are not coverage of installed provider libraries, application execution, or independent human accuracy.
