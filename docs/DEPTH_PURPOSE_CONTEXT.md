# M1 purpose context: explicit pytest source declarations

This is a scoped revision of the existing Closure source-context evaluator, not the runtime scanner. It preserves the frozen test-context denominator, source labels, finding IDs, report/display anchors and the narrow endpoint. It does not establish which code ran, actual pytest collection/version, production status, password/crypto purpose, security strength, deployment, or readiness. No sampled application/test module is executed or imported.

## Contract

`ContextIndex(source).at(line,column,source)` and `classify_source(source,line,column)` retain the existing `context` and `reason`. The added `sourceContext` distinguishes explicit fixture declarations (`test-fixture`) from `test-body` and `expected-error-test`; the frozen endpoint still normalizes test fixture and test body to `context:test-body`. A fixture declaration requires direct bound `pytest.fixture` or a statically bound alias. Setup assignments inside test functions are test context, not necessarily an explicit pytest fixture, and are not reclassified based on algorithm or detector labels.

- Exact 1-based UTF-16 call anchor converted to CPython UTF-8 byte location. CRLF, astral columns and invalid positions handled. When several chained calls start at the same location the innermost expression is selected, as before. A mismatched source text or invalid location is refused; source size and AST/control depth bounded.
- A source function is a test body only when it is named `test_...` and has either a lexical assertion in its own body or an explicitly bound pytest mark on its declaration. Direct decorators such as `pytest.mark.parametrize`, `pytest.mark.skipif`, imported `mark` aliases and definite local aliases are recognized. Explicit `pytest.fixture` declaration does not require a test name. A bare function/class/path name is never authority.
- Mark lookup is through source bindings only; arbitrary similarly named local classes/functions, computed attribute lookups, shadowed/rebound imports, arbitrary decorators replacing the callable, function-local names, uncertain branch joins, dynamic namespace mutation and late global rebinding withhold certainty. Pytest imports establish textual provider identity, not actual package/version or module resolution. Explicit custom public MarkGenerator members are recognized as mark declarations, not collection semantics. Unknown class/function decorators prevent assertion/mark-only upgrade. Decorator/default argument expressions themselves are not function-body calls.
- An expected-error context requires a direct bound `pytest.raises(...)` context-manager call (or definite imported/local alias) and an exact provider call within its body, not the with-item expression, a nested function/class/lambda definition, or a demonstrably dead branch. An explicit raises context is source intent, not proof that any specific call produced the expected exception.
- Assertions in nested functions/classes/lambdas do not establish the surrounding function's purpose. Literal dead branches and direct terminal statements do not produce test context. Equal known binding alternatives can survive, uncertain loop/exception/pattern/control rebinding invalidates authority. Unknown context managers in mark-only cases remain unknown rather than assuming expected-error semantics. Existing lexical assertion proof remains a broad test-body declaration for ordinary unknown context-manager regions.
- The mechanism is deliberately narrow. No external helper implementation, actual pytest package resolver, fixture graph, decorator execution, collection behaviour, dynamic dispatch, exhaustive CFG, or runtime trust is inferred. Every value is evidence derived from source alone. Unknown is not a negative security conclusion.

## Reproduction

```bash
python scripts/test-depth-closure-context.py
python scripts/test-depth-closure-context-adversarial.py
python scripts/test-depth-context-v2-replay.py \
  --base-root /approved/precision/tree --index /approved/source-index.json \
  --labels /approved/labels.json --sources-zip /approved/development-sources.zip \
  --receipt /approved/native.json --expected-metrics /approved/metrics-v2.json \
  --output /disposable/context-replay.json
```

The replay verifies every source byte hash from the approved source index, requires baseline context metrics to match exactly, and reuses exactly the same bound anchors, original labels and denominator for the revised evaluator. It checks no unmatched positive context on this historical receipt; this is not independent population accuracy or full purpose precision/recall.

- Frozen v2: **102/138 match, 36 unknown**.
- Revised source-only replay: **126/138 match, 12 unknown, zero mismatch**. All old matches retained. Twenty-four newly established explicit marked test contexts; no new unmatched positive test-context classification on the 153 bound-anchor receipt. Actual contexts change 64→88 test-body, 38 expected-error unchanged, 51→27 unknown.
- Remaining 12 unknown: nine bare test functions with no independent proof, two expected-error test labels using unavailable project-local helper implementations, and one nested setup call in the same undocumented helper region. No helper semantics inferred merely from its name.
- Paired controls: first baseline **34 pass / 28 fail** across 62 native CPython source controls (30 distinct positive/negative pairs and two Unicode/CRLF controls); revised **62/62 pass**. A separate 12-case adversarial suite first exposed nine deficiencies in the initial revision (late provider/dynamic mutation, arbitrary class decorator, walrus, unknown looping rebinding, literal dead/unreachable code); corrected **12/12**. These are synthetic development controls, not an unseen holdout or human-reviewed full purpose metric. First-run outcomes preserved separately.
- Compatibility: only the evaluator module, standalone tests/replay and this note change, not Python flow, actual scanner parser, normalized findings, review identities or any old source labels. Any downstream contract/report integration is independent. No installed-framework or runtime/readiness assertion.

Rollback: restore the prior `scripts/closure-context.py`; new tests/docs can be removed independently.
