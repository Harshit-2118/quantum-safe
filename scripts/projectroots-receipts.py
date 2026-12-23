"""Closed release-gate receipts for ProjectRoots. No test code imported here."""
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
MAX_BYTES=4*1024*1024
EXPECTED={'config': ['canonical-valid', 'order-invariant', 'root-dot', 'root-dot-overlap', 'root-overlap', 'case-overlap', 'case-duplicates', 'unicode-nfc', 'unicode-decomposed', 'absolute-posix', 'absolute-windows', 'drive-relative', 'unc', 'traversal', 'empty-component', 'windows-device', 'trailing-whitespace', 'protected-root', 'dependency-tree', 'malformed-version', 'unknown-key', 'root-limit', 'root-depth', 'wrong-wildcard', 'multiple-wildcards', 'target-outside-root', 'target-case-conflict', 'builtin-alias-disallowed', 'package-entry-outside', 'package-kind', 'package-alias-case-collision', 'package-alias-exact-overlap', 'duplicate-key', 'comment-config', 'prototype-config', 'invalid-encoding', 'oversize-config', 'independent-lanes-summary', 'declaration-only-summary', 'case-collision-input', 'contradictory-summary', 'unsafe-path-matrix'], 'python': ['R01-flat-legacy', 'R02-flat-explicit', 'R03-src-root', 'R04-src-no-optin', 'R05-wrong-root', 'R06-nested-root', 'R07-renamed-root', 'R08-two-unique', 'R09-two-collision', 'R10-no-suffix', 'R11-missing-root', 'R12-overlap', 'R13-case-roots', 'R14-empty-roots', 'R15-traversal', 'R16-regular-package', 'R17-relative-reexport', 'R18-relative-parent', 'R19-missing-parent', 'R20-package-module-collision', 'R21-root-relative-denied', 'R22-provider-shadow', 'R23-excluded-provider-shadow', 'R24-partial-provider-package', 'R25-case-module-collision', 'R26-broken-package', 'R27-unrelated-broken', 'R28-cycle', 'R29-diamond', 'R30-wrapper-default', 'R31-wrapper-forward', 'R32-nested-wrapper', 'R33-closure', 'R34-late-global', 'R35-conflicting-callers', 'R36-path-alter', 'R37-exception-target', 'R38-pattern-target', 'R39-class-attribute', 'R40-recovery']}
EXPECTED["report"]=['project-envelope-roundtrip', 'legacy-reader-compatible', 'restricted-token-removal', 'same-local-comparable', 'changed-config-not-comparable', 'restricted-config-unknown', 'mixed-old-new-not-selected', 'explanation-safe-and-local', 'worksheet-pending', 'partial-withheld-population', 'unknown-envelope-key', 'invalid-project-version', 'wrong-provider-model', 'restricted-local-token', 'unknown-summary-key', 'summary-source-disagreement', 'summary-root-arithmetic', 'graph-withheld-overclaim', 'graph-definite-overclaim', 'summary-incomplete-disagreement', 'missing-root-overclaim', 'unsafe-negative-count', 'duplicate-envelope-key']
EXPECTED["cli"]=['dry-plan-explicit', 'missing-parser-visible', 'ambient-config-never-read', 'malformed-config-and-path', 'missing-physical-root', 'safe-output-and-restricted-worksheet', 'symlink-config-and-root-rejected', 'native-python-root-recovery', 'native-root-collision-abstains', 'explicit-exclusion-withholds-resolved', 'same-and-changed-root-compare', 'mixed-parser-isolation', 'case-prefix-collision-withholds']
EXPECTED["schema"]=['project-schema-restricted', 'project-schema-local', 'project-schema-unknown-field', 'project-schema-bad-version', 'project-schema-token-disclosure', 'project-schema-unsafe-count', 'project-schema-semantic-total']
EXPECTED["receipt"]=['complete', 'missing-id-zero-exit', 'duplicate-id-zero-exit', 'swapped-id', 'malformed', 'duplicate-key', 'skip-zero-exit', 'skip-correct-exit', 'fail-zero-exit', 'extension-missing-no-pass', 'extension-parser-unavailable', 'extension-partial-skip-rejected', 'extension-six-valid', 'independent-explicit-unavailable', 'independent-zero-unavailable', 'independent-stale-plan', 'independent-mini-missing', 'independent-false-pass-lane']
EXPECTED["python"]=['R01-flat-legacy', 'R02-flat-explicit', 'R03-src-root', 'R04-src-no-optin', 'R05-wrong-root', 'R06-nested-root', 'R07-renamed-root', 'R08-two-unique', 'R09-two-collision', 'R10-no-suffix', 'R11-missing-root', 'R12-overlap', 'R13-case-roots', 'R14-empty-roots', 'R15-traversal', 'R16-regular-package', 'R17-relative-reexport', 'R18-relative-parent', 'R19-missing-parent', 'R20-package-module-collision', 'R21-root-relative-denied', 'R22-provider-shadow', 'R23-excluded-provider-shadow', 'R24-partial-provider-package', 'R25-case-module-collision', 'R26-broken-package', 'R27-unrelated-broken', 'R28-cycle', 'R29-diamond', 'R30-wrapper-default', 'R31-wrapper-forward', 'R32-nested-wrapper', 'R33-closure', 'R34-late-global', 'R35-conflicting-callers', 'R36-path-alter', 'R37-exception-target', 'R38-pattern-target', 'R39-class-attribute', 'R40-recovery', 'R41-bare-package-no-child', 'R42-explicit-child', 'R43-child-alias', 'R44-init-relative-child', 'R45-no-cross-entry-child', 'R46-closure-late-local', 'R47-isolated-closures', 'R48-before-exception-binding', 'R49-before-pattern-binding', 'R50-closure-default', 'R51-dynamic-import-path-alias', 'R52-protected-root', 'R53-device-root', 'R54-unicode-root', 'R55-deep-import-graph', 'R56-annotation-only', 'R57-conflicting-returns']
EXPECTED["node"]=['NB01-relative-mjs', 'NB02-extension-collision', 'NB03-exact-alias', 'NB04-wildcard-alias', 'NB05-alias-overlap', 'NB06-local-bare-shadow', 'NB07-node-crypto-invariant', 'NB08-explicit-package', 'NB09-type-package', 'NB10-namespace-reexport', 'NB11-anonymous-default', 'NB12-cjs-object', 'NB13-cjs-direct-callable', 'NB14-cjs-property', 'NB15-cjs-shadow', 'NB16-cjs-mutated', 'NB17-cjs-cycle', 'NB18-star-unknown', 'NB19-tuple-return', 'NB20-callback', 'NB21-callback-encoded', 'NB22-reassigned-import', 'NB23-type-export-only', 'NB24-unrelated-tuple', 'NB25-broken-emitted-file', 'NB26-mjs-mismatch', 'NB27-cjs-collision', 'NB28-cjs-mismatch', 'NB29-unbound-eval', 'NR01-mjs-unique', 'NR02-mjs-collision', 'NR03-mjs-mismatch', 'NR04-cjs-unique', 'NR05-cjs-collision', 'NR06-cjs-mismatch', 'NR07-js-unique', 'NR08-js-collision', 'NR09-js-tsx-collision', 'NR10-index', 'NR11-index-collision', 'NR12-explicit-ts', 'NR13-declaration-only', 'NR14-exact-alias', 'NR15-wildcard', 'NR16-overlap-alias', 'NR17-two-targets', 'NR18-visible-missing-target', 'NR19-both-missing', 'NR20-no-alias-config', 'NR21-shadow-bare-crypto', 'NR22-node-crypto-invariant', 'NR23-shadow-crypto-missing', 'NR24-local-name-not-shadow', 'NR25-runtime-package', 'NR26-type-package', 'NR27-browser-package', 'NR28-development-package', 'NR29-ambiguous-package', 'NR30-package-alias-conflict', 'NR31-escape', 'NR32-traversal-target', 'NR33-root-overlap', 'NR34-root-case', 'NR35-index-case', 'NR36-incomplete', 'NR37-incomplete-node-builtin', 'NR38-node-modules-excluded', 'NR39-missing-caller', 'NR40-invalid-extension', 'NR41-root-index', 'NR42-wildcard-traversal', 'NR43-node-prefix-unmappable', 'NR44-alias-case-conflict', 'NR45-unselected-package-subpath', 'NR46-accessor-config', 'NR47-budget-recovery', 'NR48-overlimit-files', 'NR49-incomplete-bare-crypto']
STATES={"pass","fail","skip","disputed"}
EXTENSION_IDS={f"{ext}-{mode}" for ext in ("mjs","cjs") for mode in ("unique","collision","mismatch")}

def need(cond):
    if not cond: raise ValueError("contradictory project roots receipt")

def state_counts(rows,expected,field="state"):
    need(type(rows) is list and len(rows)==len(expected))
    need(all(type(r) is dict and isinstance(r.get("id"),str) for r in rows))
    need({r["id"] for r in rows}==set(expected))
    states=[r[field] for r in rows]
    need(all(isinstance(s,str) and s in STATES for s in states))
    return dict(Counter(states))

def exit_for(*counts):
    return 1 if any(c.get("fail") for c in counts) else 2 if any(c.get("skip") or c.get("disputed") for c in counts) else 0

def extensions(receipt,base_counts):
    rows=receipt.get("extensionChecks")
    need(type(rows) is list)
    if base_counts["skip"]:
        need(not rows and base_counts["skip"]==32)
        return {"skip":6}
    counts=state_counts(rows,EXTENSION_IDS)
    need(not counts.get("skip") and not counts.get("disputed"))
    return counts

def checked_text(text):
    need(type(text) is str and 0<len(text.encode("utf8"))<MAX_BYTES)
    def pairs(items):
        d={}
        for k,v in items:
            need(k not in d);d[k]=v
        return d
    return json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _:need(False))

def validate(kind,text,exit_code,root=ROOT):
    receipt=checked_text(text);need(type(receipt) is dict)
    extra={}
    if kind=="independent":
        path=Path(root)/"scripts/projectroots-challenge-plan.json"
        payload=path.read_bytes()
        plan=checked_text(payload.decode("utf8"))
        expected={r["id"] for r in plan["decision_units"]};minis={r["id"] for r in plan["mini_projects"]}
        need(len(expected)==120 and len(plan["decision_units"])==120 and len(minis)==18 and len(plan["mini_projects"])==18)
        need(Counter(r["partition"] for r in plan["decision_units"])=={"PY":30,"JS":30,"X":20,"B":12,"G":12,"C":8,"W":8})
        need(receipt["planSha256"]==hashlib.sha256(payload).hexdigest())
        counts=state_counts(receipt["results"],expected)
        mini_counts=state_counts(receipt["miniProjects"],minis)
        need(receipt["counts"]==counts and receipt["miniCounts"]==mini_counts)
        extra["rootsMiniCounts"]=mini_counts
        for r in receipt["results"]+receipt["miniProjects"]:
            need(r.get("state")!="pass" or r.get("fidelity") not in (None,"unavailable","missing-parser"))
        code=exit_for(counts,mini_counts)
    elif kind=="python":
        rows=receipt["results"]
        need(type(rows) is list and all(type(r.get("pass")) is bool for r in rows))
        states=[{"id":r["id"],"state":"pass" if r["pass"] else "fail"} for r in rows]
        counts=state_counts(states,EXPECTED[kind])
        need(receipt["total"]==len(EXPECTED[kind]) and receipt["pass"]==counts.get("pass",0))
        code=exit_for(counts)
    elif kind=="receipt":
        need(receipt["passed"]==len(EXPECTED[kind]))
        counts=state_counts([{"id":i,"state":"pass"} for i in receipt["ids"]],EXPECTED[kind])
        code=0
    elif kind in ("report","cli"):
        passed,skipped=receipt["pass"],receipt["skip"]
        need(type(passed) is list and type(skipped) is list and receipt["passed"]==len(passed))
        counts=state_counts([{"id":i,"state":state} for state,ids in (("pass",passed),("skip",skipped)) for i in ids],EXPECTED[kind])
        code=exit_for(counts)
    else:
        counts=state_counts(receipt["results"],EXPECTED[kind],"status")
        if kind=="node":
            need(all(receipt[k]==counts.get(k,0) for k in ("pass","fail","skip")))
            need(all(r["fidelity"]==("native-pure-resolver" if r["id"].startswith("NR") else "native-node-parser") for r in receipt["results"]))
            need(all(r["status"] in ("pass","fail") for r in receipt["results"] if r["id"].startswith("NR")))
        code=exit_for(counts)
    need(exit_code==code)
    return {"rootsCounts":counts,**extra},code
