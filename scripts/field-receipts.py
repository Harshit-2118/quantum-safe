"""Closed current FieldAccuracy gate receipt membership and exit validation."""
from collections import Counter
from pathlib import Path
import hashlib,json
ROOT=Path(__file__).resolve().parents[1]
EXPECTED={'evaluator': ['empty-metric-undefined', 'zero-precision-recall-f1', 'same-row-two-roles', 'unknown-context-not-exact', 'wrong-provider-relaxed-only', 'duplicate-id-rejected', 'no-duplicate-label-conflict-credit', 'missing-label-review-rejected', 'index-valid', 'index-changed', 'index-traversal', 'index-wrong-lines', 'index-case-alias'], 'purpose': ['raw-no-operation', 'comment-none', 'invalid-blended-provider', 'invalid-empty-evidence', 'invalid-contradictory-family', 'key-role-unresolved', 'signature-purpose-specific', 'derivation-purpose-specific', 'aead-purpose-specific', 'declared-body-not-deployed', 'path-hint-no-authority', 'score-and-identity-preserved', 'actual-python-guidance', 'same-pass-call-anchor'], 'python-digest': ['D01', 'D02', 'D03', 'D04', 'D05', 'D06', 'D07', 'D08', 'D09', 'D10', 'D11', 'D12', 'D13', 'D14', 'D15', 'D16', 'D17', 'D18'], 'python-nested': ['ND01', 'ND02', 'ND03', 'ND04', 'ND05', 'ND06', 'ND07', 'ND08', 'ND09', 'ND10', 'ND11', 'ND12', 'ND13', 'ND14', 'ND15', 'ND16', 'ND17', 'ND18', 'ND19', 'ND20'], 'python-pyca': ['CHA-01', 'CHA-02', 'CHA-03', 'CHA-04', 'CHA-05', 'CHA-06', 'CHA-07', 'CHA-09', 'CHA-10', 'CHA-11', 'CHA-08', 'GCM-01', 'GCM-02', 'GCM-03', 'GCM-04', 'GCM-05'], 'pyca-polymorphic': ['POLY-01', 'POLY-02', 'POLY-03', 'POLY-04', 'POLY-05', 'POLY-06', 'POLY-07', 'POLY-08'], 'pyca-buffer': ['buffer-valid', 'buffer-encrypt', 'buffer-no-output-order', 'buffer-no-verify-inference', 'buffer-no-auth-attempt', 'buffer-mode', 'buffer-role', 'buffer-wrong-provider'], 'node': ['index-createSign', 'index-createVerify', 'index-sign', 'index-verify', 'index-createHmac', 'index-hkdf', 'index-hkdfSync', 'index-pbkdf2', 'index-pbkdf2Sync', 'non-index-createHash', 'non-index-hash', 'non-index-scrypt', 'non-index-scryptSync', 'non-index-constructor', 'non-index-toString', 'non-index-__proto__', 'non-index-hasOwnProperty', 'prototype-constructor', 'prototype-toString', 'prototype-__proto__', 'prototype-hasOwnProperty', 'prototype-valueOf', 'ordinary-sign', 'signature', 'verification', 'direct-sign', 'direct-verify', 'hmac', 'pbkdf2', 'hkdf', 'raw-hash', 'shadowed', 'non-digest-argument', 'spread']}
EXPECTED["receipt-controls"]=["complete-receipt","zero-exit-omitted-id","duplicate-id","swapped-id","zero-exit-partial","honest-partial-exit","zero-exit-failure","duplicate-json-key"]
STATES={"pass","fail","skip","disputed"}
def need(x):
    if not x:raise ValueError("contradictory field gate receipt")
def read(raw):
    need(type(raw)is str and 0<len(raw.encode("utf8"))<4*1024*1024)
    def pairs(a):
        d={}
        for k,v in a:need(k not in d);d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def count(rows,expected,field):
    need(type(rows)is list and len(rows)==len(expected) and all(type(v)is dict and type(v.get("id"))is str for v in rows) and {v["id"] for v in rows}==set(expected))
    vals=[v[field] for v in rows];need(all(v in STATES for v in vals))
    return dict(Counter(vals))
def code_for(*cs):
    return 1 if any(c.get("fail") for c in cs) else 2 if any(c.get("skip") or c.get("disputed") for c in cs) else 0
def validate(kind,raw,exit_code,root=ROOT):
    x=read(raw);extra={}
    if kind=="challenge":
        p=Path(root)/"scripts/field-challenge-plan.json";pb=p.read_bytes();plan=read(pb.decode("utf8"))
        need(x["planSha256"]==hashlib.sha256(pb).hexdigest())
        need(Counter(r["partition"] for r in plan["decision_units"])=={"PY":30,"JS":30,"X":20,"P":16,"C":12,"E":12})
        expected=[r["id"] for r in plan["decision_units"]];minis=[r["id"] for r in plan["mini_projects"]];variants=[r["id"] for r in plan["variants"]]
        need(len(expected)==len(set(expected))==120 and len(minis)==len(set(minis))==18 and len(variants)==len(set(variants))==9)
        counts=count(x["results"],expected,"state")
        mc=count(x["miniProjects"],minis,"state");vc=count(x["variants"],variants,"state")
        need(counts==x["counts"] and mc==x["miniCounts"] and vc==x["variantCounts"])
        for r in x["results"]+x["miniProjects"]+x["variants"]:
            need(r["state"]!="pass" or r.get("fidelity") not in (None,"unavailable","missing-parser"))
        extra={"fieldMiniCounts":mc,"fieldVariantCounts":vc}
        code=code_for(counts,mc,vc)
    elif kind=="pyca-buffer":
        rows=x["results"]
        need(all(type(r["expected"])is bool and type(r["actual"])is bool for r in rows))
        counts=count([{**r,"status":"pass" if r["actual"]==r["expected"] else "fail"} for r in rows],EXPECTED[kind],"status")
        code=code_for(counts)
    else:
        rows=x if type(x)is list else x["results"]
        field="state" if kind in ("python-pyca","pyca-polymorphic") else "status"
        counts=count(rows,EXPECTED[kind],field)
        if kind=="node":
            need(all(r.get("fidelity")==("native-node-parser" if r["id"] in EXPECTED[kind][-11:] else "native-pure-classifier") for r in rows))
            need(x["pureClassifier"]["pass"]==23 and x["pureClassifier"]["fail"]==0)
        code=code_for(counts)
    need(code==exit_code)
    return {"fieldCounts":counts,**extra},code
