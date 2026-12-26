"""Supplemental, post-look diagnostic only. Never replaces the frozen strict endpoint.
Canonical operation family equivalence is limited to proven exact provider/API pairs.
"""
import argparse, json, pathlib, importlib.util

def canonicalize(row):
    raw=row.get('raw',{}); callee=raw.get('resolvedCallee'); family=row.get('family'); rule=None
    # Public API names are legitimate inventory names; adapters may expose an
    # 'API' suffix rather than the underlying algorithm family.  Never infer a
    # digest strength or parameters from a generic family or callee.
    allowed={('hashlib.scrypt','scrypt API'): 'scrypt',('hashlib.pbkdf2_hmac','PBKDF2 API'):'PBKDF2',
             ('node:crypto.scrypt','scrypt API'):'scrypt',('node:crypto.scryptSync','scrypt API'):'scrypt',
             ('node:crypto.pbkdf2','PBKDF2 API'):'PBKDF2',('node:crypto.pbkdf2Sync','PBKDF2 API'):'PBKDF2'}
    if row.get('inclusion')=='eligible' and row.get('evidenceTier')=='bound-static' and row.get('operation')=='kdf' and (callee,family) in allowed:
        rule='exact-bound-kdf-api-family';row={**row,'family':allowed[(callee,family)]}
    return row,rule

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--files',type=pathlib.Path,required=True);p.add_argument('--labels',type=pathlib.Path,required=True);p.add_argument('--predictions',type=pathlib.Path,required=True);p.add_argument('--phase',choices=['base','final'],required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args()
    spec=importlib.util.spec_from_file_location('v3scorer',pathlib.Path(__file__).with_name('benchmark-v3-score.py'));mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    files,_=mod.load_jsonl(a.files);labels,_=mod.load_jsonl(a.labels);preds,_=mod.load_jsonl(a.predictions)
    before=mod.score(files,labels,preds,a.phase);changed=[];normalized=[]
    for pred in preds:
        q,why=canonicalize(pred);normalized.append(q)
        if why:changed.append({'prediction':q['id'],'before':pred['family'],'after':q['family'],'reason':why})
    after=mod.score(files,labels,normalized,a.phase)
    a.out.write_text(json.dumps({'classification':'post-look evaluator diagnostic; zero primary credit','strictFrozen':before['strict'],'strictFamilyDiagnostic':after['strict'],'canonicalFrozen':before['canonical'],'canonicalFamilyDiagnostic':after['canonical'],'changed':changed},sort_keys=True)+'\n')
if __name__=='__main__':main()
