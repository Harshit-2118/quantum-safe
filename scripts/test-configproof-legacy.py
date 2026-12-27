"""Specific compatibility-wrapper counterexamples, without target execution."""
from pathlib import Path
import argparse, json, runpy, shutil, subprocess, sys, tempfile, time
L=runpy.run_path(str(Path(__file__).with_name('configproof-legacy.py')))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('handoff','baseline','baseline-assay','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--node',required=True)
    a=p.parse_args();h,b,r,o=map(lambda x:x.resolve(),(a.handoff,a.baseline,a.baseline_assay,a.out))
    assert not o.exists() and all(not o.is_relative_to(root) for root in (h,b,r))
    o.mkdir();checks=[]
    def case(id,fn,reject=False):
        start=time.monotonic();actual='accepted'
        try:fn()
        except Exception as exc:actual=type(exc).__name__
        result='pass' if actual==('ValueError' if reject else 'accepted') else 'fail'
        checks.append({'id':id,'state':result,'observed':actual,'expected':'ValueError' if reject else 'accepted','ms':round((time.monotonic()-start)*1000,2)})
    def valid():
        newer,older,changed=L['verify_current'](h,b,b)
        assert len(newer)==1063 and len(older)==1025 and not changed
        assert set(newer)-set(older)=={n for n in newer if 'jsbench' in n.lower()}
    case('configproof-legacy-current-and-derived-ancestor',valid)
    def bad_pin():
        with tempfile.TemporaryDirectory(dir=o) as tmp:
            d=Path(tmp);(d/'SHA256SUMS').write_bytes(b'wrong-pin\n')
            L['verify_current'](d,b,b)
    case('configproof-legacy-wrong-current-pin-rejected',bad_pin,True)
    def altered_candidate(allow):
        with tempfile.TemporaryDirectory(dir=o) as tmp:
            d=Path(tmp);base=L['read'](h/'base.json')['files']
            for n in base:
                dest=d/n;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(b/n,dest)
            selected='scripts/recovery-inventory.mjs' if allow else 'scripts/benchmark-v3-score.py'
            dest=d/selected;dest.write_bytes(dest.read_bytes()+b'\n// local control\n')
            _,_,changed=L['verify_current'](h,b,d)
            assert changed==[selected]
    case('configproof-legacy-only-explicit-cli-edit-accepted-not-executed',lambda:altered_candidate(True))
    case('configproof-legacy-protected-scorer-byte-edit-rejected',lambda:altered_candidate(False),True)
    def compatibility_mapping():
        _,rpt=L['compatibility'](h,b,b,o/'view')
        v=o/'view';assert not (v/'SHA256SUMS').exists()
        assert rpt['historicalChecksumList']=='not-supplied-not-reconstructed'
        assert rpt['members']['prior/detail-jsproof-authority-native-proof.jsonl']['currentMember']=='jsproof-history/detail-jsproof-authority-native-proof.jsonl'
        assert all(L['fsha'](v/n)==item['sha256']==L['fsha'](h/item['currentMember']) for n,item in rpt['members'].items())
        assert rpt['files']==31 and rpt['licenseGroups']==6
    case('configproof-legacy-real-data-view-not-fabricated-manifest',compatibility_mapping)
    def corrupted_compatibility():
        _,rpt=L['compatibility'](h,b,b,o/'changed-view')
        bad=o/'changed-view'/'history/detail-v3-labels.jsonl'
        bad.write_bytes(bad.read_bytes()+b'\n')
        L['replay_dual'](h,b,o/'changed-view',r/'score',r/'authority',o/'should-reject-dual','base',rpt)
    case('configproof-legacy-altered-view-refused-before-matcher',corrupted_compatibility,True)
    def two_modes_nulls():
        rows=L['rows'](r/'dual'/'detail-jsbench-summary.jsonl')
        assert len(rows)==6
        for mode in ('project','isolated'):
            m=next(x for x in rows if x['mode']==mode and x['split']=='combined')
            ep={x['name']:x for x in m['endpoints']}
            cfg=ep['configuration'];caller=ep['caller']
            assert (cfg['full'],cfg['jsFull'],cfg['evaluable'],cfg['tp'],cfg['fp'],cfg['fn'],cfg['precision'])==(315,123,26,0,0,26,None)
            assert caller['evaluable']==0 and caller['precision'] is None and caller['recall'] is None and caller['f1'] is None
            for n in ('source-operation','authority','provider'): assert ep[n]['full']==315 and ep[n]['evaluable']==4 and ep[n]['tp']==4
    case('configproof-legacy-both-modes-null-and-26-configuration',two_modes_nulls)
    def endpoint_identities():
        rows=L['rows'](r/'score'/'pairs.jsonl')
        for m in ('project','isolated'):
            s=[x for x in rows if x['mode']==m and x['endpoint']=='strict']
            assert len(set(x['label'] for x in s if x['label']))==315
            assert len(set(x['prediction'] for x in s if x['prediction']))==241
            assert sum(x['label'] is None for x in s)==164
            assert sum(x['prediction'] is None for x in s)==238
    case('configproof-legacy-complete-mode-identities',endpoint_identities)
    def missing_tool():
        q=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).with_name('configproof-legacy.py')),'stage','--handoff',str(h),'--baseline',str(b),'--candidate',str(b),'--out',str(o/'no-tool'),'--phase','base','--python',str(o/'missing-python'),'--node',a.node],capture_output=True,timeout=20)
        assert q.returncode==2 and json.loads(q.stdout)['status']=='unavailable' and not (o/'no-tool').exists()
    case('configproof-legacy-unavailable-interpreter-exit2',missing_tool)
    L['jsonl'](o/'results.jsonl',checks)
    print(json.dumps({'checks':len(checks),'pass':sum(x['state']=='pass' for x in checks),'tests':{x['id']:x['state'] for x in checks}},separators=(',',':')))
    return int(any(x['state']!='pass' for x in checks))
if __name__=='__main__':sys.exit(main())
