"""Independent inert project and disclosure replay through actual opt-in CLI.
Existing CLI remains out of scope of this runner; root separately verifies score/serializers.
"""
import collections, hashlib, json, pathlib, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN=json.loads((ROOT/'scripts/pq-challenge-plan.json').read_bytes())
BASE=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/review-desk-register.mjs').as_uri(),str(ROOT/'scripts/pq-inventory.ts')]
def invoke(args):
    t=time.monotonic()
    p=subprocess.run(BASE+list(map(str,args)),capture_output=True,text=True,cwd=tempfile.gettempdir(),timeout=30)
    return p,round(1000*(time.monotonic()-t),3)
def scan(root,local=False,python=True):
    args=['scan',root,'--format','json']
    if local:args.append('--local')
    if python:args+=['--python-syntax',sys.executable]
    p,ms=invoke(args)
    return p.returncode,json.loads(p.stdout),ms
def main():
    mini=[]
    controls=[]
    with tempfile.TemporaryDirectory(prefix='qs-pq-oracle-') as td:
        td=pathlib.Path(td)
        for m in PLAN['mini_projects']:
            root=td/m['id'];root.mkdir()
            for f in m['files']:
                p=root/f['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(f['source'].encode())
            rc,rr,ms=scan(root)
            lc,lr,lms=scan(root,local=True)
            stable=all(lr[k]==rr[k] for k in ('receipts','rows','totals','runtimeEvidence','scoreCredit'))
            closed=rr['disclosure']=='restricted' and rr['scope'] is None and rr['locations'] is None
            unavailable=any(r['status']=='unavailable' for r in rr['receipts'])
            mini.append({'id':m['id'],'restrictedExit':rc,'localExit':lc,'elapsedMs':ms,'localElapsedMs':lms,'receipts':rr['receipts'],'totals':rr['totals'],'rows':rr['rows'],'projectionEqual':stable,'restrictedClosed':closed,'fidelity':'native-cli','status':'fail' if not (rc==lc and stable and closed) else 'skip' if unavailable else 'pass'})
        root=td/'canary root 字';root.mkdir()
        marker='QSPQ_UNIQUE_SYNTHETIC_MARKER'
        f=root/(marker+'.py');f.write_text('from cryptography.hazmat.primitives.asymmetric import mlkem as k\n'+marker+'=k.MLKEM768PrivateKey.generate()\n# '+marker+'\n')
        rc,r,ms=scan(root)
        lc,local,lms=scan(root,local=True)
        rr=json.dumps(r);ll=json.dumps(local)
        markerSafe=marker not in rr and marker not in ll and str(root) not in rr and str(root) not in ll
        p,elapsed=invoke(['scan',root,'--python-syntax',sys.executable,'--format','text'])
        txtsafe=marker not in p.stdout and str(root) not in p.stdout and marker not in p.stderr
        controls.append({'control':'restricted-local-text-canary','pass':markerSafe and txtsafe and rc in (0,2) and lc==rc,'restrictedExit':rc,'localExit':lc,'textExit':p.returncode})
        p,_=invoke(['--help'])
        # Pinned Explain baseline, verified against its LF manifest.
        oldEqual=hashlib.sha256((ROOT/'scripts/cli.ts').read_bytes()).hexdigest()=='99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67'
        controls.append({'id':'PQC-W-01','pass':p.returncode==0 and 'opt-in' in (ROOT/'scripts/pq-inventory.ts').read_text() and 'scan <project>' in p.stdout and oldEqual,'actual':{'newHelpExit':p.returncode,'legacyEntrypointBytesEqual':oldEqual}})
        # Unavailable parser receipt actual scan without selecting Python.
        pc,missing,_=scan(root,python=False)
        receipt=missing['receipts'][0]
        controls.append({'id':'PQC-W-08','pass':pc==2 and receipt['status']=='unavailable' and receipt['observed'] is None,'actual':{'exit':pc,'receipt':receipt}})
        p,_=invoke(['scan','-','--format','json'])
        controls.append({'control':'invalid-stdin','pass':p.returncode==1 and not p.stdout,'exit':p.returncode})
        p,_=invoke(['scan',root,'--output',f,'--format','json'])
        controls.append({'control':'output-collision','pass':p.returncode==1 and not p.stdout,'exit':p.returncode})
        out=td/'result.json'
        p,_=invoke(['scan',root,'--python-syntax',sys.executable,'--local','--format','json','--output',out])
        p2,_=invoke(['worksheet',out,'--format','json'])
        p3,_=invoke(['explain',out,'0','--format','json'])
        p4,_=invoke(['compare',out,out,'--format','json'])
        answers=[json.loads(x.stdout) for x in (p2,p3,p4)]
        controls.append({'control':'worksheet-explain-compare','pass':all(x.returncode in (0,2) and marker not in x.stdout and str(root) not in x.stdout for x in (p2,p3,p4)) and answers[0]['items'][0]['decision']=='pending' and answers[2]['siteContinuity']=='not-established','exits':[x.returncode for x in (p,p2,p3,p4)]})
    print(json.dumps({'miniProjects':mini,'controls':controls},indent=2))
if __name__=='__main__':main()
