"""Bounded reduction of a failing *original synthetic* case, preserving expected sites.
Never accept real corpus input; only a preregistered ID from scanner's own plan.
"""
import argparse, ast, hashlib, json, os, pathlib, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN=json.loads((ROOT/'scripts/field-challenge-plan.json').read_bytes())
def valid(files):
    for path,text in files.items():
        if path.endswith('.py'):
            try:ast.parse(text)
            except (SyntaxError,ValueError,RecursionError):return False
    return True
def replay(c,path):
    path.write_text(json.dumps(c),encoding='utf-8')
    env={**os.environ,'QS_TEST_PYTHON':sys.executable,'FIELD_CASE_FILE':str(path)}
    q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/pq-test-register.mjs').resolve().as_uri(),str(ROOT/'scripts/test-field-synthetic.mjs')],capture_output=True,text=True,env=env,cwd=tempfile.gettempdir(),timeout=20)
    if q.returncode!=0:return None
    r=json.loads(q.stdout)['results']
    return r[0] if len(r)==1 else None
def signature(result):
    if not result or result['state']!='fail':return None
    statuses=tuple(sorted(x['status'] for x in result.get('actual',{}).get('statuses',[])))
    if any(x in ('parse-error','worker-failed','parser-unavailable','missing-parser') for x in statuses):return None
    return (result['classification'],tuple(sorted((tuple(i['fact']),i['count']) for i in result.get('missing',[]))),tuple(sorted((tuple(i['fact']),i['count']) for i in result.get('extra',[]))),statuses)
def main():
    p=argparse.ArgumentParser();p.add_argument('id');p.add_argument('--attempts',type=int,default=12);a=p.parse_args()
    if not 1<=a.attempts<=30:return 1
    orig=next((c for c in PLAN['decision_units'] if c['id']==a.id and c['partition'] in ('PY','JS','X')),None)
    if orig is None:return 1
    files=orig['files']
    if sum(len(s.encode()) for s in files.values())>128000 or not valid(files):return 1
    start=time.monotonic();attempts=0
    with tempfile.TemporaryDirectory(prefix='qs-field-reduce-') as tmp:
        p=pathlib.Path(tmp)/'case.json'
        old=replay(orig,p);sig=signature(old)
        if sig is None:
            print(json.dumps({'id':a.id,'state':'not-reducible','reason':'initial-case-not-a-material-reproducible-semantic-failure','originalState':old.get('state') if old else 'unavailable'}))
            return 2
        best=files.copy();sites={(f['path'],f['line']) for f in orig['expectedFacts']}
        for path in list(best):
            if attempts>=a.attempts or time.monotonic()-start>45:break
            if any(site[0]==path for site in sites):continue
            cand={k:v for k,v in best.items() if k!=path}
            if not cand or not valid(cand):continue
            attempts+=1;result=replay({**orig,'files':cand},p)
            if signature(result)==sig:best=cand
        for path in list(best):
            lines=best[path].split('\n')
            for i,line in enumerate(lines):
                if attempts>=a.attempts or time.monotonic()-start>45:break
                if not line or (path,i+1) in sites:continue
                cand_lines=lines.copy();cand_lines[i]=''
                cand={**best,path:'\n'.join(cand_lines)}
                if not valid(cand):continue
                attempts+=1;result=replay({**orig,'files':cand},p)
                if signature(result)==sig:best=cand;lines=cand_lines
        final=replay({**orig,'files':best},p)
        assert signature(final)==sig
    print(json.dumps({'id':a.id,'state':'reduced','attempts':attempts,'originalBytes':sum(len(s.encode()) for s in files.values()),'reducedBytes':sum(len(s.encode()) for s in best.values()),'files':best,'initial':old,'final':final},indent=2))
    return 0
if __name__=='__main__':sys.exit(main())
