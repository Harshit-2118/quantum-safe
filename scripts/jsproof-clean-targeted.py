"""Run explicitly approved native tests on an already reconstructed copy.
No discovery/execution of arbitrary scripts, target code, or package hooks.
Commands are accepted as declared test paths and narrow argument templates.
"""
import argparse,collections,hashlib,json,os,pathlib,re,subprocess,sys,time,zipfile
P=pathlib.Path
def sha(b):return hashlib.sha256(b).hexdigest()
def need(b,s):
    if not b:raise ValueError(s)
def report_shape(raw,stderr):
    # Some suites emit JSON only; some use human assertions. No invented count
    # if JSON cannot be recovered. Preserve output hash and exact process exit.
    try:d=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        d=None
        for line in raw.splitlines()[::-1]:
            try:
                a=json.loads(line)
                if isinstance(a,dict):d=a;break
            except (ValueError,UnicodeDecodeError):continue
    if not isinstance(d,dict):
        states={}
        for line in (raw+b'\n'+stderr).decode('utf8',errors='replace').splitlines():
            m=re.fullmatch(r'([A-Za-z0-9_-]{1,120}) (pass|fail|skip)',line)
            if m:states[m.group(1)]=m.group(2);continue
            m=re.fullmatch(r'(test_[A-Za-z0-9_]+) \([^)]*\) \.\.\. (ok|FAIL|ERROR|skipped.*)',line)
            if m:states[m.group(1)]='pass' if m.group(2)=='ok' else 'skip' if m.group(2).startswith('skipped') else 'fail'
        return states,dict(collections.Counter(states.values()))
    tests=d.get('tests',d.get('results',{}))
    states={}
    if isinstance(tests,dict):
        for k,v in tests.items():
            if isinstance(v,str):states[str(k)]=v
            elif isinstance(v,dict):states[str(k)]=v.get('state',v.get('status','unknown'))
    elif isinstance(tests,list):
        for r in tests:
            if isinstance(r,dict) and isinstance(r.get('id'),str):
                need(r['id'] not in states,'duplicate test ID')
                states[r['id']]=r.get('state',r.get('status','unknown'))
    if not states:
        for line in raw.splitlines():
            try:r=json.loads(line)
            except (ValueError,UnicodeDecodeError):continue
            if isinstance(r,dict) and isinstance(r.get('id'),str) and r.get('status',r.get('state')) in ('pass','fail','skip','disputed'):
                need(r['id'] not in states,'duplicate JSONL test ID')
                states[r['id']]=r.get('status',r.get('state'))
    if states:
        counts=dict(collections.Counter(states.values()))
    else:
        counts={k:v for k,v in d.items() if k in ('pass','passed','fail','failed','skip','skipped','total','assertions','cases') and type(v) is int}
    return states,counts
def main():
    a=argparse.ArgumentParser()
    for k in ('handoff','candidate','output','plan'):a.add_argument('--'+k,type=P,required=True)
    a=a.parse_args();I,C,O,Pn=[getattr(a,k).resolve() for k in ('handoff','candidate','output','plan')]
    need(not O.exists(),'fresh output directory');O.mkdir()
    kit=I/'parser-kit.zip'
    expected=next(x.split('  ',1)[0] for x in (I/'SHA256SUMS').read_text().splitlines() if x.split('  ',1)[1]=='parser-kit.zip')
    need(sha(kit.read_bytes())==expected,'parser kit hash changed')
    need(not (C/'node_modules').exists(),'fresh candidate without dependencies')
    with zipfile.ZipFile(kit) as z:
        for member in z.infolist():
            n=P(member.filename);need(not n.is_absolute() and '..' not in n.parts,'unsafe parser kit member')
        z.extractall(C)
    plan=json.loads(Pn.read_bytes());need(isinstance(plan,list) and len(plan)==len({r['script'] for r in plan}),'explicit unique script plan')
    for row in plan:
        name=row['script'];need(re.fullmatch(r'scripts/test-[A-Za-z0-9_-]+\.(?:py|mjs)',name) is not None,'not a scoped native test')
        suite=C/name;need(suite.is_file() and not suite.is_symlink(),'missing approved native test')
        args=[]
        for t in row.get('args',[]):
            if t=='PYTHON':args.append(sys.executable)
            elif t=='ROOT':args.append('.')
            elif t=='PY_WORKER':args.append('src/lib/recovery-python.py')
            else:raise ValueError('unapproved argument type')
        command=([sys.executable,'-I','-B'] if suite.suffix=='.py' else ['node'])+[name,*args]
        st=time.monotonic()
        try:
            r=subprocess.run(command,cwd=C,capture_output=True,timeout=180)
            rc=r.returncode;so=r.stdout;se=r.stderr
        except subprocess.TimeoutExpired as e:
            rc=None;so=e.stdout or b'';se=e.stderr or b''
        tag=suite.stem;(O/(tag+'.stdout')).write_bytes(so);(O/(tag+'.stderr')).write_bytes(se)
        tests,counts=report_shape(so,se)
        receipt=dict(script=name,suiteSha256=sha(suite.read_bytes()),exit=rc,durationMs=round((time.monotonic()-st)*1000,1),outputSha256=sha(so),stderrSha256=sha(se),tests=tests,counts=counts)
        with (O/'receipt.jsonl').open('a',encoding='utf8') as f:f.write(json.dumps(receipt,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n')
        print(name,rc,counts,flush=True)
if __name__=='__main__':main()
