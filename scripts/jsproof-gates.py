"""Run the two approved uncached native gate commands on a fresh scoped copy.
No dependency installation, target execution or changed gate scripts.
"""
import argparse, collections, hashlib, json, os, pathlib, re, runpy, subprocess, sys, time, zipfile
P=pathlib.Path
def need(b,msg):
    if not b:raise ValueError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write(p,r):
    with p.open('x',encoding='utf8') as f:json.dump(r,f,sort_keys=True,separators=(',',':'));f.write('\n')
def append(p,r):
    with p.open('a',encoding='utf8') as f:f.write(json.dumps(r,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n')
def load_rows(p):
    return [json.loads(l) for l in p.read_bytes().splitlines() if l.strip()]
def execute(argv,cwd,out,env):
    started=time.monotonic()
    try:
        with (out.with_suffix('.stdout')).open('xb') as so,(out.with_suffix('.stderr')).open('xb') as se:
            p=subprocess.run(argv,cwd=cwd,env=env,stdout=so,stderr=se)
        rc=p.returncode
    except OSError:rc=None
    return {'exit':rc,'durationMs':round((time.monotonic()-started)*1000,1),'stdoutSha256':sha(out.with_suffix('.stdout')),'stderrSha256':sha(out.with_suffix('.stderr'))}
def main():
    a=argparse.ArgumentParser()
    for k in ('handoff','candidate','output'):a.add_argument('--'+k,type=P,required=True)
    a.add_argument('--tree',required=True);a=a.parse_args()
    handoff,candidate,out=(getattr(a,k).resolve() for k in ('handoff','candidate','output'));need(not out.exists(),'fresh output required')
    out.mkdir(parents=True)
    rec=out/'receipt.jsonl'
    x=runpy.run_path(str(handoff/'tools/xxl.py'));x['verify']()
    src=x['collect'](candidate);need(x['digest'](src)==a.tree,'candidate does not match supplied tree seal')
    protected=['scripts/run-release-gates.py','scripts/run-depth-gates.py','scripts/benchmark-v3-score.py','scripts/benchmark-precision-project.mjs','schemas/recovery-source-v1.schema.json','schemas/recovery-precision-v2.schema.json']
    base=x['source']();need(all(src[n]==base[n] for n in protected),'protected verification/contract bytes changed')
    tree=out/'scope';x['writecopy'](src,tree)
    need(not (tree/'node_modules').exists(),'dependency destination not clean')
    with zipfile.ZipFile(handoff/'parser-kit.zip') as z:
        # verified by original tool above; kit supplied for this exact purpose.
        for obj in z.infolist():
            n=P(obj.filename);need(not n.is_absolute() and '..' not in n.parts,'unsafe parser-kit member')
        z.extractall(tree)
    need(x['digest'](x['collect'](tree))==a.tree,'clean source reconstruction failed')
    env={**os.environ,'GOPROXY':'off','GOTOOLCHAIN':'local','GOSUMDB':'off','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1'}
    toolkit=subprocess.run(['node','-e','console.log(JSON.stringify({node:process.version,typescript:require("typescript/package.json").version,ajv:require("ajv/package.json").version,local:[require.resolve("typescript"),require.resolve("ajv")].every(p=>p.includes("/node_modules/"))}))'],cwd=tree,env=env,capture_output=True,timeout=10)
    need(toolkit.returncode==0,'actual parser-kit resolution')
    append(rec,{'kind':'intake','tree':a.tree,'sourceFiles':len(src),'protected':{n:hashlib.sha256(src[n]).hexdigest() for n in protected},'runtime':{**json.loads(toolkit.stdout),'python':sys.version.split()[0]},'offlineFlags':{'GOPROXY':'off','GOTOOLCHAIN':'local','GOSUMDB':'off','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1'}})
    py=[sys.executable,'-X','utf8','-I','-S','-B']
    strict_path=out/'strict.json'
    r=execute(py+['scripts/run-release-gates.py','--require-installed-stack','--scoped-build','--json',str(strict_path)],tree,out/'strict',env)
    append(rec,dict(kind='run',lane='strict',tree=a.tree,**r,receiptSha256=sha(strict_path) if strict_path.is_file() else None))
    if strict_path.is_file():
        strict=json.loads(strict_path.read_bytes());strict_cases=strict['results']
        counts=collections.Counter(x['state'] for x in strict_cases)
        old={x['id']:(x['state'],x['exit']) for x in load_rows(handoff/'prior/detail-extraction-gates-native.jsonl') if x.get('kind')=='child' and x.get('lane')=='strict'}
        cur={x['id']:(x['state'],x['exit']) for x in strict_cases};need(len(cur)==len(strict_cases),'duplicate strict cases')
        differences=[dict(id=i,historical=old.get(i),current=cur.get(i)) for i in sorted(set(old)|set(cur)) if old.get(i)!=cur.get(i)]
        append(rec,dict(kind='summary',lane='strict',tree=a.tree,counts=dict(counts),exit=r['exit'],childStateExitHistoricalComparisons=len(set(old)&set(cur)),historicalDifferences=differences))
        for row in strict_cases:
            content={k:row[k] for k in ('counts','nestedCounts','pqCounts','registryTotals','fieldCounts','closureCounts') if isinstance(row.get(k),dict)}
            append(rec,dict(kind='child',lane='strict',tree=a.tree,id=row['id'],state=row['state'],exit=row['exit'],**content))
        # Native compiler diagnostic count/fingerprint on sorted diagnostic lines.
        # Report current method explicitly; compare historical child state/exit,
        # not a digest made under a possibly different method.
        data=(out/'strict.stdout').read_text(encoding='utf8',errors='replace').splitlines()
        err=(out/'strict.stderr').read_text(encoding='utf8',errors='replace').splitlines()
        diagnostics=[x for x in data+err if re.search(r'\berror TS\d+:',x)]
        normalized=sorted(x.replace(str(tree),'SCOPE').replace('\\','/') for x in diagnostics)
        method='sorted lines matching error TS<number>; scope replaced; slash-normalized; LF joined'
        fingerprint=hashlib.sha256(('\n'.join(normalized)+'\n').encode()).hexdigest()
        prev=next(r for r in load_rows(handoff/'prior/detail-extraction-gates-native.jsonl') if r.get('kind')=='compiler-diagnostics')
        append(rec,dict(kind='compiler-diagnostics',count=len(normalized),fingerprint=fingerprint,method=method,historicalCount=prev['count'],historicalFingerprint=prev['fingerprint'],sameMethod=prev['method']==method,equal=prev['method']==method and prev['count']==len(normalized) and prev['fingerprint']==fingerprint))
        print('strict',r['exit'],dict(counts),'historical state/exit differences',len(differences),flush=True)
    else:print('strict no structured receipt',r['exit'],flush=True)
    need(x['digest'](x['collect'](tree))==a.tree,'strict mutated source')
    depth_dir=out/'depth'
    r=execute(py+['scripts/run-depth-gates.py','--phase','all','--output-dir',str(depth_dir)],tree,out/'depth',env)
    d=depth_dir/'summary.json'
    append(rec,dict(kind='run',lane='depth',tree=a.tree,**r,receiptSha256=sha(d) if d.is_file() else None))
    if d.is_file():
        depth=json.loads(d.read_bytes());cur={x['id']:(x['state'],x['exit']) for x in depth['results']}
        old={x['id']:(x['state'],x['exit']) for x in load_rows(handoff/'prior/detail-extraction-gates-native.jsonl') if x.get('kind')=='child' and x.get('lane')=='depth'}
        differences=[dict(id=i,historical=old.get(i),current=cur.get(i)) for i in sorted(set(old)|set(cur)) if old.get(i)!=cur.get(i)]
        append(rec,dict(kind='summary',lane='depth',tree=a.tree,counts=depth['counts'],exit=r['exit'],sameScopeBytes=depth['sameScopeBytes'],historicalDifferences=differences))
        for row in depth['results']:
            append(rec,dict(kind='child',lane='depth',tree=a.tree,**{k:row[k] for k in ('id','state','exit','ms','receiptSha256','receiptBytes')}))
        for name in ('test-java-depth','test-java-depth-boundary','test-java-depth-hardening','test-java-depth-coverage'):
            p=depth_dir/(name+'.json')
            if p.is_file():
                j=json.loads(p.read_bytes())
                append(rec,dict(kind='java-receipt',suite=name,receiptSha256=sha(p),cases=len(j.get('results',[])),**{k:j[k] for k in ('nativeJava','partialSelection','elapsedMs','planSha256') if k in j}))
                for row in j.get('results',[]):
                    append(rec,dict(kind='java-case',suite=name,id=row.get('id'),state=row.get('state')))
        print('depth',r['exit'],depth['counts'],'historical state/exit differences',len(differences),flush=True)
    else:print('depth no structured receipt',r['exit'],flush=True)
    after=x['digest'](x['collect'](tree))
    append(rec,dict(kind='seal',before=a.tree,after=after,equal=after==a.tree))
    need(after==a.tree,'final gate mutated source')
if __name__=='__main__':main()
