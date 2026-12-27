"""Uncached original strict + depth runners on one private scoped candidate.
Only the handoff's supplied parser kit is extracted; no target code is executed.
Compact receipts are exported, raw logs remain local. No historical runner edits.
"""
from pathlib import Path
import argparse,collections,hashlib,json,os,re,runpy,stat,subprocess,sys,time,zipfile

def need(x,m):
    if not x:raise ValueError(m)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def jl(p,r):
    with p.open('a',encoding='utf8') as f:f.write(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n')
def main():
    p=argparse.ArgumentParser();p.add_argument('--handoff',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--tree',required=True);a=p.parse_args();h,c,o=a.handoff.resolve(),a.candidate.resolve(),a.output.resolve()
    need(not o.exists() and not o.is_relative_to(h) and not o.is_relative_to(c),'fresh output required')
    x=runpy.run_path(str(h/'tools/xxl.py'));x['verify']();src=x['collect'](c);base=x['source']();need(x['digest'](src)==a.tree and all(src.get(k)==v for k,v in base.items() if k!='scripts/recovery-inventory.mjs') and all(k in src for k in base),'unexpected historical path change or stale candidate bytes')
    o.mkdir();s=o/'scope';x['writecopy'](src,s)
    with zipfile.ZipFile(h/'parser-kit.zip') as z:
        need(all(not Path(i.filename).is_absolute() and '..' not in Path(i.filename).parts and not stat.S_ISLNK(i.external_attr>>16) for i in z.infolist()),'unsafe parser kit');z.extractall(s)
    need(x['digest'](x['collect'](s))==a.tree,'fresh candidate seal mismatch')
    env={**os.environ,'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1'};py=[sys.executable,'-X','utf8','-I','-S','-B']; receipt=o/'receipt.jsonl'
    prior=[json.loads(l) for l in (h/'prior/detail-jsbench-gates-native.jsonl').read_bytes().splitlines()];jl(receipt,{'kind':'intake','tree':a.tree,'baselinePathsUnchanged':sum(src.get(k)==v for k,v in base.items()),'candidatePaths':len(src),'python':sys.version.split()[0]})
    for lane,cmd,result in [('strict',py+['scripts/run-release-gates.py','--require-installed-stack','--scoped-build','--json',str(o/'strict.json')],o/'strict.json'),('depth',py+['scripts/run-depth-gates.py','--phase','all','--output-dir',str(o/'depth')],o/'depth/summary.json')]:
        st=time.monotonic();stdout=o/(lane+'.stdout');stderr=o/(lane+'.stderr')
        with stdout.open('xb') as so,stderr.open('xb') as se:
            proc=subprocess.run(cmd,cwd=s,env=env,stdout=so,stderr=se)
        r={'kind':'run','lane':lane,'tree':a.tree,'exit':proc.returncode,'durationMs':round((time.monotonic()-st)*1000,1),'stdoutSha256':sha(stdout),'stderrSha256':sha(stderr),'receiptSha256':sha(result) if result.is_file() else None};jl(receipt,r)
        if result.is_file():
            doc=json.loads(result.read_bytes());cur={r['id']:(r['state'],r['exit']) for r in doc['results']};old={r['id']:(r['state'],r['exit']) for r in prior if r.get('kind')=='child' and r.get('lane')==lane};need(len(cur)==len(doc['results']),'duplicate child ID')
            changes=[{'id':k,'prior':old.get(k),'current':cur.get(k)} for k in sorted(set(old)|set(cur)) if old.get(k)!=cur.get(k)];counts=dict(collections.Counter(r['state'] for r in doc['results']));jl(receipt,{'kind':'summary','lane':lane,'tree':a.tree,'exit':proc.returncode,'counts':counts,'compared':len(set(cur)&set(old)),'differences':changes})
            for child in doc['results']:
                extra={k:child[k] for k in ('counts','nestedCounts','pqCounts','registryTotals','fieldCounts','closureCounts','ms','receiptSha256','receiptBytes') if k in child and (isinstance(child[k],(dict,int,float)) or child[k] is None or k=='receiptSha256')};jl(receipt,{'kind':'child','lane':lane,'id':child['id'],'state':child['state'],'exit':child['exit'],**extra})
            if lane=='strict':
                lines=stdout.read_text(encoding='utf8',errors='replace').splitlines()+stderr.read_text(encoding='utf8',errors='replace').splitlines();norm=sorted(l.replace(str(s),'SCOPE').replace('\\','/') for l in lines if re.search(r'\berror TS\d+:',l));fp=hashlib.sha256(('\n'.join(norm)+'\n').encode()).hexdigest();prev=next(r for r in prior if r.get('kind')=='compiler-diagnostics');jl(receipt,{'kind':'compiler-diagnostics','count':len(norm),'fingerprint':fp,'priorCount':prev['count'],'priorFingerprint':prev['fingerprint'],'same':len(norm)==prev['count'] and fp==prev['fingerprint']})
            else:
                for n in ('test-java-depth','test-java-depth-boundary','test-java-depth-hardening','test-java-depth-coverage'):
                    path=o/'depth'/(n+'.json')
                    if path.exists():
                        j=json.loads(path.read_bytes());jl(receipt,{'kind':'java-receipt','suite':n,'cases':len(j.get('results',[])),'sha256':sha(path),'nativeJava':j.get('nativeJava'),'partialSelection':j.get('partialSelection')})
            print(lane,proc.returncode,counts,'prior difference',len(changes),flush=True)
        else:print(lane,'no structured receipt',proc.returncode,flush=True)
        need(x['digest'](x['collect'](s))==a.tree,'native runner modified source')
    jl(receipt,{'kind':'final-tree','tree':x['digest'](x['collect'](s)),'same':True})
if __name__=='__main__':main()
