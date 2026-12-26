"""Independent ordinary CLI witnesses on already approved real-source files.
Compare emitted native facts to isolated replay after removing only the known
group-dependent opaque ID; exact source, provider/family/operation/tier/spans
and coordinate/provenance fields must match. Never execute admitted code.
"""
import argparse,collections,hashlib,json,pathlib,subprocess,sys,time
P=pathlib.Path
def need(b,s):
    if not b:raise ValueError(s)
def rows(p):return [json.loads(l) for l in p.read_bytes().splitlines() if l.strip()]
def sha(b):return hashlib.sha256(b).hexdigest()
def fact(f):return {k:v for k,v in f.items() if k!='id'}
def key(f):return json.dumps(fact(f),sort_keys=True,separators=(',',':'))
def main():
    a=argparse.ArgumentParser()
    for k in ('input','base','candidate','base-raw','final-raw','output'):a.add_argument('--'+k,type=P,required=True)
    a.add_argument('--file',action='append',required=True);a=a.parse_args()
    I=a.input.resolve();manifest={f['id']:f for f in json.loads((I/'expansion.json').read_bytes())};split={f['id']:f['split'] for f in json.loads((I/'split.json').read_bytes())}
    before={f['file']:f for f in rows(a.base_raw)};after={f['file']:f for f in rows(a.final_raw)}
    need(len(before)==len(after)==31 and set(before)==set(after)==set(manifest),'approved replay population')
    seen=set();out=[]
    for fid in a.file:
        need(fid in manifest and fid not in seen,'file not unique approved');seen.add(fid);f=manifest[fid]
        g=f['path'].split('/');root=I.joinpath(*g[:2]);rel='/'.join(g[2:]);raw=root.joinpath(*g[2:]).read_bytes();need(sha(raw)==f['sha256'],'stale source digest')
        result={}
        for phase,tree,receipt in (('base',a.base.resolve(),before[fid]),('final',a.candidate.resolve(),after[fid])):
            need(receipt['sha256']==f['sha256'] and receipt['mode']=='isolated','receipt source/mode')
            st=time.monotonic();p=subprocess.run(['node',str(tree/'scripts/recovery-inventory.mjs'),'--root',str(root),'--file',rel,'--mode','isolated','--python',sys.executable,'--precision'],cwd=tree,capture_output=True,timeout=60)
            need(p.returncode in (0,2) and p.stdout,'ordinary CLI missing report')
            report=json.loads(p.stdout);need(report['version']==2 and report['mode']=='isolated' and report['scope']=='local-source-precision' and len(report['files'])==1,'ordinary CLI report contract')
            r=report['files'][0];need(r['sha256']==f['sha256'] and r['status']==receipt['status'] and r['reasons']==receipt['reasons'],'ordinary CLI status/source')
            need(collections.Counter(map(key,r['facts']))==collections.Counter(map(key,receipt['facts'])),'ordinary CLI native facts differ')
            need(all(o['evidenceTier']=='source-only' and o['provenance']['runtimeOwnership']=='not-established' for o in r['facts']),'unsupported runtime authority')
            result[phase]={'exit':p.returncode,'receiptSha256':sha(p.stdout),'elapsedMs':round((time.monotonic()-st)*1000,1),'facts':len(r['facts']),'status':r['status']}
        old={key(x) for x in before[fid]['facts']}
        new={key(x) for x in after[fid]['facts']}
        gains=[{k:x[k] for k in ('id','provider','family','operation','role','evidenceTier','start','end','anchorStart','anchorEnd')} for x in after[fid]['facts'] if key(x) not in old]
        losses=[{k:x[k] for k in ('id','provider','family','operation','role','evidenceTier','start','end','anchorStart','anchorEnd')} for x in before[fid]['facts'] if key(x) not in new]
        out.append(dict(file=fid,split=split[fid],sourceSha256=f['sha256'],language=after[fid]['language'],mode='isolated',ordinaryFactsExactExceptGroupIds=True,newFacts=gains,lostFacts=losses,**result))
    with a.output.open('x',encoding='utf8') as f:
        for r in out:f.write(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n')
    print(json.dumps({'checked':len(out),'gains':sum(len(r['newFacts']) for r in out),'losses':sum(len(r['lostFacts']) for r in out),'languages':sorted({r['language'] for r in out})},sort_keys=True))
if __name__=='__main__':main()
