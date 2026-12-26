"""Independent actual-CLI coordinate check for admitted real development files.
The source tree is read as static text; no target code is run.
Use the installed parser kit and ordinary source-inventory CLI, not mocks.
"""
import argparse,collections,hashlib,json,pathlib,subprocess,sys,time
P=pathlib.Path
def need(flag,reason):
    if not flag:raise ValueError(reason)
def read(p):return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l.strip()]
def digest(b):return hashlib.sha256(b).hexdigest()
def point(s,n):
    need(isinstance(n,int) and 0<=n<=len(s),'coordinate range')
    prefix=s[:n];line=prefix.count('\n')+1;tail=prefix.rsplit('\n',1)[-1]
    return dict(codepoint=n,utf8=len(prefix.encode('utf8')),utf16=len(prefix.encode('utf-16-le'))//2,line=line,column=len(tail.encode('utf-16-le'))//2+1)
def sig(f):
    return tuple(f[k] for k in ('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty','explanation'))
def check(cli,python,root,files,mode,expected):
    args=['node',str(cli),'--root',str(root),'--python',python,'--mode',mode,'--precision']
    for rel in files:args+=['--file',rel]
    t=time.monotonic()
    r=subprocess.run(args,capture_output=True,timeout=60)
    elapsed=round((time.monotonic()-t)*1e3,3)
    need(r.returncode in (0,2) and r.stdout,'CLI missing report')
    doc=json.loads(r.stdout);need(doc['version']==2 and doc['scope']=='local-source-precision','CLI precision contract')
    need(len(doc['files'])==len(files),'file scope');results=[]
    for f in doc['files']:
        rel=f['path'];need(rel in files,'unadmitted output path')
        meta=files[rel];b=(root/rel).read_bytes();s=b.decode('utf8');need(digest(b)==f['sha256']==meta['sha256'],'source hash drift')
        ids=[q['id'] for q in f['facts']];need(len(ids)==len(set(ids)),'duplicate native identity')
        checked=0
        for fact in f['facts']:
            need(fact['start']<=fact['anchorStart']<fact['anchorEnd']<=fact['end'] and fact['start']<fact['end'],'selector outside operation')
            for field,lo,hi in [('operation',fact['start'],fact['end']),('selector',fact['anchorStart'],fact['anchorEnd'])]:
                p,q=point(s,lo),point(s,hi);actual=fact['coordinates'][field]
                need(actual==dict(start=p,end=q),'actual CLI coordinate mismatch')
                cp=s[lo:hi];need(b[p['utf8']:q['utf8']].decode('utf8')==cp,'UTF8 mismatch')
                need(s.encode('utf-16-le')[2*p['utf16']:2*q['utf16']].decode('utf-16-le')==cp,'UTF16 mismatch')
                checked+=2
            need(fact['provenance']['lexicalProvider']==fact['provider'] and fact['provenance']['runtimeOwnership']=='not-established','runtime authority claim')
        e=expected.get(meta['id'])
        if e:
            need(collections.Counter(sig(x) for x in e['facts'])==collections.Counter(sig(x) for x in f['facts']),'ordinary CLI raw semantics differ')
            need(e['status']==f['status'],'ordinary CLI status differs')
        results.append(dict(file=meta['id'],sourceSha256=f['sha256'],facts=len(f['facts']),coordinatePoints=checked,status=f['status'],rawSemanticParity=e is not None))
    return dict(exit=r.returncode,reportSha256=digest(r.stdout),elapsedMs=elapsed,files=results,
                facts=sum(x['facts'] for x in results),coordinatePoints=sum(x['coordinatePoints'] for x in results))
def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--handoff',type=P,required=True);a.add_argument('--tree',type=P,required=True);a.add_argument('--replay',type=P,required=True)
    a.add_argument('--phase',choices=('base','final'),required=True);a.add_argument('--out',type=P,required=True)
    z=a.parse_args();h=z.handoff.resolve();cli=z.tree.resolve()/'scripts/recovery-inventory.mjs';src=json.loads((h/'expansion.json').read_text())
    groups=collections.defaultdict(dict)
    for f in src:
        p=P(f['path']);need(p.parts[0]=='expansion','unapproved source')
        group=p.parts[1];rel='/'.join(p.parts[2:]);groups[group][rel]=f
    rows=[]
    for mode in ('project','isolated'):
        expected={r['file']:r for r in read(z.replay/f'raw-{z.phase}-{mode}.jsonl')};need(len(expected)==31,'expected replay files')
        for i,(group,fs) in enumerate(sorted(groups.items()),1):
            receipt=check(cli,sys.executable,h/'expansion'/group,fs,mode,expected)
            rows.append(dict(id=f'EC-{mode}-{i}',phase=z.phase,mode=mode,group=group,**receipt))
    z.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows),encoding='utf8')
    print(json.dumps(dict(checks=len(rows),files=sum(len(x['files']) for x in rows),facts=sum(x['facts'] for x in rows),coordinatePoints=sum(x['coordinatePoints'] for x in rows),exitCounts=dict(collections.Counter(x['exit'] for x in rows)),allRawSemanticsExact=True)))
if __name__=='__main__':main()
