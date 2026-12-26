"""Fast, independent packed-receipt audit, not a product rerun or a human review.

Checks original scope and hashes, exact labels, no duplicate/missing endpoint,
maximum possible exact assignment, site stages and count/rate arithmetic.
Requires original handoff and result evidence folder. No target execution.
"""
import argparse, collections as C, hashlib, json, pathlib as P, math
DELTA=('operation','provider','family','evidenceTier')
def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rr(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x]
def unique(rows,key=lambda r:r['id']):
    d={key(r):r for r in rows};need(len(d)==len(rows),'duplicate identity');return d
def group(rows,key):
    into=C.defaultdict(list)
    for r in rows:into[key(r)].append(r)
    return into
def matching_count(ls,ps,ep):
    # Independent implementation: labels partition by exact file, attribute and
    # start, then exact spans consume capacity before point-only candidates.
    a,b=('start','end') if ep=='strict' else ('anchorStart','anchorEnd')
    def key(r):return (r['file'],r[a],*[r[k] for k in DELTA])
    gl=group(ls,key);gp=group([p for p in ps if p[a] is not None],key)
    n=0
    for k,l in gl.items():
        exact=C.Counter(x[b] for x in l);point=0
        for p in gp[k]:
            if p.get('locationKind')=='point':point+=1
            elif exact[p[b]]>0:exact[p[b]]-=1;n+=1
        n+=min(point,sum(exact.values()))
    return n
def rates(t,p,f):
    div=lambda a,b:a/b if b else None
    return dict(tp=t,fp=p,fn=f,eligible=t+f,precision=div(t,t+p),recall=div(t,t+f),f1=div(2*t,2*t+p+f))
def run(h,e):
    read=lambda key:rr(e/('detail-'+key+'.jsonl'))
    mf=unique(json.loads((h/'expansion.json').read_bytes()));sp=unique(json.loads((h/'split.json').read_bytes()))
    need(len(mf)==31 and set(mf)==set(sp),'file scope changed')
    for i,f in mf.items():
        target=h/f['path'];need(target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(h.resolve()) and sha(target)==f['sha256']==sp[i]['sha256'],'stale source hash')
    hist=h/'history/detail-v3-labels.jsonl'
    need(sha(hist)==sha(e/'detail-v3-labels.jsonl'),'changed original labels')
    labs=unique(rr(hist));eligible={i:r for i,r in labs.items() if r['inclusion']=='eligible'}
    need(len(labs)==479 and len(eligible)==315,'changed eligible population')
    preds=read('extraction-projected');pairs=read('extraction-pairs');files=read('extraction-coverage')
    pg=group(preds,lambda r:(r['phase'],r['mode'],r['split']));rg=group(pairs,lambda r:(r['phase'],r['mode'],r['split'],r['endpoint']));fg=group(files,lambda r:(r['phase'],r['mode'],r['split']))
    fact=unique(read('extraction-factorial'),lambda r:(r['phase'],r['mode'],r['split']))
    ind=unique(read('extraction-independent-cardinality'),lambda r:(r['phase'],r['mode'],r['split']))
    sites=unique(read('extraction-sites'));need(set(sites)==set(eligible),'missing or changed trace identities')
    expected={(p,m,s) for p in ('base','final') for m in ('project','isolated') for s in ('repair','replication')}
    need(set(pg)==set(fg)==set(ind)==expected and set(rg)=={(*k,e) for k in expected for e in ('strict','canonical')},'missing/extra phase or mode')
    packed_pairs=read('v3');packed_pred=read('v3-predictions')
    for phase in ('base','final'):
        pp=[{k:v for k,v in pr.items() if k not in ('mode','split')} for pr in preds if pr['phase']==phase and pr['mode']=='project']
        need(unique(pp)==unique([x for x in packed_pred if x['phase']==phase]),'primary projected set mismatch')
        pr=[{k:v for k,v in q.items() if k not in ('mode','split','endpoint')} for q in pairs if q['phase']==phase and q['mode']=='project' and q['endpoint']=='strict']
        def canon(rs):return sorted(json.dumps(x,sort_keys=True,separators=(',',':')) for x in rs)
        need(canon(pr)==canon([r for r in packed_pairs if r['phase']==phase]),'primary ledger mismatch')
    raw=unique(read('extraction-raw-product'),lambda r:(r['phase'],r['mode'],r['file']))
    sups=group(read('extraction-suppressions'),lambda r:(r['phase'],r['mode'],r['split']))
    need(set(raw)=={(p,m,f) for p,m in [('base','project'),('base','isolated'),('final','project'),('final','isolated')] for f in mf},'raw receipt scope')
    for phase,mode,split in sorted(expected):
        k=(phase,mode,split);current={i:r for i,r in eligible.items() if sp[r['file']]['split']==split}
        allp=unique(pg[k]);ps={i:r for i,r in allp.items() if r['inclusion']=='eligible'}
        ff=unique(fg[k]);scope={f for f in mf if sp[f]['split']==split}
        need(set(ff)==scope,'admission changed')
        for f,o in ff.items():
            need(o['sha256']==mf[f]['sha256'] and raw[phase,mode,f]['sha256']==mf[f]['sha256'],'stale file receipt')
            admitted=[p for p in allp.values() if p['file']==f]
            need(len(admitted)==o['observations'],'missing prediction row')
            native=unique(raw[phase,mode,f]['facts'])
            links=[p['productId'] for p in admitted if p.get('productId')]
            for s in sups[k]:
                if s['file']!=f:continue
                need(s['duplicateOf'] in allp and allp[s['duplicateOf']]['evidenceTier']=='bound-static','unproved companion')
                links.append(s['id'])
            need(len(links)==len(set(links)) and set(links)==set(native),'raw projection lost or duplicated a fact')
        need(all(p['file'] in scope for p in allp.values()),'prediction file out of scope')
        for ep in ('strict','canonical'):
            seenL={};seenP=set();n=0;rows=rg[(*k,ep)];a,b=('start','end') if ep=='strict' else ('anchorStart','anchorEnd')
            for r in rows:
                l,p=r['label'],r['prediction'];need(l or p,'empty ledger row')
                if l:
                    need(l in current and l not in seenL and current[l]['file']==r['file'],'duplicate or extra label assignment');seenL[l]=p
                if p:
                    need(p in ps and p not in seenP and ps[p]['file']==r['file'],'duplicate, missing or extra prediction assignment');seenP.add(p)
                if l and p:
                    ll,pp=current[l],ps[p];need(all(ll[x]==pp[x] for x in DELTA) and ll[a]==pp[a] and (pp.get('locationKind')=='point' or ll[b]==pp[b]),'incompatible assigned edge');n+=1
            need(set(seenL)==set(current) and seenP==set(ps),'missing end-point assignment')
            need(n==matching_count(list(current.values()),list(ps.values()),ep),'nonmaximum matching')
            result=rates(n,len(ps)-n,len(current)-n)
            target=fact[k]['oldAdapter' if ep=='strict' else 'canonical']
            for x,val in result.items():need(target[x]==val,'fabricated factor total/rate')
            need(all(ind[k][ep][x]==v for x,v in result.items() if x in ('tp','fp','fn')),'fabricated independent totals')
            if ep=='strict':
                need(fact[k]['oldAdapter']==fact[k]['newAdapter'] and fact[k]['adapterBytesIdentical'] is True,'adapter changed')
                for label,pred in seenL.items():
                    st=sites[label]['modes'][mode]['stages'][phase+'-old'];new=sites[label]['modes'][mode]['stages'][phase+'-new']
                    need(st==new and st['matched']==pred and (st['stage']=='matched')==bool(pred),'stage receipt mismatch')
    for phase in ('base','final'):
        for mode in ('project','isolated'):
            fs=[fact[phase,mode,s]['oldAdapter'] for s in ('repair','replication')]
            x=rates(*(sum(f[k] for f in fs) for k in ('tp','fp','fn')))
            need(fact[phase,mode,'combined']['oldAdapter']==x and fact[phase,mode,'combined']['newAdapter']==x,'fabricated combined counts')
    print(json.dumps({'validatedFiles':31,'labels':479,'eligible':315,'pairingGroups':16,'nativeFileModes':len(raw),'allChecked':True},sort_keys=True))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--handoff',required=True,type=P.Path);p.add_argument('--evidence',required=True,type=P.Path);a=p.parse_args();run(a.handoff,a.evidence)
if __name__=='__main__':main()
