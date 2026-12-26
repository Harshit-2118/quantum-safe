"""Join independent baseline M audit to each final site transition once.
No scoring changes. The packed queue retains the baseline audit separately.
"""
import argparse,collections,hashlib,json,pathlib
P=pathlib.Path
def need(x,s):
    if not x:raise ValueError(s)
def read(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def join(queue,sites):
    qids={q['reviewId'] for q in queue};byid={x['id']:x for x in sites}
    need(len(queue)==len(qids)==248 and qids=={f'M{i:03}' for i in range(1,249)},'M identity population')
    need(len(sites)==len(byid)==315,'eligible site population')
    unmatched={x['id'] for x in sites if x['modes']['project']['stages']['base-old']['matched'] is None}
    need({q['id'] for q in queue}==unmatched,'baseline missing label population')
    old=[]
    for q in queue:
        x=byid[q['id']]
        need(all(q[k]==x[k] for k in ('file','split','language','start','end','anchorStart','anchorEnd','sourceSha256','provider','family','operation')) and q['evidenceTier']==x['tier'],'source or taxonomy drift')
        transitions={}
        for mode in ('project','isolated'):
            z=x['modes'][mode];s=z['stages'];b=s['base-old'];f=s['final-new']
            need(s['base-old']==s['base-new'] and s['final-old']==s['final-new'],'adapter drift')
            need(q['modes'][mode]['matched']==b['matched'] and q['modes'][mode]['stage']==b['stage'],'baseline stage drift')
            need(bool(f['matched'])==(f['stage']=='matched'),'final stage drift')
            need(z['change'] not in ('retained','lost'),'baseline M cannot be retained/lost')
            transitions[mode]=dict(change=z['change'],firstStage=b['stage'],finalStage=f['stage'],matched=f['matched'],
                relatedPredictions=[r['id'] for r in f['related']],rawRelatedFacts=[r['id'] for r in f['rawRelated']],
                reason=f['reason'])
        old.append({**q,'finalTransition':transitions})
    return old
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--queue',type=P,required=True);a.add_argument('--sites',type=P,required=True);a.add_argument('--out',type=P,required=True);a.add_argument('--receipt',type=P,required=True);z=a.parse_args()
    q,s=read(z.queue),read(z.sites);r=join(q,s)
    with z.out.open('x',encoding='utf8') as f:
        for row in r:f.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
    ct=collections.Counter((m,x['split'],x['finalTransition'][m]['change'],x['finalTransition'][m]['finalStage']) for x in r for m in ('project','isolated'))
    receipt=dict(queueSha256=sha(z.queue),sitesSha256=sha(z.sites),joinedSha256=sha(z.out),M=len(r),sitePopulation=len(s),modeTransitions=2*len(r),
        counts=[dict(mode=k[0],split=k[1],change=k[2],finalStage=k[3],count=n) for k,n in sorted(ct.items())])
    z.receipt.write_text(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n',encoding='utf8')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
