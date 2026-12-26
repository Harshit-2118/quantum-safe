"""Offline source-first baseline audit for JavaScript Evidence and Extraction XXL.
No predictions/labels feed product logic. Strict relation is independently
capacity-checked; near sites are triage evidence, not same-site matches.
"""
from __future__ import annotations
import argparse, collections, hashlib, json, pathlib, runpy
P=pathlib.Path
def read(p): return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l.strip()]
def write(p,rows): p.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows),encoding='utf8')
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
MATCH=('operation','provider','family','evidenceTier')
def related(a,b): return a['file']==b['file'] and (a['start']==b['start'] or a.get('anchorStart')==b['start'] or a['start']==b.get('anchorStart') or (a.get('anchorStart') is not None and a['anchorStart']==b.get('anchorStart')))
def exact(a,b): return a['file']==b['file'] and a['start']==b['start'] and (b.get('locationKind','span')=='point' or a['end']==b['end'])
def comparison(a,b): return [k for k in MATCH if a.get(k)!=b.get(k)]
def count(labs,preds):
    """Independent strict capacity count (span first, then exact-start points)."""
    def key(r):return (r['file'],r['start'],*(r[k] for k in MATCH))
    lab=collections.Counter((key(x),x['end']) for x in labs if x['inclusion']=='eligible')
    eligible=[x for x in preds if x['inclusion']=='eligible']
    spans=collections.Counter((key(x),x['end']) for x in eligible if x.get('locationKind','span')!='point')
    points=collections.Counter(key(x) for x in eligible if x.get('locationKind','span')=='point')
    paired=lab & spans
    remaining=collections.Counter()
    for (k,_),n in (lab-paired).items():remaining[k]+=n
    tp=sum(paired.values())+sum((points&remaining).values())
    return dict(tp=tp,fp=len(eligible)-tp,fn=sum(lab.values())-tp)
def summarize(row,keys): return {k:row.get(k) for k in keys}
RAW_KEYS=('id','start','end','anchorStart','anchorEnd','provider','family','operation','role','origin','evidenceTier','uncertainty')
PRED_KEYS=('id','start','end','anchorStart','anchorEnd','provider','family','operation','role','origin','evidenceTier','inclusion','locationKind','productId','mapping','uncertainty')
LABEL_KEYS=('id','start','end','anchorStart','anchorEnd','provider','family','operation','evidenceTier','inclusion')
def checked_pairs(labels,preds,pairs):
    li={x['id']:x for x in labels if x['inclusion']=='eligible'}
    pi={x['id']:x for x in preds if x['inclusion']=='eligible'}
    assert len(pi)==sum(x['inclusion']=='eligible' for x in preds)
    assert len(li)==sum(x['inclusion']=='eligible' for x in labels)
    lseen=set();pseen=set();assigned={};missing=set()
    for row in pairs:
        l,p=row['label'],row['prediction'];assert l or p
        if l:
            assert l in li and l not in lseen and li[l]['file']==row['file'];lseen.add(l);assigned[l]=p
        if p:
            assert p in pi and p not in pseen and pi[p]['file']==row['file'];pseen.add(p)
        if l and p: assert exact(li[l],pi[p]) and not comparison(li[l],pi[p]),(l,p)
        elif p:missing.add(p)
    assert lseen==set(li) and pseen==set(pi)
    c=count(labels,preds)
    assert c==dict(tp=sum(bool(x) for x in assigned.values()),fp=len(missing),fn=sum(not x for x in assigned.values()))
    return assigned,missing,c
def authority_candidates(a,auth):
    hits=[r for r in auth if r['span']==[a['start'],a['end']]]
    if not hits:
        hits=sorted([r for r in auth if r['span'][0]<=a['start']<r['span'][1]],key=lambda r:(r['span'][1]-r['span'][0],r['span']))[:1]
    return [summarize(r,('span','selector','kind','origin')) for r in hits]
def stage(l,matched,preds,raw,legacy,suppressions):
    ps=[x for x in preds if related(l,x)];rs=[x for x in raw if related(l,x)]
    ls=[x for x in legacy if related(l,x)];eligible=[x for x in ps if x['inclusion']=='eligible']
    exacts=[x for x in eligible if exact(l,x)]
    missing_native=not rs and not any(x['inclusion']=='eligible' for x in ls)
    if matched: tag,msg='matched','Actual one-use strict pairing.'
    elif exacts: tag,msg='adaptation-or-taxonomy-mismatch','Eligible exact operation point/span exists; inspect provider/family/operation/tier and one-to-one pairing.'
    elif eligible: tag,msg='strict-location-or-lifecycle-mismatch','An eligible observation starts at the operation or selector, but strict location/lifecycle differs.'
    elif l['evidenceTier']=='bound-static':tag,msg='bound-observation-not-emitted','Bound-static assertion not established by native raw or legacy evidence at this site.'
    elif l['evidenceTier']=='source-only':tag,msg='source-evidence-not-emitted','Source syntax located, but no eligible projected observation at operation or selector.'
    else:tag,msg='not-eligible','Not an eligible label.'
    if missing_native: root='no-related-native-or-legacy-eligible'
    elif rs and any(x['id'] in suppressions for x in rs): root='related-raw-companion-suppressed'
    elif rs: root='related-raw-native-present'
    else: root='related-legacy-eligible'
    return dict(stage=tag,reason=msg,matched=matched,earliestObserved=root,
        nativeRaw=[summarize(x,RAW_KEYS) for x in rs],
        projected=[{**summarize(x,PRED_KEYS),'differences':comparison(l,x),'exactPointOrSpan':exact(l,x)} for x in ps],
        legacy=[summarize(x,PRED_KEYS) for x in ls],
        companionSuppression=[suppressions[x['id']] for x in rs if x['id'] in suppressions])
def taxonomy_reason(l,st,syn,origins):
    # The queue is triage. A reference family/provider is not evidence of authority.
    if st['stage']=='adaptation-or-taxonomy-mismatch':
        ds={a for p in st['projected'] if p['inclusion']=='eligible' and p['exactPointOrSpan'] for a in p['differences']}
        return 'exact-site-taxonomy-review:'+','.join(sorted(ds)),'Retain existing observation; no extraction credit for equivalent spelling, caller attribution or tier promotion.'
    if st['stage']=='strict-location-or-lifecycle-mismatch':
        return 'nested-or-lifecycle-coordinate-review','Keep operation and selector intervals separately; do not equate adjacent or containing syntax.'
    if st['stage']=='bound-observation-not-emitted':
        return 'unestablished-bound-authority','Inspect lexical binding and receiver chain; a syntactic operation is not a bound fact or privileged runtime proof.'
    cand=[o['origin']['module'] for o in origins if o.get('origin')]
    if cand:
        return 'explicit-import-or-request-candidate','Check exact API dispatch and mutation; lexical module candidate is not installed/runtime authority or caller identity.'
    kinds=set(syn['exactNodeKinds'])
    if kinds & {'Assign','AnnAssign','VariableDeclaration','VariableStatement','ExpressionStatement','IfStatement','If','BinaryExpression','PropertyAssignment'}:
        return 'configuration-or-control-flow-syntax','Configuration declaration/field/branch is not an applied setting. Require typed/provider-backed receiver or explicit provenance.'
    if kinds & {'Call','CallExpression','NewExpression'} or any(o['kind'] in ('Call','CallExpression','NewExpression') for o in origins):
        return 'local-wrapper-or-opaque-receiver','Inspect admitted declaration/return/receiver lineage. Do not infer from names or directory; unresolved external or dynamic code stays unknown.'
    return 'other-located-syntax-needs-semantic-review','Independent AST locates source; no provider or runtime proof from the source span alone.'
def main():
    ap=argparse.ArgumentParser()
    for name in ('handoff','replay','census','source-review','authority','feasibility','out'):ap.add_argument('--'+name,type=P,required=True)
    a=ap.parse_args();root=a.handoff;replay=a.replay;out=a.out;out.mkdir(parents=True,exist_ok=True)
    files={r['id']:r for r in json.loads((root/'expansion.json').read_text())}
    split={r['id']:r['split'] for r in json.loads((root/'split.json').read_text())}
    assert len(files)==31 and set(split)==set(files)
    labels=read(root/'history/detail-v3-labels.jsonl');li={r['id']:r for r in labels};assert len(li)==479
    eligible={x['id'] for x in labels if x['inclusion']=='eligible'};assert len(eligible)==315
    source={r['id']:r for r in read(a.source_review)};nodes={r['id']:r['nodes'] for r in read(a.census)};auth={r['id']:r['nodes'] for r in read(a.authority)}
    assert set(source)==set(li) and set(nodes)==set(auth)==set(files)
    for fid,f in files.items():
        p=root/f['path'];b=p.read_bytes();assert digest(p)==f['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==f['blob']
        assert (root/f['license']).is_file()
    for l in labels:
        s=source[l['id']];assert s['file']==l['file'] and s['syntax'] in ('exact','contained')
        assert all(l[k]==s[k] for k in ('start','end','anchorStart','anchorEnd'))
        b=(root/files[l['file']]['path']).read_bytes();st=b.decode('utf8')
        assert 0<=l['start']<l['end']<=len(st) and 0<=l['anchorStart']<l['anchorEnd']<=len(st)
        assert l['provenance']['sha256']==files[l['file']]['sha256']
    oldpairs=[r for r in read(root/'prior/detail-v3.jsonl') if r['phase']=='final']
    oldpred=[{k:v for k,v in r.items() if k!='phase'} for r in read(root/'prior/detail-v3-predictions.jsonl') if r['phase']=='final']
    oldpi={r['id']:r for r in oldpred};assert len(oldpi)==374
    oa,ou,oc=checked_pairs(labels,oldpred,oldpairs);assert oc==dict(tp=67,fp=128,fn=248)
    prior_raw=read(root/'prior/detail-extraction-raw-product.jsonl')
    modes={};records=[];seals={}
    for mode in ('project','isolated'):
        pr=[];ps=[];legacy=[];supp={};stats={}
        native=read(replay/f'raw-base-{mode}.jsonl')
        nr={r['file']:r for r in native};assert set(nr)==set(files) and len(nr)==31
        assert all(r['sha256']==files[f]['sha256'] for f,r in nr.items())
        assert [{k:v for k,v in r.items() if k!='phase'} for r in prior_raw if r['phase']=='final' and r['mode']==mode]==native
        for cohort in ('repair','replication'):
            pp=replay/f'base-{cohort}-{mode}.json';sp=replay/f'score-base-{cohort}-{mode}.json';lp=replay/f'legacy-base-{cohort}-{mode}.json'
            d=json.loads(pp.read_text());z=json.loads(sp.read_text());lg=json.loads(lp.read_text())
            assert all(f['sha256']==files[f['id']]['sha256'] and split[f['id']]==cohort for f in d['files'])
            assert {f['id'] for f in d['files']}=={fid for fid in files if split[fid]==cohort}
            ca,cu,cc=checked_pairs([x for x in labels if split[x['file']]==cohort],d['predictions'],z['rows']['strict'])
            assert all(cc[k]==z['strict'][k] for k in cc)
            stats[cohort]=cc
            pr+=d['predictions'];ps+=z['rows']['strict'];legacy+=lg['predictions']
            for s in d['suppressed']:
                assert s['id'] not in supp;supp[s['id']]=s
            seals[f'{mode}-{cohort}']=dict(projected=digest(pp),strict=digest(sp),legacy=digest(lp),counts=cc)
        assigned,unmatched,counts=checked_pairs(labels,pr,ps)
        assert assigned==oa and unmatched==ou and {x['id']:x for x in pr}==oldpi
        assert {x['id'] for x in legacy if x['inclusion']=='eligible'} <= {x['id'] for x in pr if x['inclusion']=='eligible'}
        modes[mode]=dict(preds=pr,assigned=assigned,unmatched=unmatched,raw=nr,legacy=legacy,supp=supp)
        records.append(dict(mode=mode,counts=counts,splitCounts=stats,predictionExactPrior=len(pr),pairExactPrior=len(ps),rawFilesExactPrior=len(native),rawFacts=sum(len(r['facts']) for r in native),sourceCompanions=len(supp)))
    queue=read(root/'review-queue.jsonl');assert len(queue)==248
    assert {x['reviewId'] for x in queue}=={f'M{i:03}' for i in range(1,249)}
    assert {x['id'] for x in queue}=={l for l,p in oa.items() if p is None}
    feasibility={x['id']:x for x in read(a.feasibility)};assert len(feasibility)==123
    assert set(feasibility)=={x['id'] for x in queue if files[x['file']]['path'].endswith('.js')}
    qrows=[];sites=[]
    for l in [li[x] for x in sorted(eligible)]:
        fid=l['file'];s=source[l['id']];orig=authority_candidates(l,auth[fid])
        entry={**summarize(l,LABEL_KEYS),'file':fid,'split':split[fid],'language':modes['project']['raw'][fid]['language'],'sourceSha256':files[fid]['sha256'],'syntax':s['syntax'],'syntaxKinds':s['exactNodeKinds'],'anchorKinds':s['exactAnchorKinds'],'sourceAuthorityCandidates':orig,'modes':{}}
        for m,v in modes.items():
            raw=[{**r,'file':fid} for r in v['raw'][fid]['facts']]
            entry['modes'][m]=stage(l,v['assigned'][l['id']],v['preds'],raw,v['legacy'],v['supp'])
        sites.append(entry)
    by_id={x['id']:x for x in sites}
    for q in queue:
        l=li[q['id']];e=by_id[q['id']]
        assert q['file']==e['file'] and all(q[k]==e[k] for k in ('start','end','anchorStart','anchorEnd','sourceSha256','split'))
        assert all(q['modes'][m]['stages']['final-new']['stage']==e['modes'][m]['stage'] for m in modes)
        mechanism,why=taxonomy_reason(l,e['modes']['project'],source[l['id']],e['sourceAuthorityCandidates'])
        qrows.append({**e,'reviewId':q['reviewId'],'historicalQueueMatchesActualReplay':True,
            'mechanism':mechanism,'proofBoundary':why,'sourceFirstFeasibility':feasibility.get(q['id']),'semanticFalseNegative':'not-proven-by-strict-miss-alone',
            'reviewer':'internal source-first syntax and exact endpoint audit; human review pending',
            'counterexample':'Related operation/selector but wrong provider, tier or location is not a strict pairing; no inference from unbound identifier.'})
    unmatched=[]
    for pid in sorted(ou):
        p=oldpi[pid];fid=p['file'];candidates=[l for l in labels if related(l,p)]
        eligible_exact=[l for l in candidates if l['inclusion']=='eligible' and exact(l,p)]
        eligible_related=[l for l in candidates if l['inclusion']=='eligible']
        known_noneligible=[l for l in candidates if l['inclusion']!='eligible']
        raw=modes['project']['raw'][fid]['facts'];rs=[x for x in raw if x['id']==p.get('productId')]
        if p.get('productId'):assert len(rs)==1
        orig=authority_candidates(p,auth[fid])
        if eligible_exact: category='exact-eligible-taxonomy-or-one-use'
        elif eligible_related:category='eligible-selector-or-lifecycle'
        elif known_noneligible:category='related-unknown-or-excluded'
        else:category='no-related-reference-anchor'
        native_kind='source-only-native-fact' if rs else 'legacy-structured-observation'
        unmatched.append({**summarize(p,PRED_KEYS),'file':fid,'split':split[fid],'sourceSha256':files[fid]['sha256'],
            'category':category,'nativeKind':native_kind,'rawFact':summarize(rs[0],RAW_KEYS) if rs else None,
            'sourceAuthorityCandidates':orig,'relatedReferenceLabels':[{**summarize(l,LABEL_KEYS),'differences':comparison(l,p),'exactPointOrSpan':exact(l,p)} for l in candidates],
            'syntaxKinds':sorted({n[2] for n in nodes[fid] if n[:2]==[p['start'],p['end']]}),
            'semanticFalsePositive':'not-established-by-strict-unmatched-status','presentInBothModes':True,
            'boundary':'Keep genuine lexical syntax even outside labels; do not infer runtime authority from local names.'})
    assert len(unmatched)==128 and len(sites)==315
    # Prior three exposed challenge disputes. Preserve exact historic status,
    # operation and selector semantics; no retrospective relabel.
    disputes=[]
    for mode in ('project','isolated'):
        p=root/f'prior/detail-extraction-challenge-dispute-post11-{mode}-rows.jsonl'
        prior=read(p);assert {x['id'] for x in prior}=={'EX-066P','EX-100P','EX-T10'}
        for x in prior:
            assert x['same'] and x['previous']==x['replay']
            prev=x['previous']
            if x['id']=='EX-066P':
                assert not prev['strict'] and prev['factCount']==0
                verdict='conservative optional-member-access refusal; historical semantic miss, not falsely matched'
            else:
                assert prev['strict'] and prev['normalized'] and not prev['selector']
                verdict='strict operation exact; non-null assertion selector interval convention differs, not new extraction'
            disputes.append(dict(id=x['id'],mode=mode,sourceSha256=x['sourceSha256'],strict=prev['strict'],normalized=prev['normalized'],selector=prev['selector'],factCount=prev['factCount'],verdict=verdict,priorReplayEqual=True,priorReceiptSha256=digest(p)))
    controls=[]
    def reject(name,pred,pair):
        try: checked_pairs(labels,pred,pair)
        except AssertionError:controls.append(dict(id=name,state='pass',expected='reject invalid receipt',observed='AssertionError'))
        else: raise AssertionError(name)
    reject('AUD-DUP-PRED',oldpred+[oldpred[0]],oldpairs) if oldpred[0]['inclusion']=='eligible' else reject('AUD-DUP-PRED',oldpred+[next(x for x in oldpred if x['inclusion']=='eligible')],oldpairs)
    reject('AUD-DUP-PAIR',oldpred,oldpairs+[oldpairs[0]])
    reject('AUD-MISSING-ENDPOINT',oldpred,oldpairs[1:])
    pair=next(r for r in oldpairs if r['label'] and r['prediction']);bad=[dict(x) for x in oldpred]
    next(x for x in bad if x['id']==pair['prediction'])['provider']='foreign.namesake'
    reject('AUD-WRONG-PROVIDER',bad,oldpairs)
    bad=[dict(x) for x in oldpred];next(x for x in bad if x['id']==pair['prediction'])['start']+=1
    reject('AUD-WRONG-COORDINATE',bad,oldpairs)
    write(out/'detail-jsproof-queue.jsonl',qrows)
    write(out/'detail-jsproof-baseline-sites.jsonl',sites)
    write(out/'detail-jsproof-unmatched-baseline.jsonl',unmatched)
    write(out/'detail-jsproof-prior-disputes.jsonl',disputes)
    write(out/'detail-jsproof-audit-controls.jsonl',controls)
    ranks=collections.Counter((q['split'],q['language'],q['mechanism']) for q in qrows)
    stages=collections.Counter((q['split'],q['modes']['project']['stage'],q['modes']['project']['earliestObserved']) for q in qrows)
    um=collections.Counter((r['split'],r['category']) for r in unmatched)
    summary=dict(kind='baseline-independent-source-audit',sourceSeal={f.name:digest(f) for f in (a.census,a.source_review,a.authority)},
        historicalPredictionSha256=digest(root/'prior/detail-v3-predictions.jsonl'),historicalPairSha256=digest(root/'prior/detail-v3.jsonl'),
        historicalRawSha256=digest(root/'prior/detail-extraction-raw-product.jsonl'),feasibilitySha256=digest(a.feasibility),queueSha256=digest(root/'review-queue.jsonl'),
        labelSha256=digest(root/'history/detail-v3-labels.jsonl'),splitSha256=digest(root/'split.json'),replaySeals=seals,
        modes=records,queue=len(qrows),sites=len(sites),baselineUnmatched=len(unmatched),priorDisputes=len(disputes),controls=controls,
        rankedMechanisms=[dict(split=k[0],language=k[1],mechanism=k[2],count=n) for k,n in ranks.most_common()],
        stageCounts=[dict(split=k[0],stage=k[1],earliestObserved=k[2],count=n) for k,n in stages.most_common()],
        unmatchedCategories=[dict(split=k[0],category=k[1],count=n) for k,n in um.most_common()])
    write(out/'detail-jsproof-audit-summary.jsonl',[summary])
    print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()
