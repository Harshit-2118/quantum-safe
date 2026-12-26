"""Validate packed JSProof evidence against original supplied inputs.
Arithmetic/provenance checks only; native semantic behavior needs replay.
No target code executed. Run on a fresh review/evidence folder.
"""
import argparse, collections, copy, hashlib, json, pathlib
P=pathlib.Path
MATCH=('operation','provider','family','evidenceTier')
MODES=('project','isolated');PHASES=('base','final')
def require(test,reason):
    if not test: raise ValueError(reason)
def read(p): return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l.strip()]
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def idx(rows,key='id'):
    result={r[key]:r for r in rows};require(len(result)==len(rows),'duplicate '+key);return result
def exact(l,p):return p['file']==l['file'] and p['start']==l['start'] and (p.get('locationKind','span')=='point' or p['end']==l['end']) and all(l[k]==p[k] for k in MATCH)
def identity(rows):
    return {(r['file'],r['label'],r['prediction']) for r in rows}
def orig(h):
    files=idx(json.loads((h/'expansion.json').read_text()));split=idx(json.loads((h/'split.json').read_text()));labels=idx(read(h/'history/detail-v3-labels.jsonl'))
    require(len(files)==31 and set(files)==set(split),'original admission')
    for f in files.values():
        p=h/f['path'];b=p.read_bytes()
        require(sha(p)==f['sha256']==split[f['id']]['sha256'],'stale source hash '+f['id'])
        require(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==f['blob'],'source blob')
        require((h/f['license']).is_file(),'source license')
    eligible={k:v for k,v in labels.items() if v['inclusion']=='eligible'}
    require(len(labels)==479 and len(eligible)==315,'original eligible denominator')
    oldPred=idx([x for x in read(h/'prior/detail-v3-predictions.jsonl') if x['phase']=='final'])
    oldPair=[x for x in read(h/'prior/detail-v3.jsonl') if x['phase']=='final']
    miss={x['label'] for x in oldPair if x['prediction'] is None}
    unmatched={x['prediction'] for x in oldPair if x['label'] is None}
    matched={x['label']:x['prediction'] for x in oldPair if x['label'] and x['prediction']}
    expect=idx(read(h/'review-queue.jsonl'),'reviewId')
    require(len(miss)==248 and len(unmatched)==128 and len(matched)==67 and len(expect)==248,'original prior identities')
    require({x['id'] for x in expect.values()}==miss,'original queue differs')
    js=idx(read(h/'js-queue.jsonl'),'reviewId');require(len(js)==123 and set(js)<=set(expect),'original JS feasibility population')
    return dict(js=js,files=files,split=split,labels=labels,eligible=eligible,oldPred=oldPred,oldPair=oldPair,miss=miss,matched=matched,unmatched=unmatched,expect=expect,
       labelSha256=sha(h/'history/detail-v3-labels.jsonl'),splitSha256=sha(h/'split.json'),queueSha256=sha(h/'review-queue.jsonl'))
def tally(rows):
    return dict(tp=sum(bool(x['label'] and x['prediction']) for x in rows),fp=sum(x['label'] is None for x in rows),fn=sum(x['prediction'] is None for x in rows))
def validate_ledger(rows,pred,eligible):
    li=set();pi=set();matched={}
    for r in rows:
        l,p=r['label'],r['prediction']
        require(l or p,'empty pairing')
        if l:
            require(l in eligible and l not in li and eligible[l]['file']==r['file'],'duplicate/missing label endpoint');li.add(l);matched[l]=p
        if p:
            require(p in pred and p not in pi and pred[p]['file']==r['file'],'duplicate/missing prediction endpoint');pi.add(p)
        if l and p:require(exact(eligible[l],pred[p]),'paired taxonomy/span mismatch')
    require(li==set(eligible),'changed eligible identity set')
    require(pi=={k for k,v in pred.items() if v['inclusion']=='eligible'},'missing prediction endpoint')
    return matched
def check(o,d,complete):
    q=idx(d['queue'],'reviewId')
    require(set(q)==set(o['expect']),'missing/changed M IDs')
    base=idx(d['baseline-sites']);u=idx(d['unmatched-baseline']);s=d['audit-summary'][0]
    require(len(d['audit-summary'])==1,'duplicate audit summary')
    require(set(base)==set(o['eligible']),'changed eligible identity set')
    require(set(u)==o['unmatched'],'missing historical unmatched prediction')
    def source_row(r,l):
        require(r['file']==l['file'] and r['sourceSha256']==o['files'][l['file']]['sha256'],'stale source hash receipt')
        require(all(r[k]==l[k] for k in ('start','end','anchorStart','anchorEnd','provider','family','operation')),'changed source/taxonomy identity')
        require(r.get('evidenceTier',r.get('tier'))==l['evidenceTier'],'changed evidence tier')
        require(r['split']==o['split'][l['file']]['split'],'changed split')
    for k,b in base.items():
        source_row(b,o['eligible'][k])
        for mode in MODES:
            v=b['modes'][mode];p=v['matched'];require(p==o['matched'].get(k),'baseline matched identity drift')
            require(bool(p)==(v['stage']=='matched'),'baseline stage inconsistent')
            if p:
                r=o['oldPred'][p];require(exact(o['eligible'][k],r),'prior baseline pair mismatch')
            require(all(x['id'] in o['oldPred'] for x in v['projected']),'baseline-related prediction no longer admitted')
    for mid,r in q.items():
        old=o['expect'][mid];k=r['id'];require(k==old['id'] and k in o['miss'],'M-to-label mismatch')
        source_row(r,o['eligible'][k])
        require(r['modes']==base[k]['modes'],'queue/baseline site drift')
        require(all(r['modes'][m]['stage']==old['modes'][m]['stages']['final-new']['stage'] for m in MODES),'queue prior stage drift')
    require({r['id'] for r in q.values()}==o['miss'],'changed M label set')
    feasibility=idx(d['feasibility'],'reviewId');seal=d['feasibility-seal'][0]
    require(len(d['feasibility-seal'])==1 and len(feasibility)==123 and set(feasibility)==set(o['js']),'missing/duplicate JS feasibility identity')
    require(seal['count']==123 and seal['sourceFirst'] is True and seal['scannerPredictionsRead'] is False,'feasibility source-first seal')
    actualFeasibilitySha=hashlib.sha256(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in d['feasibility']).encode('utf8')).hexdigest()
    require(seal['feasibilitySha256']==s['feasibilitySha256']==actualFeasibilitySha,'feasibility seal versus baseline audit/actual rows')
    categories=collections.Counter(x['category'] for x in feasibility.values());tiers=collections.Counter(x['tier'] for x in feasibility.values())
    require(tiers=={'source-only':96,'bound-static':27} and all(seal['categoryCounts'].get(k,0)==v for k,v in categories.items()) and sum(seal['categoryCounts'].values())==123,'feasibility counts')
    require(sum(r['provider']=='node:crypto' and r['tier']=='bound-static' for r in feasibility.values())==4,'public feasibility census')
    require(sum(r['provider']=='node:internalBinding/crypto' and r['tier']=='bound-static' for r in feasibility.values())==23,'privileged feasibility census')
    for mid,r in feasibility.items():
        prior=o['js'][mid];require(r['id']==prior['id'] and r['id'] in o['eligible'],'JS feasibility review identity')
        source_row(r,o['eligible'][r['id']])
        require(q[mid].get('sourceFirstFeasibility')==r and r.get('missingFields') and r.get('adverse') and r.get('runtime')=='not-established','feasibility proof drift')
    for k,r in u.items():
        old=o['oldPred'][k];source_row_u=all(r.get(a)==old.get(a) for a in ('file','start','end','anchorStart','anchorEnd','provider','family','operation','evidenceTier','inclusion','productId','locationKind'))
        require(source_row_u,'changed unmatched prediction semantics')
        require(r['sourceSha256']==o['files'][old['file']]['sha256'],'stale unmatched source hash')
    require(s['queue']==len(q)==248 and s['sites']==len(base)==315 and s['baselineUnmatched']==len(u)==128,'fabricated totals')
    require(s['labelSha256']==o['labelSha256'] and s['splitSha256']==o['splitSha256'] and s['queueSha256']==o['queueSha256'],'stale source/label/split seal')
    oldcounts=tally(o['oldPair'])
    for m in s['modes']:
        require(m['counts']==oldcounts,'fabricated baseline totals')
    result=dict(M=len(q),eligible=len(base),priorUnmatched=len(u),feasibility=len(feasibility),publicBound=4,privilegedBound=23,baseline=oldcounts)
    if not complete:return result
    sites=idx(d['sites']);raw=d['raw-product'];v3=d['v3'];preds=d['v3-predictions'];factor=d['factorial']
    require(set(sites)==set(o['eligible']),'changed final eligible identity set')
    for mid,row in q.items():
        require(set(row.get('finalTransition',{}))==set(MODES),'missing queue final transitions')
        final=sites[row['id']]
        for mode in MODES:
            z=final['modes'][mode];before=z['stages']['base-old'];after=z['stages']['final-new'];join=row['finalTransition'][mode]
            require(join['change']==z['change'] and join['firstStage']==before['stage'] and join['finalStage']==after['stage'] and join['matched']==after['matched'],'queue final stage drift')
            require(join['relatedPredictions']==[x['id'] for x in after['related']] and join['rawRelatedFacts']==[x['id'] for x in after['rawRelated']],'queue final witness drift')
    # Packed project prediction universe and all project strict endpoints.
    projectmaps={}
    for phase in PHASES:
        ps=idx([x for x in preds if x['phase']==phase])
        pairs=[r for r in v3 if r['phase']==phase]
        projectmaps[phase]=validate_ledger(pairs,ps,o['eligible'])
        if phase=='base':
            require(identity(pairs)==identity(o['oldPair']),'historical base pair drift')
            require({k:{a:b for a,b in v.items() if a!='phase'} for k,v in ps.items()}=={k:{a:b for a,b in v.items() if a!='phase'} for k,v in o['oldPred'].items()},'baseline prediction drift')
    rawmap={(x['phase'],x['mode'],x['file']):x for x in raw}
    require(len(rawmap)==len(raw)==124,'missing raw file receipt')
    for (phase,mode,fid),r in rawmap.items():
        require(phase in PHASES and mode in MODES and fid in o['files'],'unadmitted raw product file')
        require(r['sha256']==o['files'][fid]['sha256'],'stale raw source hash')
        idx(r['facts'])
    actual={}
    for phase in PHASES:
        for mode in MODES:
            for cohort in ('repair','replication'):
                actual[(phase,mode,cohort)]=set()
    isolated_ids={}
    for k,row in sites.items():
        l=o['eligible'][k];source_row(row,l)
        for mode in MODES:
            stages=row['modes'][mode]['stages']
            require(stages['base-old']==stages['base-new'] and stages['final-old']==stages['final-new'],'changed frozen adapter branch')
            for phase in PHASES:
                r=stages[phase+'-old'];p=r['matched'];require(bool(p)==(r['stage']=='matched'),'stage/pair mismatch')
                if phase=='base':require(p==o['matched'].get(k),'baseline matched identity drift')
                if mode=='project':require(p==projectmaps[phase][k],'project site/pair drift')
                if p:
                    actual[(phase,mode,row['split'])].add(k)
                    key=(phase,mode,p);require(key not in isolated_ids,'duplicate assignment across sites');isolated_ids[key]=k
                    related=idx(r['related'])
                    require(p in related,'matched identity absent from related projections')
                    rr=related[p]
                    # Related projections may omit locationKind (legacy point rows).
                    require(rr['start']==l['start'] and all(rr.get(f)==l[f] for f in MATCH),'site witness taxonomy mismatch')
                    if rr.get('productId'):
                        facts=idx(rawmap[(phase,mode,l['file'])]['facts']);native=facts.get(rr['productId'])
                        require(native is not None,'missing native witness')
                        require(all(rr[f]==native[f] for f in ('start','end','anchorStart','anchorEnd','evidenceTier')),'native witness spans differ')
    require(len(factor)==12,'factorial cell count')
    for r in factor:
        require(r['oldAdapter']==r['newAdapter'] and r['adapterBytesIdentical'],'adapter changed')
        phase,mode,cohort=r['phase'],r['mode'],r['split'];c=r['oldAdapter'];cohorts=('repair','replication') if cohort=='combined' else (cohort,)
        tp=sum(len(actual[(phase,mode,s)]) for s in cohorts)
        n=sum(1 for x in o['eligible'].values() if o['split'][x['file']]['split'] in cohorts)
        require(c['tp']==tp and c['fn']==n-tp,'fabricated final totals')
        if mode=='project':
            project=tally([r for r in v3 if r['phase']==phase and o['split'][r['file']]['split'] in cohorts])
            require(all(c[x]==project[x] for x in project),'fabricated project pairing totals')
    # If compact isolated universe supplied, validate all endpoints too.
    if 'pairs' in d and 'projected' in d:
        for phase in PHASES:
            pp=idx([x for x in d['projected'] if x['phase']==phase and x['mode']=='isolated'])
            lp=[x for x in d['pairs'] if x['phase']==phase and x['mode']=='isolated' and x['endpoint']=='strict']
            pair_map=validate_ledger(lp,pp,o['eligible'])
            require(all(pair_map[k]==sites[k]['modes']['isolated']['stages'][phase+'-old']['matched'] for k in pair_map),'isolated site/pair drift')
            for r in factor:
                if r['phase']==phase and r['mode']=='isolated':
                    cohorts=('repair','replication') if r['split']=='combined' else (r['split'],)
                    c=tally([x for x in lp if o['split'][x['file']]['split'] in cohorts])
                    require(all(c[x]==r['oldAdapter'][x] for x in c),'fabricated isolated totals')
        result['isolatedEndpointCompleteness']='full compact pairing audit'
    else: result['isolatedEndpointCompleteness']='matched-ID and native witness audit only; no full isolated prediction universe packed'
    result.update(projectEndpoints=len(v3),rawReceipts=len(raw),finalSites=len(sites),factorialCells=len(factor),bothModeMatchedWitnesses=len(isolated_ids))
    return result
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--handoff',type=P,required=True);ap.add_argument('--evidence',type=P,required=True);ap.add_argument('--baseline-only',action='store_true');ap.add_argument('--out',type=P);a=ap.parse_args()
    o=orig(a.handoff)
    names=('queue','baseline-sites','unmatched-baseline','audit-summary','feasibility','feasibility-seal')
    if not a.baseline_only:names+=('sites','raw-product','factorial')
    d={k:read(a.evidence/f'detail-jsproof-{k}.jsonl') for k in names}
    if not a.baseline_only:
        for k in ('v3','v3-predictions'):d[k]=read(a.evidence/f'detail-{k}.jsonl')
        for k in ('pairs','projected'):
            f=a.evidence/f'detail-jsproof-{k}.jsonl'
            if f.is_file():d[k]=read(f)
        require((a.evidence/'detail-v3-labels.jsonl').read_bytes()==(a.handoff/'history/detail-v3-labels.jsonl').read_bytes(),'changed packed labels')
    complete=not a.baseline_only;receipt=check(o,d,complete)
    controls=[dict(id='EA-VALID-BASELINE',state='pass',observed=receipt)]
    def mutate(name,key,fn):
        bad=d.copy();bad[key]=copy.deepcopy(d[key]);fn(bad[key])
        try:check(o,bad,complete)
        except ValueError as exc:controls.append(dict(id=name,state='pass',expected='reject changed evidence',observed=str(exc)))
        else:raise ValueError('tamper accepted:'+name)
    mutate('EA-DUPLICATE-M','queue',lambda r:r.append(r[0]))
    mutate('EA-ELIGIBLE-SET','baseline-sites',lambda r:r.pop())
    mutate('EA-MISSING-PREDICTION','unmatched-baseline',lambda r:r.pop())
    mutate('EA-STALE-SOURCE-HASH','baseline-sites',lambda r:r[0].update(sourceSha256='0'*64))
    mutate('EA-FABRICATED-TOTAL','audit-summary',lambda r:r[0].update(queue=249))
    mutate('EA-FEASIBILITY-DUP','feasibility',lambda r:r.append(r[0]))
    mutate('EA-FEASIBILITY-SEAL','feasibility-seal',lambda r:r[0].update(feasibilitySha256='0'*64))
    if complete:
        mutate('EA-FINAL-PAIR-MISSING','v3',lambda r:r.pop())
        mutate('EA-FINAL-RAW-STALE','raw-product',lambda r:r[0].update(sha256='0'*64))
        mutate('EA-FACTORIAL-TOTAL','factorial',lambda r:r[0]['oldAdapter'].update(tp=r[0]['oldAdapter']['tp']+1))
        mutate('EA-QUEUE-FINAL-STAGE','queue',lambda r:r[0]['finalTransition']['project'].update(finalStage='fabricated'))
    if a.out:a.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in controls),encoding='utf8')
    print(json.dumps(dict(checks=len(controls),passed=len(controls),receipt=receipt,controls=[r['id'] for r in controls]),sort_keys=True))
if __name__=='__main__':main()
