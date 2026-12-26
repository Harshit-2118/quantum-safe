"""Measure true extraction changes using only frozen Precision projection and V3 scoring.

Receipts are generated before labels are read. Strict/canonical are separate endpoints.
No proposed adapter changes: the two factorial adapter columns deliberately alias the
same byte-identical frozen receipts, not duplicate prediction runs. Independent
capacity arithmetic verifies maximum possible cardinality at exact operation spans.
"""
import argparse, collections as co, hashlib, json, pathlib, runpy
P=pathlib.Path
MATCH=('operation','provider','family','evidenceTier')
NATIVE=('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty','explanation')
def rows(p):return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l]
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def enc(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def jl(p,r):p.write_text(''.join(enc(x)+'\n' for x in r),encoding='utf8')
def idx(rs,field='id'):
    out={r[field]:r for r in rs}
    assert len(out)==len(rs),'duplicate identity'
    return out
def strict_capacity(ls,ps,endpoint='strict'):
    """Exact attributes partition the graph; full spans consume capacity first."""
    a,b=('start','end') if endpoint=='strict' else ('anchorStart','anchorEnd')
    l=[r for r in ls if r['inclusion']=='eligible']
    p=[r for r in ps if r['inclusion']=='eligible']
    key=lambda r:(r['file'],r[a],*(r[k] for k in MATCH))
    caps=co.Counter((key(r),r[b]) for r in l)
    spans=co.Counter((key(r),r[b]) for r in p if r[a] is not None and r.get('locationKind')!='point')
    points=co.Counter(key(r) for r in p if r[a] is not None and r.get('locationKind')=='point')
    spanMatches=caps&spans
    remaining=co.Counter()
    for (k,end),n in (caps-spanMatches).items():remaining[k]+=n
    tp=sum(spanMatches.values())+sum((remaining&points).values())
    return {'tp':tp,'fp':len(p)-tp,'fn':len(l)-tp}
def related(l,p):return l['file']==p['file'] and any(x is not None and x==y for x in (p.get('start'),p.get('anchorStart')) for y in (l['start'],l['anchorStart']))
def slim(p):return {k:p.get(k) for k in ('id','start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','inclusion','productId')}
def rawsig(f):return tuple(f.get(k) for k in NATIVE)
def rawsite(f):return tuple(f.get(k) for k in ('start','end'))
def raw_semantic(f):return tuple(f.get(k) for k in NATIVE[:10])
def prove_receipt(folder,handoff,baseline):
    s=read(folder/'seal.json')
    assert s['manifestSha256']==sha(handoff/'expansion.json') and s['splitSha256']==sha(handoff/'split.json')
    for f,d in s['protected'].items():assert sha(baseline/'scripts'/f)==d
    for f,d in s['outputs'].items():assert sha(folder/f)==d,('stale replay receipt',f)
    return s
def ledger_proof(z,ls,ps,files,endpoint):
    li=idx([r for r in ls if r['inclusion']=='eligible']);pi=idx([r for r in ps if r['inclusion']=='eligible'])
    usedl=set();usedp=set();pairs={}
    a,b=('start','end') if endpoint=='strict' else ('anchorStart','anchorEnd')
    for r in z['rows'][endpoint]:
        l,p=r['label'],r['prediction']; file=r['file'];assert l is not None or p is not None
        if l is not None:assert l in li and l not in usedl and li[l]['file']==file;usedl.add(l);pairs[l]=p
        if p is not None:assert p in pi and p not in usedp and pi[p]['file']==file;usedp.add(p)
        if l and p:
            assert all(li[l][k]==pi[p][k] for k in MATCH)
            assert li[l][a]==pi[p][a] and (pi[p].get('locationKind')=='point' or li[l][b]==pi[p][b])
    assert usedl==set(li) and usedp==set(pi)
    c=strict_capacity(ls,ps,endpoint)
    assert all(c[k]==z[endpoint][k] for k in c),(endpoint,c,z[endpoint])
    return pairs,c
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for name in ('handoff','base','base-replay','final-replay','evidence'):a.add_argument('--'+name,required=True,type=P)
    a.add_argument('--source-review',required=True,type=P,help='Prior source-only syntax review generated without predictions')
    v=a.parse_args();h,b,bo,fo,e,sy=[getattr(v,k).resolve() for k in ('handoff','base','base_replay','final_replay','evidence','source_review')]
    assert not e.is_relative_to(h) and not e.is_relative_to(b)
    e.mkdir(exist_ok=True,parents=True)
    seals={phase:prove_receipt(p,h,b) for phase,p in [('base',bo),('final',fo)]}
    assert seals['base']['phase']=='base' and seals['final']['phase']=='final' and seals['base']['protected']==seals['final']['protected']
    S=runpy.run_path(str(b/'scripts/benchmark-v3-score.py'))
    labels=rows(h/'history/detail-v3-labels.jsonl');eligible=idx([l for l in labels if l['inclusion']=='eligible']);syntax=idx(rows(sy))
    assert len(labels)==479 and len(eligible)==315 and set(syntax)=={l['id'] for l in labels}
    files=idx(read(h/'expansion.json'));split=idx(read(h/'split.json'))
    assert set(files)==set(split) and len(files)==31
    for file,f in files.items():
      assert sha(h/f['path'])==f['sha256']==split[file]['sha256'] and f['repo']==split[file]['repo']
    scope=co.Counter((r['inclusion']) for r in labels);assert scope=={'eligible':315,'unknown':94,'excluded':70},scope
    coverage={r['file']:r for r in rows(h/'history/detail-v3-label-coverage.jsonl')}
    raw={};rawRows=[];rawDeltas=[];rawGainDiagnostics=[];supp=[];cost=[];docs={};scores={};assign={};ind=[];fact=[];slices=[];water=[];primary=[];primaryPred=[];risk=[];proof=[];matchedChanges=[];sealsOut=[];primaryFiles=[];allPred=[];allPairs=[];cover=[]
    for phase,folder in [('base',bo),('final',fo)]:
      for mode in ('project','isolated'):
        rr=rows(folder/f'raw-{phase}-{mode}.jsonl');raw[phase,mode]=idx(rr,'file');assert set(raw[phase,mode])==set(files)
        for rf in rr:
          assert rf['sha256']==files[rf['file']]['sha256'];idx(rf['facts'])
          rawRows.append(dict(phase=phase,**rf))
        for cohort in ('repair','replication'):
          p=folder/f'{phase}-{cohort}-{mode}.json';doc=read(p);docs[phase,mode,cohort]=doc
          fs=idx(doc['files']);expected={key for key,x in split.items() if x['split']==cohort};assert set(fs)==expected and all(fs[k]['sha256']==files[k]['sha256'] for k in fs)
          mrows=[{**f,'base':f['status'],'final':f['status'],**({'zeroEligibleReason':coverage[f['id']].get('zeroTargetReason') or coverage[f['id']].get('zeroEligibleReason')} if not any(l['file']==f['id'] for l in labels) else {})} for f in fs.values()]
          ls=[l for l in labels if l['file'] in fs];ps=[dict(p,phase=phase) for p in doc['predictions']];pi=idx(ps)
          for f in fs.values(): assert f['observations']==sum(p['file']==f['id'] for p in ps)
          legacy=read(folder/f'legacy-{phase}-{cohort}-{mode}.json');recovery=read(folder/f'recovery-{phase}-{cohort}-{mode}.json')
          assert doc['recoveryReceiptSha256']==sha(folder/f'recovery-{phase}-{cohort}-{mode}.json') and recovery['legacyReceiptSha256']==sha(folder/f'legacy-{phase}-{cohort}-{mode}.json')
          assert doc['splitSha256']==seals[phase]['splitSha256'] and doc['manifestSha256']==seals[phase]['manifestSha256']
          predNative=co.defaultdict(set);native=raw[phase,mode]
          for pred in ps:
            if pred.get('productId'):
              factRaw=idx(native[pred['file']]['facts']).get(pred['productId']);assert factRaw is not None,('raw product receipt missing',phase,mode,pred['id'])
              assert all(pred[k]==factRaw[k] for k in ('start','end','anchorStart','anchorEnd','evidenceTier'))
              predNative[pred['file']].add(pred['productId'])
          for x in doc['suppressed']:
            r=idx(native[x['file']]['facts']).get(x['id']);strong=pi[x['duplicateOf']]
            assert r and strong['evidenceTier']=='bound-static' and x['id'] not in predNative[x['file']]
            predNative[x['file']].add(x['id']);supp.append(dict(phase=phase,mode=mode,split=cohort,**x,raw=slim(r),companion=slim(strong)))
          for k in fs:
            assert predNative[k]==set(idx(native[k]['facts'])),('raw-transport count loss',phase,mode,k,len(predNative[k]),len(native[k]['facts']))
          z=S['score'](mrows,ls,ps,phase,str(h));scores[phase,mode,cohort]=z
          scorePath=folder/f'score-{phase}-{cohort}-{mode}.json'
          if scorePath.exists(): assert enc(read(scorePath))==enc(z),('same sealed score differs',phase,mode,cohort)
          else:scorePath.write_text(enc(z)+'\n',encoding='utf8')
          allPred.extend(dict(mode=mode,split=cohort,**p) for p in ps)
          allPairs.extend(dict(mode=mode,split=cohort,endpoint=ep,**pair) for ep in ('strict','canonical') for pair in z['rows'][ep])
          cover.extend(dict(phase=phase,mode=mode,**f) for f in fs.values())
          assign[phase,mode,cohort],c=ledger_proof(z,ls,ps,fs,'strict')
          _,ca=ledger_proof(z,ls,ps,fs,'canonical')
          ind.append(dict(phase=phase,mode=mode,split=cohort,strict=c,canonical=ca,allEligibleEndpointsOnce=True))
          fact.append(dict(phase=phase,split=cohort,mode=mode,oldAdapter=z['strict'],newAdapter=z['strict'],canonical=z['canonical'],coverage=z['coverage'],recommendations=z['recommendations'],adapterBytesIdentical=True,predictionSha256=sha(p),scoreSha256=sha(scorePath),rawRows=sum(len(native[k]['facts']) for k in fs),projectedRows=len(ps),legacyRows=len(legacy['predictions']),suppressed=len(doc['suppressed'])))
          sealsOut.append(dict(pairing=phase+'-old-and-new-identical',mode=mode,split=cohort,predictionSha256=sha(p),labelsSha256=sha(h/'history/detail-v3-labels.jsonl'),sourceManifestSha256=doc['manifestSha256'],splitSha256=doc['splitSha256'],strictScoreSha256=sha(scorePath),projectorSha256=seals[phase]['protected']['benchmark-precision-project.mjs'],scorerSha256=seals[phase]['protected']['benchmark-v3-score.py']))
          for dim,groups in z['slices'].items():slices.extend(dict(phase=phase,mode=mode,split=cohort,dimension=dim,value=val,**stat) for val,stat in groups.items())
          for f in fs.values():
            rp=[p for p in ps if p['file']==f['id']];rf=[p for p in doc['suppressed'] if p['file']==f['id']]
            water.append(dict(phase=phase,mode=mode,split=cohort,file=f['id'],admitted=True,status=f['status'],parserParsed=f['parserParsed'],recoveryStatus=f.get('recoveryStatus'),recoveryReasons=f.get('recoveryReasons'),rawFacts=len(native[f['id']]['facts']),suppressed=len(rf),projectedRows=len(rp),evidenceTiers=dict(co.Counter(p['evidenceTier'] for p in rp)),inclusion=dict(co.Counter(p['inclusion'] for p in rp)),strict=S['tally']([r for r in z['rows']['strict'] if r['file']==f['id']])))
          for r in z['rows']['strict']:
            if r['label'] is None:
              pred=pi[r['prediction']];near=[l for l in ls if related(l,pred)];el=[l for l in near if l['inclusion']=='eligible']
              diff=[[k for k in MATCH if l[k]!=pred[k]] for l in el]
              reason='no-related-operation-or-selector' if not near else 'only-unknown-or-excluded-related' if not el else 'taxonomy-mismatch' if all(diff) else 'span-or-single-use'
              risk.append(dict(phase=phase,mode=mode,split=cohort,file=pred['file'],prediction=pred['id'],nativeFact=pred.get('productId'),reason=reason,relatedLabelIds=[l['id'] for l in near],eligibleAttributeDifferences=diff,semanticFalsePositive='not-proven-by-matching-disagreement'))
          if mode=='project':primary.extend(z['rows']['strict']);primaryPred.extend(ps)
      for q in sorted(folder.glob('*.run.json')):cost.append(dict(phase=phase,receipt=q.name,**read(q)))
    # Keep all 33 prior native product gains (21 accepted Python strict,
    # eight JS raw, four Python raw unmatched) and six earlier Precision facts.
    # Prior IDs are measurement evidence, never supplied to product logic.
    oldGain=rows(h/'prior/detail-extraction-raw-delta.jsonl')
    oldIds={(r['mode'],r['file'],id) for r in oldGain for id in r['added']}
    strictPrior={(r['mode'],r['file'],r['nativeId']):r['id'] for r in rows(h/'prior/detail-extraction-gain-witness.jsonl') if r['gain']=='new-native-operation' and r['nativeId']}
    jsPrior={(r['mode'],r['file'],r['nativeFact']['id']) for r in rows(h/'prior/detail-extraction-raw-gain-diagnostics.jsonl') if r['language']=='javascript' and r['semanticChange']=='new-operation-site'}
    previousSix={(r['mode'],r['file'],r['id']) for r in rows(h/'prior/detail-extraction-prior-preservation.jsonl')}
    assert len(oldIds)==66 and len(strictPrior)==42 and len(jsPrior)==16 and len(previousSix)==12
    assert (set(strictPrior)|jsPrior) <= oldIds and not (oldIds&previousSix)
    prev=[]
    for mode,file,id in sorted(oldIds|previousSix):
      bm=idx(raw['base',mode][file]['facts']);fm=idx(raw['final',mode][file]['facts'])
      assert id in bm,'historical raw fact absent from replay'
      k=(mode,file,id);classification='prior-python-strict' if k in strictPrior else 'prior-js-raw' if k in jsPrior else 'previous-precision-six' if k in previousSix else 'prior-python-unmatched-raw'
      prev.append(dict(mode=mode,file=file,id=id,priorClass=classification,priorStrictLabel=strictPrior.get(k),retainedExact=fm.get(id)==bm[id],base=slim(bm[id]),final=slim(fm[id]) if id in fm else None))
    for mode in ('project','isolated'):
      for file in files:
        bb=raw['base',mode][file];ff=raw['final',mode][file];bi=idx(bb['facts']);fi=idx(ff['facts'])
        rawDeltas.append(dict(mode=mode,file=file,base=len(bi),final=len(fi),baseStatus=bb['status'],finalStatus=ff['status'],added=sorted(fi.keys()-bi.keys()),removed=sorted(bi.keys()-fi.keys()),changed=sorted(k for k in bi.keys()&fi.keys() if bi[k]!=fi[k])))
    # Show new raw facts even when the immutable strict taxonomy cannot award
    # credit. Exact-site reference neighbors are diagnostic only, never inputs
    # to extraction or projection. This includes valid out-of-rubric facts.
    for mode in ('project','isolated'):
      for file in files:
        cohort=split[file]['split'];before=idx(raw['base',mode][file]['facts']);after=idx(raw['final',mode][file]['facts'])
        fp=[r for r in docs['final',mode,cohort]['predictions'] if r['file']==file]
        for id,r in after.items():
          if before.get(id)==r:continue
          projected=[p for p in fp if p.get('productId')==id]
          suppressed=[s for s in supp if s['phase']=='final' and s['mode']==mode and s['file']==file and s['id']==id]
          assert len(projected)+len(suppressed)==1
          neighbor=[l for l in labels if related(l,dict(r,file=file))]
          exact=[l for l in neighbor if l['start']==r['start'] and l['end']==r['end']]
          ldiff=[dict(label=l['id'],inclusion=l['inclusion'],strictSpan=l in exact,rawDifferences=[k for k in MATCH if l[k]!=r[k]],projectedDifferences=[k for k in MATCH if l[k]!=projected[0][k]] if projected else None) for l in neighbor]
          pid=projected[0]['id'] if projected else None
          assigned=[l for l,pid0 in assign['final',mode,cohort].items() if pid and pid0==pid]
          priorSame=[x for x in before.values() if rawsite(x)==rawsite(r)]
          rawGainDiagnostics.append(dict(mode=mode,file=file,split=cohort,language=raw['final',mode][file]['language'],sourceSha256=files[file]['sha256'],nativeFact=slim(r),priorSameSite=[slim(x) for x in priorSame],semanticChange='same-id-metadata-change' if id in before else 'site-existing' if priorSame else 'new-operation-site',projected=[slim(p) for p in projected],suppressed=[s['duplicateOf'] for s in suppressed],assignedLabels=assigned,referenceNeighbors=ldiff,strictDisposition='matched' if assigned else 'suppressed-by-bound-companion' if suppressed else 'exact-span-taxonomy-mismatch' if any(l['inclusion']=='eligible' for l in exact) else 'neighbor-only-span-disagreement' if neighbor else 'outside-reference-site',semanticFalsePositive='not-proven-by-matching-disagreement'))
    # Ensure strict baseline actually reproduces previously submitted 67 identities.
    previous={r['label']:r['prediction'] for r in rows(h/'prior/detail-v3.jsonl') if r['phase']=='final' and r['label'] and r['prediction']}
    historicalUnmatched={r['prediction'] for r in rows(h/'prior/detail-v3.jsonl') if r['phase']=='final' and r['label'] is None}
    assert len(previous)==67 and len(historicalUnmatched)==128
    expectedSet={l['id'] for l in labels if l['inclusion']=='eligible'}
    rawStrictGain=co.Counter();transition=co.Counter();sites=[];trace=[]
    for lid,l in sorted(eligible.items()):
      file=l['file'];cohort=split[file]['split'];src=syntax[lid];entry=dict(id=lid,file=file,split=cohort,language=docs['base','project',cohort]['files'][next(i for i,x in enumerate(docs['base','project',cohort]['files']) if x['id']==file)]['language'],tier=l['evidenceTier'],provider=l['provider'],family=l['family'],operation=l['operation'],sourceSha256=files[file]['sha256'],start=l['start'],end=l['end'],anchorStart=l['anchorStart'],anchorEnd=l['anchorEnd'],syntax=src['syntax'],modes={})
      for mode in ('project','isolated'):
        stages={}
        for phase in ('base','final'):
          ps=docs[phase,mode,cohort]['predictions'];pid=assign[phase,mode,cohort][lid];hits=[p for p in ps if related(l,p)]
          facts=[r for r in raw[phase,mode][file]['facts'] if related(l,dict(r,file=file))]
          fh=next(f for f in docs[phase,mode,cohort]['files'] if f['id']==file)
          eligibleRelated=[p for p in hits if p['inclusion']=='eligible']
          exact=[p for p in eligibleRelated if p['start']==l['start'] and (p.get('locationKind')=='point' or p['end']==l['end'])]
          if pid:stage='matched';reason='Frozen strict scorer exact one-to-one assignment.'
          elif fh['status'] not in ('parsed','partial'):stage='unavailable-file';reason='File not eligible for source parsing.'
          elif src['syntax']=='unlocated':stage='syntax-unlocated';reason='Source syntax review did not locate the label interval.'
          elif exact:stage='adaptation-or-taxonomy-mismatch';reason='Eligible exact start/span exists; inspect provider, operation, family or tier; not fuzzy correspondence.'
          elif eligibleRelated:stage='strict-location-or-lifecycle-mismatch';reason='Related eligible operation/selector, not same strict span.'
          elif facts:stage='noneligible-or-suppressed-native-fact';reason='Raw fact at start/selector but no eligible projected row; uncertainty and suppression retained.'
          elif l['evidenceTier']=='bound-static':stage='bound-observation-not-emitted';reason='No eligible bound evidence; source-only cannot promote authority.'
          else:stage='source-evidence-not-emitted';reason='No eligible structured observation at operation start or selector.'
          stages[phase]=dict(stage=stage,reason=reason,matched=pid,related=[dict(slim(p),differences=[k for k in MATCH if p[k]!=l[k]]) for p in hits],rawRelated=[slim(r) for r in facts],parserParsed=fh['parserParsed'],status=fh['status'])
        a,c=stages['base']['matched'],stages['final']['matched'];new=bool(c and not a);state='retained' if a and c else 'lost' if a else 'unchanged-miss' if not c else 'extractor-only'
        gainEvidence=None
        if new:
          finalPred=next(p for p in docs['final',mode,cohort]['predictions'] if p['id']==c)
          nativeID=finalPred.get('productId')
          bm=idx(raw['base',mode][file]['facts']);fm=idx(raw['final',mode][file]['facts'])
          if nativeID:
            nf=fm[nativeID];previousRaw=[r for r in bm.values() if rawsite(r)==rawsite(nf)]
            exactPrior=[r for r in bm.values() if raw_semantic(r)==raw_semantic(nf)]
            if exactPrior:
              gain='prior-native-fact-newly-projected';state='reporting-only'
            elif previousRaw:
              gain='native-coordinate-or-role-correction' if any(all(r[k]==nf[k] for k in MATCH) for r in previousRaw) else 'changed-native-semantics'
            else:
              sameSemanticRelated=[r for r in bm.values() if all(r[k]==nf[k] for k in MATCH) and related(l,dict(r,file=file))]
              gain='native-coordinate-or-lifecycle-disagreement' if sameSemanticRelated else 'new-native-operation'
            gainEvidence=dict(id=lid,file=file,mode=mode,split=cohort,language=entry['language'],prediction=c,nativeId=nativeID,newFact=slim(nf),baseSameSite=[slim(r) for r in previousRaw],baseRelatedRaw=stages['base']['rawRelated'],sameRawAlreadyPresent=bool(exactPrior),gain=gain)
          else:
            basePred=docs['base',mode,cohort]['predictions'];same=[p for p in basePred if p['id']==c and all(p[k]==finalPred[k] for k in MATCH)]
            gain='legacy-row-already-present' if same else 'legacy-row-changed'
            gainEvidence=dict(id=lid,file=file,mode=mode,split=cohort,language=entry['language'],prediction=c,nativeId=None,newFact=slim(finalPred),baseSameSite=stages['base']['related'],gain=gain)
            state='reporting-only' if same else 'legacy-change-unattributed'
          proof.append(gainEvidence)
          rawStrictGain[mode,cohort,entry['language'],gain]+=1
        entry['modes'][mode]=dict(change=state,stages={'base-old':stages['base'],'base-new':stages['base'],'final-old':stages['final'],'final-new':stages['final']})
        transition[mode,state]+=1
        if state!='unchanged-miss':matchedChanges.append(dict(id=lid,mode=mode,split=cohort,language=entry['language'],change=state,before=a,after=c,rawGain=gainEvidence and gainEvidence['gain']))
      q=entry['modes']['project'];b0=q['stages']['base-old'];f0=q['stages']['final-new']
      trace.append(dict(id=lid,file=file,firstLoss=b0['stage'],finalLoss=f0['stage'],reason=b0['reason']+' '+f0['reason'],test='source syntax + direct product receipt + unchanged strict scorer + independent arithmetic',gain=q['change']))
      sites.append(entry)
    for mode in ('project','isolated'):
      base_pairs={lid:pid for cohort in ('repair','replication') for lid,pid in assign['base',mode,cohort].items() if pid}
      assert base_pairs==previous,('baseline matched identities drift',mode)
      assert {r['prediction'] for r in risk if r['phase']=='base' and r['mode']==mode}==historicalUnmatched
      for phase in ('base','final'):
        ss=[scores[phase,mode,cohort]['strict'] for cohort in ('repair','replication')]
        total=S['rates'](*(sum(x[k] for x in ss) for k in ('tp','fp','fn')))
        fact.append(dict(phase=phase,split='combined',mode=mode,oldAdapter=total,newAdapter=total,adapterBytesIdentical=True))
    for f in files:
      cohort=split[f]['split'];bf=next(x for x in docs['base','project',cohort]['files'] if x['id']==f);ff=next(x for x in docs['final','project',cohort]['files'] if x['id']==f)
      primaryFiles.append({**{k:bf[k] for k in ('id','repo','language','split','path','sha256','length','role')},'base':bf['status'],'final':ff['status'],'baseReasons':bf['reasons'],'finalReasons':ff['reasons'],'baseParserParsed':bf['parserParsed'],'finalParserParsed':ff['parserParsed']})
    # Preserve certified stronger companions, exact legacy raw rows and original matched IDs.
    controls=[]
    for mode in ('project','isolated'):
      for cohort in ('repair','replication'):
        bl=read(bo/f'legacy-base-{cohort}-{mode}.json')['predictions'];fl=read(fo/f'legacy-final-{cohort}-{mode}.json')['predictions']
        controls.append(dict(mode=mode,split=cohort,kind='legacy-unchanged',base=len(bl),final=len(fl),exact=bl==fl))
        bs=[r for r in supp if r['phase']=='base' and r['mode']==mode and r['split']==cohort];fs=[r for r in supp if r['phase']=='final' and r['mode']==mode and r['split']==cohort]
        before={(r['file'],r['id'],r['duplicateOf']) for r in bs};after={(r['file'],r['id'],r['duplicateOf']) for r in fs}
        controls.append(dict(mode=mode,split=cohort,kind='stronger-companion-preserved',base=len(before),final=len(after),removed=[list(x) for x in sorted(before-after)]))
    assert len(sites)==315 and {x['id'] for x in sites}==expectedSet
    for name,data in [
      ('v3',primary),('v3-files',primaryFiles),('v3-predictions',primaryPred),('v3-slices',slices),('v3-seals',sealsOut),('jsproof-factorial',fact),('jsproof-projected',allPred),('jsproof-pairs',allPairs),('jsproof-coverage',cover),('jsproof-sites',sites),('trace',trace),('jsproof-raw-product',rawRows),('jsproof-raw-delta',rawDeltas),('jsproof-raw-gain-diagnostics',rawGainDiagnostics),('jsproof-suppressions',supp),('jsproof-unmatched',risk),('jsproof-identity-transitions',matchedChanges),('jsproof-gain-witness',proof),('jsproof-prior-preservation',prev),('jsproof-controls',controls),('jsproof-independent-cardinality',ind),('waterfall',water),('cost',cost)]:
      jl(e/f'detail-{name}.jsonl',data)
    for name in ('detail-v3-labels','detail-v3-agreement','detail-v3-transforms'):
      (e/(name+'.jsonl')).write_bytes((h/'history'/(name+'.jsonl')).read_bytes())
    print(enc({'factorial':[{k:v for k,v in f.items() if k in ('phase','mode','split','oldAdapter','canonical','rawRows','projectedRows','legacyRows','suppressed')} for f in fact if f['mode']=='project'],'transitions':[dict(mode=m,state=s,count=n) for (m,s),n in sorted(transition.items())],'rawStrictGains':[dict(mode=m,split=s,language=l,gain=g,count=n) for (m,s,l,g),n in sorted(rawStrictGain.items())],'priorRawPreserved':sum(x['retainedExact'] for x in prev),'priorRawChecks':len(prev),'controls':controls,'rawNewByLanguage':[dict(mode=m,language=l,count=n) for (m,l),n in sorted(co.Counter((r['mode'],r['language']) for r in rawGainDiagnostics if r['semanticChange']=='new-operation-site').items())]}))
if __name__=='__main__':main()
