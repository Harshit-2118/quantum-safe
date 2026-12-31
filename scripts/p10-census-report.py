"""Separate source-first Phase10 field endpoint, retaining old matcher and original raw commands.
No detector execution or label adaptation; raw predictions remain private. Opaque evidence only.
"""
import collections as C,hashlib,json,pathlib,sys,runpy
P=pathlib.Path
def load(p):return json.loads(p.read_text())
def rows(p):return [json.loads(l) for l in p.read_text().splitlines() if l]
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)
def h(x):return hashlib.sha256(canon(x).encode()).hexdigest()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write(p,rr):p.write_text(''.join(canon(r)+'\n' for r in rr))
def count(rr,k):return dict(C.Counter(str(r.get(k)) for r in rr))
def summarize(pp):
 return dict(C.Counter(str(r['exit']) for r in pp))
def run(outer,source,review,closure,historical,before,after,out,tree,baseaudit=None,finalaudit=None):
 out.mkdir()
 assert sha(source/'labels.json')==load(source/'seal.json')['hashes']['labels.json']
 seal=load(review/'seal.json');assert sha(review/'labels.json')==seal['labelsSha256'] and sha(review/'details.json')==seal['detailsSha256'] and sha(review/'files.json')==seal['filesSha256']
 m=load(source/'manifest.json');stratum={x['id']:x['stratum'] for x in m};group={x['id']:x['group'] for x in m};sourceHash={x['id']:x['sha256'] for x in m}
 labels=load(review/'labels.json');a=load(before/'predictions.json');b=load(after/'predictions.json')
 compare=runpy.run_path(str(P(__file__).with_name('phase8-field-score.py')))['compare']
 details=[];summaries=[];deltas=[];newqual=[];ordinaryPublicTransitions=[]
 pred_fields=('fileId','command','mode','start','end','origin','operation','role','provider','family','category','setting','settingState','settingStart','settingEnd','nativeBound','publicMatch','purpose','recommendation','claimTier','callers','sourceKind','uncertainty','relation')
 def key(r):return tuple(r.get(k) for k in pred_fields)
 countsA=C.Counter(key(r) for r in a);countsB=C.Counter(key(r) for r in b)
 for direction,delta in (('added',countsB-countsA),('withdrawn',countsA-countsB)):
  for k,n in sorted(delta.items(),key=lambda i:repr(i[0])):
   r=dict(zip(pred_fields,k)); c=r['command'];g1=r['start'];g2=r['end'];file=r['fileId'];mode=r['mode']
   possible=[l for l in labels if l['fileId']==file and c in l['mode'] and l['start']==g1 and (c=='ordinary' or l['end']==g2) and (c!='configuration' or l.get('settingStart')==r.get('settingStart') and l.get('settingEnd')==r.get('settingEnd'))]
   claims=('origin','category','setting','settingState') if c=='configuration' else ('origin','operation','role','provider','family')
   compatible=[l for l in possible if all(l.get(x) is None or l.get(x)==r.get(x) for x in claims)]
   for j in range(n):
    deltas.append({'id':h([direction,k,j])[:32],'kind':'native-prediction-delta','tree':tree,'direction':direction,'fileId':file,'sourceSha256':sourceHash[file],'command':c,'mode':mode,'geometryDigest':h([sourceHash[file],g1,g2,r.get('settingStart'),r.get('settingEnd')]),'origin':r['origin'],'operation':r['operation'],'role':r['role'],'provider':r['provider'],'family':r['family'],'tier':r['claimTier'],'settingKind':r['setting'],'category':r['category'],'publicMatch':r['publicMatch'],'nativeBound':r['nativeBound'],'reviewStatus':'compatible-confirmed-geometry' if any(l['state']=='positive' for l in compatible) else 'disputed-geometry' if compatible else 'incompatible-or-unassessed','reviewLabelIds':[l['labelId'] for l in compatible],'scope':'no precision inference from absent truth; one changed prediction not one recovered invocation','batch':'P10-FIELD-CAPTURE'})
 endpoint_sets=[('phase10-public-source-v2',labels),('reference8-reannotated-diagnostic-only',load(historical/'labels.json'))]
 for endpoint,truth in endpoint_sets:
  for command in ('ordinary','optional','configuration'):
   for mode in ('isolated','project'):
    for scorer in ('configuration',) if command=='configuration' else ('operation','owner','family','exact'):
     for s in sorted(set(stratum.values())):
      # New labels are command-specific. For historical reference reannotation,
      # retain original noneligible labels as unknown, never score missing geometry.
      ll=[]
      for l in truth:
       if stratum[l['fileId']]!=s:continue
       if endpoint.startswith('phase10'):
        if command in l['mode']:ll.append(l)
       else:ll.append(dict(l,state='unknown' if l['state']=='positive' and command not in l['mode'] else l['state']))
      def one(pp):
       ps=[p for p in pp if p['command']==command and p['mode']==mode and stratum[p['fileId']]==s]
       z=compare(ll,ps,scorer,command,mode);return z,{p['predId']:p for p in ps}
      x,xp=one(a);y,yp=one(b)
      lx={r['id']:r for r in x['outcomes'] if r['kind']=='label'}
      ly={r['id']:r for r in y['outcomes'] if r['kind']=='label'}
      assert lx.keys()==ly.keys()
      by={l['labelId']:l for l in ll}
      def qualified(out,p):
       return sum(bool(p[r['pair']].get('publicMatch')) for r in out.values() if r['state']=='tp')
      summary={'id':h([endpoint,command,mode,scorer,s])[:32],'tree':tree,'endpoint':endpoint,'command':command,'mode':mode,'scorer':scorer,'stratum':s,'baselineLabels':x['labelCounts'],'candidateLabels':y['labelCounts'],'baselinePredictions':x['predictionCounts'],'candidatePredictions':y['predictionCounts'],'baselinePublicQualified':qualified(lx,xp) if command=='ordinary' else None,'candidatePublicQualified':qualified(ly,yp) if command=='ordinary' else None,'precision':None,'reason':'partial source truth; unknown, unassessed, correctly empty and withheld source authority separate; historical private geometry not supplied'}
      if endpoint.startswith('phase10'):
       scopeCounts={}
       for authority in sorted(set(l.get('authority') for l in ll)):
        ids=[l['labelId'] for l in ll if l.get('authority')==authority]
        scopeCounts[authority]={'baseline':dict(C.Counter(lx[i]['state'] for i in ids)),'candidate':dict(C.Counter(ly[i]['state'] for i in ids))}
       summary['authorityBreakdown']=scopeCounts
      summaries.append(summary)
      for lid,u in lx.items():
       v=ly[lid];l=by[lid]
       if endpoint.startswith('phase10') and command=='ordinary' and scorer=='owner' and l['state']=='positive':
        was=u['state']=='tp' and bool(xp[u['pair']].get('publicMatch')); now=v['state']=='tp' and bool(yp[v['pair']].get('publicMatch'))
        if was!=now:ordinaryPublicTransitions.append({'labelId':lid,'fileId':l['fileId'],'mode':mode,'stratum':s,'before':was,'after':now})
       if u['state']!=v['state']:
        row={'id':h([endpoint,command,mode,scorer,lid])[:32],'tree':tree,'endpoint':endpoint,'kind':'label-transition','labelId':lid,'fileId':l['fileId'],'command':command,'mode':mode,'scorer':scorer,'stratum':s,'authority':l.get('authority'),'role':l['role'],'origin':l['origin'],'before':u['state'],'after':v['state'],'reason':v.get('reason'),'batch':'P10-FIELD-CAPTURE'}
        details.append(row)
        if endpoint.startswith('phase10') and l['state']=='positive' and u['state']=='fn' and v['state']=='tp' and ((command=='configuration' and scorer=='configuration') or (command=='optional' and scorer=='owner')):
         newqual.append(row)
 # A single exact prediction can be compared under separate operation/family/owner endpoints,
 # but no combined gain. Source role/authority adjudication of known matches/misses, opaque only.
 for d in load(review/'details.json'):details.append(dict(d,tree=tree,kind='source-consensus',batch='P10-FIELD-TRUTH'))
 rb=load(before/'runs.json');rc=load(after/'runs.json')
 assert len(rb)==len(rc)==87 and [(r['id'],r['files']) for r in rb]==[(r['id'],r['files']) for r in rc]
 cvb={(r['fileId'],r['command'],r['mode']):r for r in load(before/'coverage.json')};cvc={(r['fileId'],r['command'],r['mode']):r for r in load(after/'coverage.json')}
 assert cvb.keys()==cvc.keys() and len(cvb)==150
 sourceClosure=load(closure);closures=C.defaultdict(list)
 for q in sourceClosure['rows']:closures[q['fileId']].append(q)
 cover=[];runrows=[]
 for (f,c,m0),x in sorted(cvb.items()):
  y=cvc[(f,c,m0)]
  cr=closures[f];col='isolatedCategory' if m0=='isolated' else 'projectCategory'
  contexts=dict(C.Counter(('erased-' if q['erased'] else 'runtime-')+q[col] for q in cr))
  cover.append({'id':h([f,c,m0])[:32],'tree':tree,'fileId':f,'command':c,'mode':m0,'sourceSha256':sourceHash[f],'baselineStatus':x['status'],'candidateStatus':y['status'],'baselineBound':x.get('bound'),'candidateBound':y.get('bound'),'baselineAccepted':x.get('cliAccepted'),'candidateAccepted':y.get('cliAccepted'),'sourceContextHypotheses':contexts,'contextLimit':'source request inventory is not native first-cause proof; original capture does not retain product reason fields','batch':'P10-FIELD-CAPTURE'})
 for x,y in zip(rb,rc):
  row={'id':h(x['id'])[:32],'tree':tree,'kind':'field-command','commandId':x['id'],'command':x['kind'],'mode':x['mode'],'files':x['files'],'baselineExit':x['exit'],'candidateExit':y['exit'],'baselineAccepted':x['accepted'],'candidateAccepted':y['accepted'],'baselineStdoutSha256':x['stdoutHash'],'candidateStdoutSha256':y['stdoutHash'],'baselineStderrSha256':x['stderrHash'],'candidateStderrSha256':y['stderrHash'],'baselineCompletion':'complete' if x['accepted'] and x['exit']==0 else 'incomplete' if x['accepted'] and x['exit']==2 else 'unaccepted','candidateCompletion':'complete' if y['accepted'] and y['exit']==0 else 'incomplete' if y['accepted'] and y['exit']==2 else 'unaccepted','batch':'P10-FIELD-CAPTURE'}
  if x['exit']!=0 or y['exit']!=0:
   row['affectedFiles']=[q for q in cover if q['fileId'] in x['files'] and q['command']==x['kind'] and q['mode']==x['mode']]
  runrows.append(row)
 # Full stripped historical reference label counts preserved without fabricated positions.
 historical_rows=rows(outer/'reference8/detail-label-census.jsonl')
 assert len(historical_rows)==622
 hd={r['labelId']:r for r in load(historical/'labels.json')};assert set(hd)==set(r['id'] for r in historical_rows)
 historical_disputes=[{'id':r['id'],'kind':'historical-label','tree':tree,'historicalState':r['state'],'retainedState':r['state'],'historicalLabelSha256':h(r),'geometry':'not supplied; source-first diagnostic reannotation of selected positives only','endpoint':'reference8-historical-no-geometry','reason':'No exact original geometry equivalence asserted; no inherited unknown credit.','batch':'P10-FIELD-TRUTH'} for r in historical_rows]
 write(out/'detail-field-delta.jsonl',deltas+runrows+details[:len(details)-len(labels)])
 write(out/'detail-field-disputes.jsonl',details[-len(labels):]+historical_disputes)
 write(out/'detail-field-source-review.jsonl',[dict(q,tree=tree,batch='P10-FIELD-TRUTH') for q in load(review/'files.json')])
 write(out/'detail-field-census-endpoints.jsonl',summaries)
 write(out/'detail-field-coverage.jsonl',cover)
 write(out/'detail-field-source-closure.jsonl',[dict(q,tree=tree,batch='P10-FIELD-CLOSURE') for q in sourceClosure['rows']])
 # Include only source review file metadata and correctly empty control region;
 # all extra predictions stay unassessed unless source truth labels exact.
 Bfile=load(source/'review-a.json')
 newcounts=C.Counter((r['command'],r['mode'],r['stratum'],r['authority'],r['origin'],r['role'] or '') for r in newqual)
 empty=[]
 for f in ('REF-04','REF-07','REF-08','REF-10'):
  for mode in ('isolated','project'):
   def ec(pp):
    sub=[r for r in pp if r['fileId']==f and r['mode']==mode]
    return {'allPredictions':len(sub),'rawOptional':sum(r['command']=='optional' for r in sub),'publicOrBoundOrdinary':sum(r['command']=='ordinary' and (r.get('publicMatch') or r.get('nativeBound')) for r in sub),'config':sum(r['command']=='configuration' for r in sub)}
   x,y=ec(a),ec(b); expected='no admitted public module operation' if f=='REF-04' else 'no executable crypto source operation/configuration'
   adverse=any(y[k] for k in ('rawOptional','publicOrBoundOrdinary','config'))
   empty.append({'id':h([f,mode,'empty-control'])[:32],'tree':tree,'fileId':f,'mode':mode,'sourceSha256':sourceHash[f],'baseline':x,'candidate':y,'expected':expected,'result':'requires-adjudication' if adverse else 'preserved-empty-public','batch':'P10-FIELD-CAPTURE'})
 write(out/'detail-field-empty-controls.jsonl',empty)
 outsummary={'tree':tree,'fieldCommands':{'baseline':summarize(rb),'candidate':summarize(rc),'acceptedBaseline':sum(r['accepted'] for r in rb),'acceptedCandidate':sum(r['accepted'] for r in rc)},'predictions':{'baseline':len(a),'candidate':len(b),'semanticAdded':sum((countsB-countsA).values()),'semanticWithdrawn':sum((countsA-countsB).values())},'coverageRows':len(cover),'coverageIdentical':cvb==cvc,'ordinaryNativeIdentical':load(before/'ordinary-private.json')==load(after/'ordinary-private.json'),'newConsensusLabels':dict(C.Counter(l['state'] for l in labels)),'historicalStates':dict(C.Counter(r['state'] for r in historical_rows)),'newRawMatchedSourceFacts':[dict(command=k[0],mode=k[1],stratum=k[2],authority=k[3],origin=k[4],role=k[5],count=v) for k,v in sorted(newcounts.items(),key=lambda x:repr(x[0]))],'ordinaryPublicQualifiedTransitions':ordinaryPublicTransitions,'emptyControls':dict(C.Counter(r['result'] for r in empty)),'precision':'withheld; partial source truth and no reviewed all predictions','publicOperationsAndConfigurationSeparate':True}
 if baseaudit and finalaudit:
  ba={(r['case'],r['mode']):r for r in rows(baseaudit) if r['kind']=='strict-waterfall'};fa={(r['case'],r['mode']):r for r in rows(finalaudit) if r['kind']=='strict-waterfall'}
  assert ba.keys()==fa.keys() and len(ba)==630
  old=rows(outer/'history/detail-legacy-ceiling.jsonl');assert len(old)==315
  js=[r for r in old if r['stratum']=='javascript'];assert len(js)==123
  outsummary['strictHistorical']={'js':123,'ts':0,'publicLexicalMax':sum(r['reason']=='public-lexical-operation-hypothetical-ceiling' for r in js),'replicationInvocationCeiling':0,'reasonCounts':dict(C.Counter(r['reason'] for r in js)),'baselineStrictByMode':{m:sum(bool(ba[r['id'],m]['strictMatch']) for r in old) for m in ('isolated','project')},'candidateStrictByMode':{m:sum(bool(fa[r['id'],m]['strictMatch']) for r in old) for m in ('isolated','project')},'gains':sum(not ba[k]['strictMatch'] and fa[k]['strictMatch'] for k in ba),'losses':sum(ba[k]['strictMatch'] and not fa[k]['strictMatch'] for k in ba)}
 (out/'summary.json').write_text(canon(outsummary)+'\n');print(canon(outsummary))
if __name__=='__main__':
 outer,source,review,closure,historical,before,after,out=map(P,sys.argv[1:9]);tree=sys.argv[9]
 audits=list(map(P,sys.argv[10:]))
 run(outer,source,review,closure,historical,before,after,out,tree,*audits)
