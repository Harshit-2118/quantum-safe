"""Opaque Phase9 census review and field delta with unchanged Phase8 matcher.
Exact historical spans not supplied; never upgrade an inherited unknown.
"""
import collections,csv,hashlib,json,pathlib,runpy,sys
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)
def h(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def load(p):return json.loads(p.read_text())
def rows(p):return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
def write(p,rr):
 with p.open('x') as f:
  for r in rr:f.write(canonical(r)+'\n')
def assemble_review(outer,seal,independent,out,tree):
 labels={x['labelId']:x for x in load(seal/'labels.json')}
 original={r['id']:r for r in rows(outer/'history/detail-label-census.jsonl')}
 review={r['id']:r for r in load(seal/'review.json')}
 independent_rows={r['id']:r for r in rows(independent)}
 assert set(review)==set(independent_rows) and len(review)==25
 assert all(r['sha256']==independent_rows[k]['sha256'] for k,r in review.items())
 assert set(original)==set(labels) and len(labels)==622
 signoff_file=independent.with_name('root-positive-signoff.jsonl')
 signoff={r['id']:r for r in rows(signoff_file)}
 assert set(signoff)=={k for k,r in labels.items() if r['state']=='positive'}
 inputs={x['id']:x for x in load(seal/'manifest.json')}
 for k,r in inputs.items():
  assert sha(pathlib.Path(r['localPath']))==r['sha256']==review[k]['sha256']
 tests={f'review-file-{k}':'disputed' for k in review}
 assert collections.Counter(r['state'] for r in labels.values())=={'positive':40,'unknown':470,'negative':26,'excluded':86}
 tasks=[];details=[]
 for item in csv.DictReader((outer/'tasks.csv').open()):
  if int(item['id'].split('-')[0])>12:continue
  old=original[item['subject']];new=labels[old['id']];f=review[new['fileId']]
  assert old['state']==new['state']
  assert all(old[k]==new[k] for k in ('origin','operation','role','provider','family'))
  assert old['eligibleCommands']==new['mode']
  positive=old['state']=='positive'
  if positive:
   assert isinstance(new['start'],int) and new['end']>new['start'] and len(new['mode'])>0
   rs=signoff[old['id']]
   assert rs['fileId']==new['fileId'] and rs['state']=='source-span-confirmed'
   data=pathlib.Path(inputs[new['fileId']]['localPath']).read_bytes().decode('utf-8').encode('utf-16-le')
   selected=data[2*new['start']:2*new['end']].decode('utf-16-le').encode('utf-8')
   assert hashlib.sha256(selected).hexdigest()==rs['spanDigest']
   assert new['role'] is not None or new['origin']=='configuration'
   assert new['provider'] is not None and new['operation'] is not None
   if new['origin']=='configuration':
    assert new['settingStart']>=new['start'] and new['settingEnd']<=new['end']
    setting=data[2*new['settingStart']:2*new['settingEnd']].decode('utf-16-le')
    assert setting in ('"sha256"',"'sha256'")
   tests['review-'+old['id']]='pass'
  else:assert new['start'] is None and new['mode']==[]
  proof=h({k:new[k] for k in sorted(new) if k not in {'fileId'}})
  limited='Original private label geometry not delivered; source-first reannotation is not equivalence of historical coordinates.' if positive else 'Original private row anchors absent; independent file-level review cannot adjudicate which original source span this row denoted.'
  details.append({'id':item['id'],'labelId':old['id'],'endpoint':'phase9-census-reconciliation','fileId':new['fileId'],'tree':tree,'sourceSha256':f['sha256'],'historicalLabelSha256':h(old),'reviewA':f['reason'],'reviewB':independent_rows[new['fileId']]['review'],'historicalState':old['state'],'retainedState':new['state'],'historicalReason':old['reason'],'eligibleCommands':new['mode'],'sourceReviewSha256':proof,'geometry':'reannotated-new-endpoint' if positive else 'absent-withheld','reviewComparison':'independent exact current source span agreement; historical span unavailable' if positive else 'file-source-agreement; row-exact agreement unavailable','disposition':'pass' if positive else 'partial','reason':limited,**({'independentPositiveSpanDigest':rs['spanDigest'],'sourceRoleLimit':rs['limit']} if positive else {}),'evidenceReference':'CENSUS-SEAL'})
  tasks.append({'id':item['id'],'state':'pass' if positive else 'partial','first':old['state']+': '+old['reason'],'expected':item['outcome'],'observed':'Independent file-level source review confirms source digest; retained '+old['state']+('; explicit source call/config span independently reannotated (historical span unavailable, review-procedure only)' if positive else '; exact label coordinate unresolved')+'.','mode':'review','batch':'CENSUS-SEAL','test':'review-'+old['id'] if positive else 'review-file-'+new['fileId'],**({'reason':limited} if not positive else {})})
 assert len(tasks)==622 and len({r['id'] for r in tasks})==622
 write(out/'tasks-census.jsonl',tasks);write(out/'detail-disputes.jsonl',details)
 review_safe=[dict(r,independentReview=independent_rows[r['id']]['review'],tree=tree) for r in review.values()]
 write(out/'detail-source-review.jsonl',review_safe)
 return {'reviewedFiles':len(review),'labels':len(labels),'positiveReannotations':40,'historicalGeometryVerified':0,'sealSha256':sha(seal/'labels.json'),'reviewASha256':sha(seal/'review.json'),'reviewBSha256':sha(independent),'positiveSignoffSha256':sha(signoff_file),'procedurePasses':sum(v=='pass' for v in tests.values()),'tests':tests}
def score(before,after,seal,out,tree):
 labels=load(seal/'labels.json'); old=load(before/'predictions.json');new=load(after/'predictions.json')
 suite=runpy.run_path(str(pathlib.Path(__file__).with_name('phase8-field-score.py')))
 compare=suite['compare']; manifest=load(seal/'manifest.json')
 stratum={x['id']:x['stratum'] for x in manifest};project={x['id']:x['group'] for x in manifest}
 fields=('fileId','command','mode','start','end','origin','operation','role','provider','family','category','setting','settingState','settingStart','settingEnd','nativeBound','publicMatch','purpose','recommendation','claimTier','callers','sourceKind','uncertainty','relation')
 def key(x):return tuple(x.get(k) for k in fields)
 A=collections.Counter(key(r) for r in old);B=collections.Counter(key(r) for r in new)
 changes=[];outcomes=[];summaries=[]
 for direction,delta in [('added',B-A),('withdrawn',A-B)]:
  for k,n in sorted(delta.items(),key=lambda x:repr(x[0])):
   r=dict(zip(fields,k));private=h([r['fileId'],r['start'],r['end'],r['settingStart'],r['settingEnd']])
   matching=[l for l in labels if l['state']=='positive' and l['fileId']==r['fileId'] and r['command'] in l['mode'] and l['start']==r['start'] and (r['command']=='ordinary' or l['end']==r['end']) and (r['command']=='configuration' and l.get('settingStart')==r['settingStart'] or r['command']!='configuration' and l['role']==r['role'])]
   if len(matching)==1:
    q=matching[0]
    compare_keys=('origin','category','setting','settingState') if r['command']=='configuration' else ('origin','operation','role','provider','family')
    mismatch=[k for k in compare_keys if q.get(k) is not None and q.get(k)!=r.get(k)]
    assessment={'labelId':q['labelId'],'status':'known-label-difference' if mismatch else 'known-label-compatible','differentFields':mismatch}
   else:assessment={'status':'unassessed','reason':'no-unique-predeclared-role-geometry'}
   for j in range(n):
    changes.append({'id':h([direction,k,j])[:24],'kind':'changed-prediction','tree':tree,'endpoint':'phase9-public-lexical-v1','direction':direction,'sourceGeometryDigest':private,'fileId':r['fileId'],'command':r['command'],'mode':r['mode'],'origin':r['origin'],'role':r['role'],'operation':r['operation'],'provider':r['provider'],'family':r['family'],'publicMatch':r['publicMatch'],'nativeBound':r['nativeBound'],'tier':r['claimTier'],'reason':'native semantic key differs; gain or loss only after exact review','review':assessment,'batch':'CENSUS-CAPTURE'})
 for command in ('ordinary','optional','configuration'):
  for mode in ('isolated','project'):
   for endpoint in ('configuration',) if command=='configuration' else ('operation','owner','family','exact','purpose','recommendation'):
    for s in sorted(set(stratum.values())):
     ll=[dict(x,state='unknown' if x['state']=='positive' and command not in x['mode'] else x['state']) for x in labels if stratum[x['fileId']]==s]
     def run(pp):
      ps=[p for p in pp if p['command']==command and p['mode']==mode and stratum[p['fileId']]==s]
      r=compare(ll,ps,endpoint,command,mode)
      byid={p['predId']:p for p in ps}
      public=sum(bool(byid[x['pair']].get('publicMatch')) for x in r['outcomes'] if x['kind']=='label' and x['state']=='tp') if command=='ordinary' else None
      return r,public
     a,ap=run(old);b,bp=run(new)
     apos={r['id']:r for r in a['outcomes'] if r['kind']=='label'};bpos={r['id']:r for r in b['outcomes'] if r['kind']=='label'}
     assert apos.keys()==bpos.keys()
     for rid,x in apos.items():
      y=bpos[rid]
      if x['state']!=y['state']:
       outcomes.append({'id':h([command,mode,endpoint,s,rid])[:24],'labelId':rid,'kind':'label-delta','tree':tree,'command':command,'mode':mode,'endpoint':endpoint,'stratum':s,'before':x['state'],'after':y['state'],'reason':y['reason'],'batch':'CENSUS-CAPTURE'})
     summaries.append({'id':h([command,mode,endpoint,s])[:24],'tree':tree,'command':command,'mode':mode,'endpoint':endpoint,'grouping':'stratum','stratum':s,'baselineLabels':a['labelCounts'],'candidateLabels':b['labelCounts'],'baselinePredictions':a['predictionCounts'],'candidatePredictions':b['predictionCounts'],'baselinePublicQualified':ap,'candidatePublicQualified':bp,'precision':None,'reason':'new source reannotation; private original geometry absent, incomplete truth; no inferred precision, no V3 change'})
 # Independent project distributions are summary-only and never added to labels.
 for command in ('ordinary','optional','configuration'):
  for mode in ('isolated','project'):
   for endpoint in ('configuration',) if command=='configuration' else ('operation','owner','exact'):
    for group in sorted(set(project.values())):
     ll=[dict(x,state='unknown' if x['state']=='positive' and command not in x['mode'] else x['state']) for x in labels if project[x['fileId']]==group]
     def runp(pp):
      ps=[p for p in pp if p['command']==command and p['mode']==mode and project[p['fileId']]==group]
      return compare(ll,ps,endpoint,command,mode)
     a,b=runp(old),runp(new)
     gid=h(group)[:16]
     summaries.append({'id':h([command,mode,endpoint,gid])[:24],'tree':tree,'command':command,'mode':mode,'endpoint':endpoint,'grouping':'project','groupId':gid,'baselineLabels':a['labelCounts'],'candidateLabels':b['labelCounts'],'baselinePredictions':a['predictionCounts'],'candidatePredictions':b['predictionCounts'],'precision':None,'reason':'per-project summary of same labels, not additional gain or precision evidence'})
 cv1,cv2=load(before/'coverage.json'),load(after/'coverage.json')
 ikey=lambda r:(r['fileId'],r['command'],r['mode'])
 cv1,cv2={ikey(r):r for r in cv1},{ikey(r):r for r in cv2}
 assert cv1.keys()==cv2.keys() and len(cv1)==150
 coverage=[]
 for k,a in sorted(cv1.items()):
  b=cv2[k]
  coverage.append({'id':h(k)[:24],'tree':tree,'fileId':k[0],'command':k[1],'mode':k[2],'baselineStatus':a['status'],'candidateStatus':b['status'],'baselineBound':a.get('bound'),'candidateBound':b.get('bound'),'baselineAccepted':a.get('cliAccepted'),'candidateAccepted':b.get('cliAccepted'),'batch':'CENSUS-CAPTURE'})
 write(out/'detail-field-coverage.jsonl',coverage)
 miss_trace=[]
 for phase,pp,cv in [('baseline',old,cv1),('final',new,cv2)]:
  for command in ('ordinary','optional'):
   for mode in ('isolated','project'):
    ll=[dict(x,state='unknown' if x['state']=='positive' and command not in x['mode'] else x['state']) for x in labels]
    ps=[p for p in pp if p['command']==command and p['mode']==mode]
    result=compare(ll,ps,'owner',command,mode)
    byid={l['labelId']:l for l in ll}
    for item in result['outcomes']:
     if item['kind']!='label' or item['state']!='fn':continue
     l=byid[item['id']]
     geom=[p for p in ps if p['fileId']==l['fileId'] and p['start']==l['start'] and (command=='ordinary' or p['end']==l['end'])]
     near=[{k:p.get(k) for k in ('origin','operation','role','provider','family','nativeBound','publicMatch','claimTier')} for p in geom]
     expected={k:l[k] for k in ('origin','operation','role','provider','family')}
     cause='native-exact-geometry-absent' if not geom else 'existing-native-fact-different-taxonomy-or-owner'
     if not geom and command=='ordinary' and l['family'] in ('Digest API','HMAC'):
      cause='no-ordinary-bound-fact; dynamic-selector-specific-family-unproved'
     row=cv[(l['fileId'],command,mode)]
     miss_trace.append({'id':h([phase,l['labelId'],command,mode])[:24],'tree':tree,'phase':phase,'labelId':l['labelId'],'fileId':l['fileId'],'command':command,'mode':mode,'endpoint':'owner','coverageStatus':row['status'],'cliAccepted':row['cliAccepted'],'nativeExactGeometryRows':len(geom),'expected':expected,'nativeSemantics':near,'sourceGeometryDigest':h([l['fileId'],l['start'],l['end']]),'firstLimitingLayer':cause,'matcher':'unchanged Phase8 compare exact one-to-one','reason':'public lexical role mismatch is not automatically missing cryptographic operation'})
 write(out/'detail-field-misses.jsonl',miss_trace)
 rb,rc=load(before/'runs.json'),load(after/'runs.json')
 runs=[]
 for r,s in zip(rb,rc):
  assert r['id']==s['id'] and r['files']==s['files']
  runs.append({'id':h(r['id'])[:24],'kind':'field-command','tree':tree,'command':r['kind'],'mode':r['mode'],'files':r['files'],'baselineExit':r['exit'],'candidateExit':s['exit'],'baselineAccepted':r['accepted'],'candidateAccepted':s['accepted'],'baselineStdoutSha256':r['stdoutHash'],'candidateStdoutSha256':s['stdoutHash'],'baselineStderrSha256':r['stderrHash'],'candidateStderrSha256':s['stderrHash'],'batch':'CENSUS-CAPTURE'})
 assert len(runs)==len(rb)==len(rc)==87
 write(out/'detail-field-delta.jsonl',changes+outcomes+runs)
 write(out/'detail-field-endpoint.jsonl',summaries)
 def counts(rr):return dict(collections.Counter(str(x['exit']) for x in rr))
 info={'baselineCommands':counts(rb),'candidateCommands':counts(rc),'baselineAccepted':sum(r['accepted'] for r in rb),'candidateAccepted':sum(r['accepted'] for r in rc),'baselinePredictions':len(old),'candidatePredictions':len(new),'semanticAdded':sum((B-A).values()),'semanticWithdrawn':sum((A-B).values()),'labelTransitions':len(outcomes),'precision':'withheld'}
 print(canonical(info)); return info
def ceiling(outer,out,tree,baseline_audit=None,final_audit=None):
 rr=rows(outer/'history/detail-ceiling.jsonl'); assert len(rr)==315
 audit=[]
 for f in [baseline_audit,final_audit]:
  audit.append({(r['case'],r['mode']):r for r in rows(f) if r['kind']=='strict-waterfall'} if f else None)
 if any(audit):assert all(a is None or len(a)==630 for a in audit)
 detail=[]
 for r in rr:
  modes=r['modeResults']; m={mode:{'historicalPhase8':r['modeResults'][mode]} for mode in ('isolated','project')}
  for a,k in zip(audit,['actualBaseline','actualFinal']):
   if a is not None:
    for mode in m:
     z=a[(r['id'],mode)]
     m[mode][k]={w:z[w] for w in ('parserParsed','nativeStatus','firstLimitingLayer','strictMatch','canonicalMatch','exactNativeRows','anchorNativeRows','eligibleExactGeometryPredictions','eligibleAnchorPredictions','nativeExactMatch')}
  detail.append({'id':r['id'],'tree':tree,'endpoint':'fixed-v3-strict','split':r['split'],'stratum':r['stratum'],'reason':r['reason'],'role':r['role'],'operation':r['operation'],'providerClass':r['providerClass'],'originalRequirementsSha256':r['originalRequirementsSha256'],'states':m,'source':'original frozen comparison'})
 write(out/'detail-legacy-ceiling.jsonl',detail)
 js=[r for r in rr if r['stratum']=='javascript']; lim=collections.Counter(r['reason'] for r in js);assert len(js)==123 and lim['public-lexical-operation-hypothetical-ceiling']==4
 historical_parity=sum(audit[0][r['id'],m]['strictMatch']==r['modeResults'][m]['strictMatch'] for r in rr for m in ('isolated','project')) if audit[0] else None
 matches={}
 for a,k in zip(audit,['baseline','final']):
  if a:
   for mode in ('isolated','project'):
    matches[k+'-'+mode]={language+'-'+split:sum(bool(a[r['id'],mode]['strictMatch']) for r in rr if r['stratum']==language and r['split']==split) for language in ('javascript','python') for split in ('repair','replication')}
 gains=sum(not audit[0][k]['strictMatch'] and audit[1][k]['strictMatch'] for k in audit[0]) if all(audit) else None
 losses=sum(audit[0][k]['strictMatch'] and not audit[1][k]['strictMatch'] for k in audit[0]) if all(audit) else None
 return {'fixedRows':315,'js':123,'ts':0,'repairJS':95,'replicationJS':28,'possiblePublicLexicalJS':4,'possibleProjects':1,'replicationInvocationCeiling':0,'reasonCounts':dict(lim),'actualAudit':{k:bool(a) for a,k in zip(audit,['baseline','final'])},'actualStrictMatches':matches,'baselineHistoryParityOf630ModeFlags':historical_parity,'strictModeGains':gains,'strictModeLosses':losses}
def main():
 outer,seal,independent,before,after,out=map(pathlib.Path,sys.argv[1:7]);tree=sys.argv[7];aud=list(map(pathlib.Path,sys.argv[8:]))
 out.mkdir()
 result={'review':assemble_review(outer,seal,independent,out,tree),'field':score(before,after,seal,out,tree),'legacy':ceiling(outer,out,tree,*aud)}
 (out/'summary.json').write_text(canonical(result)+'\n');print(canonical(result))
if __name__=='__main__':main()
