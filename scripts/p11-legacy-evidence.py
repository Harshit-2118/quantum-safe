"""Phase11 actual legacy + field receipt reconciliation. No detector invocation,
no truth fitting, no raw prediction coordinates or source text in outputs.
The original scanner commands and matcher run independently before this script.
"""
import argparse,collections as C,csv,hashlib,json,runpy
from pathlib import Path
p=argparse.ArgumentParser()
for k in ('scanner','outer','baseline','candidate','field_truth','field_base','field_candidate','legacy_closure','base_context','final_context','output'):p.add_argument(k,type=Path)
p.add_argument('--selected-file',type=Path);p.add_argument('--write',action='store_true');p.add_argument('--base-diagnostics',type=Path);p.add_argument('--final-diagnostics',type=Path)
a=p.parse_args();root=a.scanner.resolve();outer=a.outer.resolve()
def rows(f):return [json.loads(x)for x in f.read_bytes().splitlines()if x]
def load(f):return json.loads(f.read_bytes())
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(x):return sha(canon(x))
kit=runpy.run_path(str(outer/'tools/accuracy.py'));tree=kit['digest'](kit['collect'](root));base=load(outer/'base.json');base_tree=next(v for k,v in base.items()if isinstance(v,str)and len(v)==64 and k.lower().find('tree')>=0) if any(isinstance(v,str)and len(v)==64 and 'tree'in k.lower() for k,v in base.items()) else 'ed4e1c9c0e10876290a30f6d998f5ef22f4f4e8a72dca9cad101aa875bdf6b99'
hist=rows(outer/'history/detail-delta.jsonl');H={r['receiptSet']:{x['id']:x for x in hist if x['receiptSet']==r['receiptSet']}for r in hist};T={r['subject']:r['id']for r in csv.DictReader((outer/'tasks.csv').open())if int(r['id'][:2])<=7};assert len(T)==367
selected=set(a.selected_file.read_text().split())if a.selected_file else set(T.values());assert selected<=set(T.values())
R=[];details=[];cause_rows=[];field_rows=[];raw_delta=[];counts=C.Counter();tests={};field_metrics=[]
def task(subject,state,first,expected,observed,detail,reason=None):
 tid=T[subject];q=dict(id=tid,state=state,first=canon(first).decode(),expected=expected,observed=canon(observed).decode(),mode='measurement',batch='P11-LEGACY',test=tid)
 if state!='pass':q['reason']=reason or 'actual command or claim unresolved; not upgraded'
 if tid in selected:
  R.append(q);tests[tid]='pass'if state=='pass'else 'fail';detail['taskId']=tid;detail['state']=state
  details.append(detail)
def captures(d):
 return {(l,r['command'],r['mode'],r['sourceDigestBefore']):r for l in ('ordinary','scale')for r in rows(d/l/'receipts.jsonl')}
B,Ca=captures(a.baseline),captures(a.candidate);assert len(B)==len(Ca)==185 and B.keys()==Ca.keys()
assert all(x['benchmarkTree']==base_tree for x in B.values()) and all(x['benchmarkTree']==tree for x in Ca.values())
def facet(f):return dict(fileId=f['fileId'],sourceSha256=f['sha256'],bytes=f['bytes'],status=f['status'],reasons=f['reasons'],parserStatus=f['parserStatus'],seenBytes=f['seenBytes'],coverage=f['coverage'],factCount=len(f['predictions']),factDigest=digest(f['predictions']))
legacy={}
for hid,h in sorted(H['detail-legacy-completion'].items()):
 k=(h['lane'],h['command'],h['mode'],h['stageDigest']);b,c=B[k],Ca[k];assert all(x['sourceDigestBefore']==x['sourceDigestAfter']==h['stageDigest']for x in (b,c));assert all(b[k]==c[k]for k in ('argv','runtime','manifestSha256','staging','command','mode'))
 bx={f['fileId']:f for f in b['files']};cx={f['fileId']:f for f in c['files']};hx={f['after']['fileId']:f['after']for f in h['files']};assert bx.keys()==cx.keys()==hx.keys();assert all(bx[k]['sha256']==cx[k]['sha256']==hx[k]['sourceSha256'] and bx[k]['bytes']==cx[k]['bytes']==hx[k]['bytes'] for k in bx)
 same=b['exit']==h['afterExit'] and b['failure']==h['afterFailure'] and b['summary']==h['afterSummary']and all(facet(bx[k])==hx[k]for k in bx)
 changes=[];lost=added=0;readloss=False
 for fid in sorted(bx):
  x,y=bx[fid],cx[fid];X=C.Counter(canon(v)for v in x['predictions']);Y=C.Counter(canon(v)for v in y['predictions']);l=sum((X-Y).values());n=sum((Y-X).values());lost+=l;added+=n;readloss|=(x['seenBytes']or 0)>(y['seenBytes']or 0)
  changes.append(dict(before=facet(x),after=facet(y),removedFacts=[{'sha256':sha(v),'count':n}for v,n in sorted((X-Y).items())],addedFacts=[{'sha256':sha(v),'count':n}for v,n in sorted((Y-X).items())]))
 accepted=all(x['exit']in (0,2) and x['failure']is None for x in (b,c));complete=lambda x:x['exit']==0 and not x['summary']['incomplete'];allfiles=lambda x:complete(x)and all(f['status']=='complete'for f in x['files']);bc,cc=complete(b),complete(c);bf,cf=allfiles(b),allfiles(c)
 fileReg=sum(bx[k]['status']=='complete'and cx[k]['status']!='complete'for k in bx)
 gain=accepted and same and not bc and cc and cf and not lost and not readloss;reg=bc and not cc
 state='fail'if not accepted or reg or readloss or lost or fileReg else 'partial'if not same or not cf or added else 'pass'
 expected='Replay the immutable command; require accepted complete output and preserve admitted bytes and existing raw source facts.'
 former=dict(exit=b['exit'],summary=b['summary'],historicalAgreement=same,commandComplete=bc,fullFileCoverage=bf,files=C.Counter(x['status']for x in b['files']));obs=dict(exit=c['exit'],summary=c['summary'],files=C.Counter(x['status']for x in c['files']),accepted=accepted,rawWithdrawn=lost,rawAdded=added,readLoss=readloss,completionGain=gain,commandComplete=cc,fullFileCoverage=cf,fileCoverageRegressions=fileReg)
 d=dict(id=hid,tree=tree,baseTree=base_tree,kind='original-legacy-command',command=h['command'],mode=h['mode'],lane=h['lane'],stageDigest=h['stageDigest'],first=former,observed=obs,files=changes,beforeReceiptSha256=digest(b),afterReceiptSha256=digest(c),historicalAgreement=same,beforeExit=b['exit'],afterExit=c['exit'],beforeFailure=b['failure'],afterFailure=c['failure'],beforeSummary=b['summary'],afterSummary=c['summary'],readLoss=readloss,verifiedCompletionGain=gain)
 task(hid,state,former,expected,obs,d,'actual command incomplete or new raw fact still requires independent adjudication' if state=='partial' else 'actual accepted-completion/read/raw-fact regression')
 legacy[hid]=(d,b,c);counts.update(dict(legacyBaselineComplete=int(bc),legacyFinalComplete=int(cc),legacyBaselineFullFileCoverage=int(bf),legacyFinalFullFileCoverage=int(cf),legacyFileCoverageRegressions=fileReg,legacyAccepted=int(accepted),legacyHistoricalAgreement=int(same),legacyCompleteGain=int(gain),legacyCompleteRegression=int(reg),legacyRawAdded=added,legacyRawWithdrawn=lost,legacyReadLoss=int(readloss)))
# Residual tracks: independent AST closure and fresh CLI diagnostic receipts.
# A closure edge documents available bytes but can never authorize a provider.
cl=load(a.legacy_closure);edges=C.defaultdict(list)
for e in cl['rows']:edges[e['fileId']].append(e)
def diag(d):return {(r['lane'],r['mode'],r['command'],tuple(sorted(r['fileIds']))):r for r in rows(d)} if d else {}
BD,CD=diag(a.base_diagnostics),diag(a.final_diagnostics)
for hid,h in sorted(H['detail-final-causes'].items()):
 d,b,c=legacy[h['commandId']];ids=tuple(sorted(f['fileId']for f in b['files']));k=(h['lane'],h['mode'],h['command'],ids);bd=BD.get(k);cd=CD.get(k)
 cats={f:dict(C.Counter(('erased-'if e['erased']else'runtime-')+e['projectCategory'] for e in edges[f]))for f in ids if edges[f]}
 old=h['firstDecisiveLayer'];observed=[];reasons={r for f in c['files']for r in f['reasons']};dd=(cd or {}).get('diagnostic',[{}]);dg=dd[0]if dd else {};ls=set(dg.get('limitations',[]));pi=(dg.get('pythonProject')or{}).get('issueCounts')or{}
 if c['exit']==0 and not c['summary']['incomplete']:new='complete';good=d['observed']['completionGain'];observed.append('accepted completion' if good else 'completion unadjudicated')
 elif 'excluded-by-native-policy'in reasons:new='admission-intentional-exclusion';good=False
 elif any(f['coverage'].get('projectIncomplete')for f in c['files']):
  new='graph-missing-or-unsupported-runtime-dependency'if any(v.get('runtime-missing-relative-context',0)for v in cats.values())else'graph-incomplete-unlocalized';good=False
 elif 'python-flow-incomplete'in ls:new='python-control-flow-coverage-incomplete';good=False
 elif pi.get('relative-import-outside-root',0):new='python-relative-import-outside-root';good=False
 elif 'scale-scope-incomplete'in ls:new='scale-native-scope-incomplete';good=False
 elif 'privileged-binding-unverified'in reasons:new='provider-authority-unverified';good=False
 elif 'project-cross-file-authority-bounded'in reasons:new='source-inventory-project-authority-bounded';good=False
 else:new='command-shared-incompleteness';good=False
 diag_ok=bool(bd and cd and bd.get('diagnostic')==cd.get('diagnostic') and bd.get('exit')==b['exit'] and cd.get('exit')==c['exit'])
 evidence={'id':hid,'tree':tree,'baseTree':base_tree,'kind':'residual-first-cause','commandId':h['commandId'],'lane':h['lane'],'command':h['command'],'mode':h['mode'],'historicalFirstLayer':old,'observedFirstLayer':new,'diagnosticAgreement':diag_ok,'baselineDiagnostic':bd,'candidateDiagnostic':cd,'sourceDependencyCounts':cats,'sourceContractLimitation':'AST request availability not provider authority; only full accepted command is completion','boundedDecision':h['boundedDecision'],'forbiddenClaim':'No completed graph, runtime/provider authority or hidden attribution inferred from unresolved input.'}
 state='pass'if good else 'fail'if d['observed']['readLoss'] or c['failure'] else 'partial'
 task(hid,state,{'exit':b['exit'],'layer':old},'Prove complete fixed-input remedy or retain exact decisive native limitation and independent source context.',{'exit':c['exit'],'layer':new,'sameDiagnostic':diag_ok,'dependencyCounts':cats},evidence,'Fixed-input remedy not demonstrated; preserve native incompleteness and authority boundary.')
 cause_rows.append(evidence);counts['residual-'+new]+=1
# Frozen source-first geometry from inherited evaluator, reconcile to sealed historical
# consensus using private original source spans (never infer absent geometry).
M=load(a.field_truth/'manifest.json');S={m['id']:m for m in M};L=load(a.field_truth/'labels.json');cons={r['id']:r for r in rows(outer/'history/detail-disputes.jsonl')if r.get('kind')=='source-consensus'};assert len(cons)==len(L)==80
assert sha((a.field_truth/'labels.json').read_bytes())==load(a.field_truth/'seal.json')['hashes']['labels.json']
source={k:Path(v['localPath']).read_bytes()for k,v in S.items()};assert all(sha(source[k])==S[k]['sha256']==r['sourceSha256'] for r in cons.values()for k in [r['fileId']])
def span(k,start,end):return source[k].decode('utf8').encode('utf-16-le')[2*start:2*end].decode('utf-16-le').encode('utf8')
for l in L:
 h=cons[l['labelId']];assert l['fileId']==h['fileId'] and sha(span(l['fileId'],l['start'],l['end']))==h['spanSha256']
 if h.get('configurationSpanSha256'):assert sha(span(l['fileId'],l['settingStart'],l['settingEnd']))==h['configurationSpanSha256']
 l['state']='positive'if h['decision']=='agreed'else'unknown'
assert C.Counter(x['state']for x in L)=={'positive':75,'unknown':5}
pb=load(a.field_base/'predictions.json');pc=load(a.field_candidate/'predictions.json');fb={r['id']:r for r in load(a.field_base/'runs.json')};fc={r['id']:r for r in load(a.field_candidate/'runs.json')};assert len(fb)==len(fc)==87 and fb.keys()==fc.keys()
cb={(r['fileId'],r['command'],r['mode']):r for r in load(a.field_base/'coverage.json')};cc={(r['fileId'],r['command'],r['mode']):r for r in load(a.field_candidate/'coverage.json')};assert len(cb)==len(cc)==150 and cb.keys()==cc.keys()
fields=('fileId','command','mode','start','end','origin','operation','role','provider','family','category','setting','settingState','settingStart','settingEnd','nativeBound','publicMatch','purpose','recommendation','claimTier','callers','sourceKind','uncertainty','relation')
def pk(r):return tuple(r.get(k)for k in fields)
Bp=C.Counter(pk(r)for r in pb);Cp=C.Counter(pk(r)for r in pc)
def cfggeom(r):return digest([S[r['fileId']]['sha256'],r['start'],r['end'],r.get('settingStart'),r.get('settingEnd')])
def field_subset(p,fids,cmd,mode):return [q for q in p if q['command']==cmd and q['mode']==mode and q['fileId']in fids]
for direction,delta in [('added',Cp-Bp),('withdrawn',Bp-Cp)]:
 for key,n in delta.items():
  r=dict(zip(fields,key));file=r['fileId'];possible=[l for l in L if l['fileId']==file and r['command']in l['mode'] and l['start']==r['start']and (r['command']=='ordinary'or l['end']==r['end'])and(r['command']!='configuration'or(l.get('settingStart')==r['settingStart']and l.get('settingEnd')==r['settingEnd']))]
  claims=('origin','category','setting','settingState')if r['command']=='configuration'else('origin','operation','role','provider','family');ok=[l['labelId']for l in possible if l['state']=='positive'and all(l.get(k)is None or l.get(k)==r[k]for k in claims)]
  raw_delta.append(dict(id=digest([direction,key]),tree=tree,kind='field-raw-delta',direction=direction,count=n,fileId=file,command=r['command'],mode=r['mode'],geometryDigest=cfggeom(r),origin=r['origin'],operation=r['operation'],role=r['role'],provider=r['provider'],family=r['family'],tier=r['claimTier'],reviewedMatchingLabelIds=ok,reviewed=bool(ok),scope='raw evidence change; not independent runtime execution or canonical-match credit'))
compare=runpy.run_path(str(root/'scripts/phase8-field-score.py'))['compare'];scores={}
for cmd in ('ordinary','optional','configuration'):
 for mode in ('isolated','project'):
  for score in ('configuration',)if cmd=='configuration'else('operation','owner','family','exact'):
   LL=[l for l in L if cmd in l['mode']];b0=compare(LL,field_subset(pb,S,cmd,mode),score,cmd,mode);c0=compare(LL,field_subset(pc,S,cmd,mode),score,cmd,mode)
   def states(z):return {r['id']:r['state']for r in z['outcomes']if r['kind']=='label'}
   def qualified(out,preds):
    P={r['predId']:r for r in preds};return sum(bool(P[r['pair']].get('publicMatch'))for r in out['outcomes']if r['kind']=='label'and r['state']=='tp')
   scores[(cmd,mode,score)]=(states(b0),states(c0));field_metrics.append(dict(id=digest([cmd,mode,score]),tree=tree,command=cmd,mode=mode,endpoint=score,baselineLabels=b0['labelCounts'],candidateLabels=c0['labelCounts'],baselinePredictions=b0['predictionCounts'],candidatePredictions=c0['predictionCounts'],baselinePublicQualified=qualified(b0,field_subset(pb,S,cmd,mode))if cmd=='ordinary'else None,candidatePublicQualified=qualified(c0,field_subset(pc,S,cmd,mode))if cmd=='ordinary'else None,precision=None,scope='frozen source-first consensus only; ordinary public qualification distinct; not original withheld coordinates'))
for hid,h in H['detail-field-delta'].items():
 kind=h['kind'];cmd=h['command'];mode=h['mode'];base_obs={};final_obs={}
 if kind=='field-command':
  x,y=fb[h['commandId']],fc[h['commandId']];assert x['files']==y['files']==h['files'];X=field_subset(pb,h['files'],cmd,mode);Y=field_subset(pc,h['files'],cmd,mode);P=C.Counter(pk(q)for q in X);Q=C.Counter(pk(q)for q in Y)
  l=sum((P-Q).values());n=sum((Q-P).values());base_obs=dict(exit=x['exit'],accepted=x['accepted'],historicalAgreement=x['exit']==h['candidateExit']and x['accepted']==h['candidateAccepted'],facts=len(X));final_obs=dict(exit=y['exit'],accepted=y['accepted'],facts=len(Y),removed=l,added=n,statuses={f:cc[(f,cmd,mode)]for f in h['files']});
  ok=x['accepted'] and y['accepted'] and base_obs['historicalAgreement']
  state='fail'if not ok or (x['exit']==0 and y['exit']!=0)or l else'partial'if y['exit']!=0 or n else'pass'
  expected='Accepted complete field command with frozen label scope and unchanged prior native claims.'
  counts.update(dict(fieldBaselineComplete=int(x['accepted']and x['exit']==0),fieldFinalComplete=int(y['accepted']and y['exit']==0),fieldAccepted=int(x['accepted']and y['accepted']),fieldHistoricalAgreement=int(base_obs['historicalAgreement'])))
 elif kind=='native-prediction-delta':
  def exact(pred):return [r for r in pred if r['fileId']==h['fileId'] and r['command']==cmd and r['mode']==mode and cfggeom(r)==h['geometryDigest']and r['origin']==h['origin'] and r['category']==h['category']and r['setting']==h['settingKind']]
  X,Y=exact(pb),exact(pc);base_obs={'count':len(X),'geometryDigest':h['geometryDigest']};final_obs={'count':len(Y),'geometryDigest':h['geometryDigest']};state='pass'if len(X)==len(Y)==1 else 'fail'if len(Y)!=1 else 'partial';expected='Retain exactly one historical verified configuration observation, same setting and operation geometry.'
 elif kind=='label-transition':
  X,Y=scores[(cmd,mode,h['scorer'])];base_obs={'state':X[h['labelId']]};final_obs={'state':Y[h['labelId']]};state='pass'if base_obs['state']==final_obs['state']==h['after']=='tp'else'fail'if final_obs['state']!='tp'else'partial';expected='Preserve prior independently adjudicated source configuration match under the existing matcher.'
 else:raise ValueError(kind)
 d=dict(id=hid,tree=tree,baseTree=base_tree,kind=kind,command=cmd,mode=mode,first=base_obs,observed=final_obs,sourceTruthScope='sealed Phase10 consensus; no reconstructed historical unknown geometry')
 task(hid,state,base_obs,expected,final_obs,d,'incomplete field command or changed unassessed prediction; preserve limitations' if state=='partial'else'actual baseline/candidate regression or missing verified claim');field_rows.append(d)
assert len(R)==len(selected) and len(tests)==len(selected)
counts['fieldRawBase']=len(pb);counts['fieldRawCandidate']=len(pc);counts['fieldRawAdded']=sum(r['count']for r in raw_delta if r['direction']=='added');counts['fieldRawWithdrawn']=sum(r['count']for r in raw_delta if r['direction']=='withdrawn')
summary=dict(tree=tree,baseTree=base_tree,counts=dict(counts),states=dict(C.Counter(x['state']for x in R)),contextPairsBase=len(rows(a.base_context)),contextPairsFinal=len(rows(a.final_context)))
if a.write:
 a.output.mkdir();write=lambda p,x:p.write_bytes(b''.join(canon(r)+b'\n'for r in x));write(a.output/'tasks.jsonl',R);write(a.output/'details.jsonl',[r for r in details if r['kind']=='original-legacy-command']);write(a.output/'detail-final-causes.jsonl',cause_rows);write(a.output/'detail-field-delta.jsonl',field_rows+raw_delta);write(a.output/'detail-field-census-endpoints.jsonl',field_metrics);write(a.output/'detail-legacy-closure.jsonl',cl['rows']);write(a.output/'detail-context.jsonl',[dict(x,id='base-'+x['id'],contextId=x['id'],which='baseline')for x in rows(a.base_context)]+[dict(x,id='final-'+x['id'],contextId=x['id'],which='candidate')for x in rows(a.final_context)]);(a.output/'summary.json').write_bytes(canon(summary));(a.output/'pass.ids').write_text('\n'.join(x['id']for x in R if x['state']=='pass')+'\n')
print(json.dumps({'summary':summary,'tests':tests},sort_keys=True));raise SystemExit(0 if all(x['state']=='pass'for x in R)else 1)
