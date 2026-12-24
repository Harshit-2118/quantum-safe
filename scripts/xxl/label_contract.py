"""Validation for source-first labels, sealed challenge membership and revisions."""
import collections,hashlib,json,pathlib,re
def need(ok,code):
 if not ok:raise ValueError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def utf16_position(source,line,col):
 lines=source.splitlines();need(type(line)is int and type(col)is int and 1<=line<=len(lines) and col>=1,'span-coordinate')
 b=lines[line-1].encode('utf-16-le');need((col-1)*2<=len(b),'span-coordinate')
 try:b[:(col-1)*2].decode('utf-16-le')
 except UnicodeError:raise ValueError('span-surrogate') from None
 return True
def fact_class(role,evidence,certainty,context='unknown',family='unknown',parameter='unknown',authority='bound-provider',reachability='unknown'):
 need(evidence in {'mention','declaration','bound-static','configured-policy','runtime-observed','verified-deployment','unsupported'},'unknown-evidence')
 need(certainty in {'definite-static','possible','unknown','unavailable'},'unknown-certainty')
 need(isinstance(context,str) and isinstance(family,str) and isinstance(parameter,str),'invalid-label-field')
 need(authority in {'bound-provider','local-lookalike','dynamic','unavailable'},'unknown-authority')
 need(reachability in {'reachable','conditional','unreachable','unknown'},'unknown-reachability')
 source_operation=evidence=='bound-static' and role not in {'binding','configuration','declaration','mention'}
 return {'sourceOperation':source_operation,'operation':source_operation and authority=='bound-provider' and reachability!='unreachable','ownerKnown':authority=='bound-provider','reachability':reachability,'configuration':evidence=='configured-policy','deployed':evidence=='verified-deployment','potential':evidence=='bound-static' and certainty=='possible','uncertain':certainty in {'unknown','unavailable'} or family=='unknown','parameterKnown':parameter!='unknown','context':context,'family':family}
def require_rationale(disposition,reason):
 need(disposition in {'eligible','negative','unknown'},'label-disposition')
 need(isinstance(reason,str) and bool(reason.strip()),'missing-'+disposition+'-rationale')
 return True
def deduplicate_labels(rows):
 # A duplicate fact cannot increase the denominator. Conflicting semantics
 # at one anchor require adjudication. Distinct roles remain separate facts.
 seen={};duplicate=0;conflict=[]
 for r in rows:
  key=(r['source'],r['line'],r['column'],r['role'])
  if key in seen:
   duplicate+=1
   if seen[key]!=r:conflict.append(key)
  else:seen[key]=r
 return {'unique':len(seen),'duplicate':duplicate,'conflicts':len(set(conflict))}
def opaque_id(case,unit,line,col,role):
 return sha(json.dumps([case,unit,line,col,role],separators=(',',':')).encode())
def label_consensus(a,b,adjudication=None):
 need(set(a)==set(b),'annotation-coverage-mismatch')
 unresolved=[];out={}
 for key in sorted(a):
  if a[key]==b[key]:out[key]=a[key]
  elif adjudication and key in adjudication:out[key]=adjudication[key]
  else:unresolved.append(key)
 return {'resolved':out,'unresolved':unresolved,'disagreements':sum(a[x]!=b[x] for x in a),'humanReview':'pending'}
def amendment(before,after,prior_sha,new_sha,reason):
 need(prior_sha!=new_sha and isinstance(reason,str) and reason.strip(),'amendment-provenance')
 need(set(before)==set(after),'amendment-membership-change')
 return {'priorSha256':prior_sha,'newSha256':new_sha,'reason':reason,'changedIds':sorted(k for k in before if before[k]!=after[k]),'requiresOldNewReplay':True}
def exposure_log(events):
 need(isinstance(events,list) and events and events[0]=='labels-sealed','missing-label-seal')
 allowed={'labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened','post-predictions-sealed','human-review-pending'}
 seen=set()
 for x in events:
  need(x in allowed and x not in seen,'invalid-exposure-event')
  if x=='answers-opened':need({'baseline-predictions-sealed','first-predictions-sealed'}<=seen,'premature-answer-access')
  if x=='post-predictions-sealed':need('answers-opened'in seen,'post-before-exposure')
  seen.add(x)
 return {'events':events,'firstBlind':'answers-opened' not in seen or {'baseline-predictions-sealed','first-predictions-sealed'}<=seen,'humanReview':'pending'}
def sealed(plan_raw,answer_raw,plan_sha=None,answer_sha=None):
 need(plan_sha is None or sha(plan_raw)==plan_sha,'plan-digest-mismatch');need(answer_sha is None or sha(answer_raw)==answer_sha,'label-digest-mismatch')
 plan=json.loads(plan_raw);answers=json.loads(answer_raw);need(plan.get('version')==answers.get('version')==1,'version')
 need(answers.get('planSha256')==sha(plan_raw),'plan-label-binding-mismatch')
 cases=plan.get('cases');labels=answers.get('labels');need(isinstance(cases,list) and isinstance(labels,list) and 0<len(cases)<=1024 and len(cases)==len(labels),'membership-size')
 seen=set();labelids=set();fixture_sets=set();bylang=collections.Counter();bykind=collections.Counter();facts=0
 for c,label in zip(cases,labels):
  need(set(c)=={'id','language','files','requirements'} and re.fullmatch(r'XXL-D\d{4}',c['id']) and c['id'] not in seen,'public-id-shape');seen.add(c['id'])
  need(label.get('id')==c['id'] and label.get('disposition') in {'eligible','negative','unknown'} and isinstance(label.get('reason'),str) and label['reason'].strip(),'label-membership-or-reason')
  require_rationale(label['disposition'],label['reason'])
  files=c['files'];need(isinstance(files,list) and 0<len(files)<=129,'file-count')
  paths=set();digests=[]
  for f in files:
   need(set(f)=={'path','source','sha256'} and isinstance(f['source'],str),'public-file-fields')
   p=pathlib.PurePosixPath(f['path']);need(not p.is_absolute() and '..' not in p.parts and f['path'].casefold() not in paths and '\\' not in f['path'] and ':' not in f['path'],'public-file-path')
   paths.add(f['path'].casefold());need(sha(f['source'].encode())==f['sha256'],'source-digest-drift');digests.append(f['sha256'])
  ds=tuple(sorted(digests));need(ds not in fixture_sets,'duplicate-fixture-content-set');fixture_sets.add(ds)
  fs=label.get('expectedFacts');need(isinstance(fs,list) and bool(fs)==(label['disposition']=='eligible'),'eligible-fact-count')
  for x in fs:
   i=x.get('sourceOrdinal');need(type(i)is int and 1<=i<=len(files),'invalid-source-ordinal')
   source=files[i-1]['source'];utf16_position(source,x['line'],x['column']);utf16_position(source,x['endLine'],x['endColumn'])
   need((x['line'],x['column'])<(x['endLine'],x['endColumn']),'reversed-span')
   for k in ('provider','family','role','evidence'):need(isinstance(x.get(k),str) and bool(x[k]),'fact-field')
   need(fact_class(x['role'],x['evidence'],'definite-static',family=x['family'])['operation'],'non-operation-eligible-fact')
   oid=opaque_id(c['id'],i,x['line'],x['column'],x['role']);need(oid not in labelids,'duplicate-label-identity');labelids.add(oid);facts+=1
  bylang[c['language']]+=1;bykind[label['disposition']]+=1
 return {'cases':len(cases),'facts':facts,'uniqueContentSets':len(fixture_sets),'byLanguage':dict(bylang),'byDisposition':dict(bykind),'planSha256':sha(plan_raw),'labelSha256':sha(answer_raw),'publicNoAnswerFields':True,'humanReview':'pending'}
