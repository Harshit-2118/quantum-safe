"""Independent scorer; no scanner imports, no execution of target fixtures."""
import collections,hashlib,json,math,pathlib,re,statistics
def need(x,code):
 if not x:raise ValueError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def confusion(tp,fp,fn):
 return {'tp':tp,'fp':fp,'fn':fn,'eligible':tp+fn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}
# Explicit, directional spelling crosswalk. No family guesses based on substrings.
PROVIDER={'crypto':'node:crypto','node.crypto':'node:crypto','webcrypto':'webcrypto.subtle'}
FAMILY={'SHA256':'SHA-256','SHA384':'SHA-384','SHA512':'SHA-512','SHA224':'SHA-224','SHA1':'SHA-1','HMAC-SHA-256':'HMAC-SHA256','HMAC-SHA-384':'HMAC-SHA384','HMAC-SHA-512':'HMAC-SHA512','HMAC-SHA-1':'HMAC-SHA1','HmacSHA256':'HMAC-SHA256','HmacSHA512':'HMAC-SHA512'}
ROLE={'hash':'digest','message-authentication':'mac'}
EVIDENCE={'source-only':'bound-static'}
RULE_VERSION='xxl-source-spelling-v1'
def normal(row,delta):
 r=dict(row)
 for attr,d in (('provider',PROVIDER),('family',FAMILY),('role',ROLE),('evidence',EVIDENCE)):
  if r[attr] in d:
   val=d[r[attr]];delta[attr+':'+r[attr]+'>'+val]+=1;r[attr]=val
 return r
def canonical_source(row,aliases):
 case=row['case'];unit=row['unit'];key=(case,unit)
 return aliases.get(key,key)
def anchor(row,aliases):
 return (*canonical_source(row,aliases),row['line'],row['column'])
def key(row,aliases):
 return (*anchor(row,aliases),row['provider'],row['family'],row['role'],row['evidence'])
def check_rows(rows,kind):
 need(isinstance(rows,list) and len(rows)<=100000,'row-budget')
 seen=set()
 for r in rows:
  need(isinstance(r,dict),'row-shape')
  for a in ('id','case','project','language','provider','family','role','evidence','state','context'):
   need(isinstance(r.get(a),str) and 0<len(r[a])<=512,'row-string')
  need(r['id'] not in seen,'duplicate-'+kind+'-id');seen.add(r['id'])
  for a in ('unit','line','column'):need(type(r.get(a))is int and r[a]>0,'source-position')
  end=(r.get('endLine'),r.get('endColumn'))
  need(end==(None,None) or all(type(i)is int and i>0 for i in end) and end>(r['line'],r['column']),'invalid-span')
  need(r['state'] in ({'eligible','negative','unknown','unsupported','reference'} if kind=='label' else {'definite-static','possible','unknown','unsupported'}),'invalid-state')
  need(type(r.get('available'))is bool,'availability')
 return rows
def score(expected,predicted,aliases=None,normalized=False,require_mask=None):
 aliases=aliases or {}
 need(all(isinstance(k,tuple) and isinstance(v,tuple) and len(k)==len(v)==2 and k[0]==v[0] for k,v in aliases.items()),'invalid-alias')
 # Reject chained, cyclic and cross-case aliases. One physical source group per case.
 need(not any(k==v or v in aliases for k,v in aliases.items()),'alias-cycle-or-chain')
 E=check_rows(expected,'label');P=check_rows(predicted,'prediction')
 project={};avail={}
 for r in E+P:
  site=canonical_source(r,aliases);need(site not in project or project[site]==r['project'],'source-project-conflict');project[site]=r['project']
  need(site not in avail or avail[site]==r['available'],'source-availability-conflict');avail[site]=r['available']
 norm_e=collections.Counter();norm_p=collections.Counter()
 if normalized:E=[normal(r,norm_e) for r in E];P=[normal(r,norm_p) for r in P]
 eligible=[r for r in E if r['state']=='eligible'];neg=[r for r in E if r['state']=='negative'];unknown=[r for r in E if r['state']=='unknown']
 ekeys=[key(r,aliases) for r in eligible];need(len(ekeys)==len(set(ekeys)),'duplicate-label-core')
 supported=[r for r in P if r['state'] in {'definite-static','possible'} and r['available'] and r['family']!='unknown' and r['provider']!='unknown' and r['role']!='unknown' and r['evidence'] in {'bound-static','source-only'}]
 # Never use absent/incomplete predictions as evidence for true negatives.
 groups=collections.defaultdict(list)
 for r in supported:groups[key(r,aliases)].append(r)
 matches=[];missed=[];used=set();wrongSpan=[];spanUnknown=[];unavailable=[]
 for e in sorted(eligible,key=lambda r:r['id']):
  if not e['available']:unavailable.append(e['id']);missed.append(e['id']);continue
  choices=[p for p in sorted(groups.get(key(e,aliases),[]),key=lambda r:r['id']) if p['id'] not in used]
  # Use exact half-open span when both sides actually provide end coordinates.
  valid=[p for p in choices if (e.get('endLine') is None or p.get('endLine') is None or (e['endLine'],e['endColumn'])==(p['endLine'],p['endColumn']))]
  if not valid:
   missed.append(e['id']);wrongSpan.extend(p['id'] for p in choices);continue
  # Prefer exact spans, then stable id; missing end is recorded, no span credit.
  p=min(valid,key=lambda p:(p.get('endLine') is None,p['id']));used.add(p['id'])
  if e.get('endLine') is None or p.get('endLine') is None:spanUnknown.append(e['id'])
  matches.append({'expected':e['id'],'prediction':p['id']})
 extra=[p for p in supported if p['id'] not in used]
 # Context and purpose never affect operation matching.
 em={r['id']:r for r in E};pm={r['id']:r for r in P};context=collections.Counter()
 for m in matches:
  e,p=em[m['expected']],pm[m['prediction']]
  context['unknown' if 'unknown' in (e['context'],p['context']) else 'correct' if e['context']==p['context'] else 'wrong']+=1
 explicitUnknown=[r['id'] for r in P if r['state']=='unknown']
 impossible=[p['id'] for p in P if not p['available'] and p['state']=='definite-static']
 negativeCases={r['case'] for r in neg};unknownCases={r['case'] for r in unknown}
 falseCertainty=[p['id'] for p in supported if p['state']=='definite-static' and p['case'] in negativeCases|unknownCases]
 advice=[r['id'] for r in P if r.get('recommendation') in {'migrate','replace','enable','disable'} and not any(e.get('actionable') and key(e,aliases)==key(r,aliases) for e in eligible)]
 sums=confusion(len(matches),len(extra),len(missed))
 need(sums['eligible']==len(eligible) and sums['tp']+sums['fp']==len(supported),'count-conservation')
 return {**sums,'parsedEligible':len(eligible)-len(unavailable),'unavailable':len(unavailable),'unknown':len(unknown),'conditionalParsedRecall':len(matches)/(len(eligible)-len(unavailable)) if len(eligible)>len(unavailable) else None,'matches':matches,'missed':missed,'extras':[r['id'] for r in extra],'wrongSpan':sorted(set(wrongSpan)),'spanUnavailable':spanUnknown,'unknownPredictions':explicitUnknown,'contradictoryUnavailable':impossible,'falseCertainty':falseCertainty,'unsupportedAdvice':advice,'context':dict(context),'normalization':{'version':RULE_VERSION,'expected':dict(norm_e),'predicted':dict(norm_p)}}
def aggregate(parts):
 require=[x for x in parts]
 return confusion(*(sum(r[k] for r in require) for k in ('tp','fp','fn')))
def macro(parts):
 return {k:statistics.mean(v) if (v:=[r[k] for r in parts if r[k] is not None]) else None for k in ('precision','recall','f1')}
def cluster_readiness(n,independent=False):
 return {'validPopulationInterval':bool(independent and n>=20),'warning':'not independent population sample' if not independent else 'too few independent clusters' if n<20 else None,'clusterCount':n}
def compare_sealed(first,post,labelsSha,amendment=False):
 need(first.get('labelsSha256')==labelsSha==post.get('labelsSha256') or amendment,'labels-revision-conflict')
 need(first.get('phase')=='first' and post.get('phase')=='post','phase-order')
 return {'first':first['scores'],'post':post['scores'],'amendment':amendment,'postExposure':True,'independentHumanReview':False}
