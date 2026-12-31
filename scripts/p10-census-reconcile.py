"""Independent source reviewer reconciliation. Never opens scanner predictions."""
import hashlib,json,pathlib,sys,collections
def load(p):return json.loads(pathlib.Path(p).read_text())
def rows(p):return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines() if l]
def sha(b):return hashlib.sha256(b).hexdigest()
def filehash(p):return sha(pathlib.Path(p).read_bytes())
def write(p,d):p.write_text(json.dumps(d,sort_keys=True,separators=(',',':'))+'\n')
a,b,supp,settings,out=map(pathlib.Path,sys.argv[1:6])
out.mkdir()
inputs={r['id']:r for r in load(a/'manifest.json')}
A=load(a/'labels.json');B={r['id']:r for r in rows(b)}
assert set(inputs)==set(B) and len(B)==25
assert all(x['reviewedSourceOnly'] and not x['reviewedPredictions'] and not x['parseDiagnostics'] for x in B.values())
sources={k:pathlib.Path(x['localPath']).read_bytes() for k,x in inputs.items()}
assert all(sha(sources[k])==x['sha256']==B[k]['sourceSha256'] for k,x in inputs.items())
def span(k,i,j):return sources[k].decode('utf8').encode('utf-16-le')[2*i:2*j].decode('utf-16-le').encode('utf8')
for k,x in B.items():
 for q in x['spans']:
  assert sha(span(k,q['start16'],q['end16']))==q['spanSha256']
  assert sha(span(k,q['anchorStart16'],q['anchorEnd16']))==q['anchorSha256']
# Optional supplemental B source-only review occurs after both independent source seals
# but before predictions. Never count a unreviewed/disputed row positive.
S={r['labelId']:r for r in rows(supp)} if supp.is_file() else {}
T={r['labelId']:r for r in rows(settings)} if settings.is_file() else {}
assert set(T)=={x['labelId'] for x in A if x['mode']==['configuration']}
for lid,t in T.items():
 assert t['spanSha256']==S[lid]['spanSha256'] and t['sourceSha256']==S[lid]['sourceSha256'] and t['status']=='source-syntax-geometry-confirmed'
 S[lid]=dict(S[lid],settingSha256=t['settingSha256'])
assert set(S)<=set(x['labelId'] for x in A)
roleAliases={'update':{'mac-message','digest-message','update'},'digest':{'digest','mac'},'signing':{'sign','signing'},'verification':{'verify','verification'},'comparison':{'timing-safe-comparison','comparison'},'private-key-import':{'key-construction'},'public-key-import':{'key-construction'},'secret-key-import':{'key-construction'}}
outlabels=[]; details=[]
for x in A:
 k=x['fileId']; g=sha(span(k,x['start'],x['end']))
 same=[q for q in B[k]['spans'] if (q['start16'],q['end16'])==(x['start'],x['end'])]
 if x['mode']==['configuration'] and x['authority']=='public-module-configuration':
  compat=[q for q in same if q['role']==x['setting'] and q['provider']=='node:crypto' and q['eligibility']!='withheld']
 elif x['mode']==['configuration']:compat=[]
 else:
  want=roleAliases.get(x['role'],{x['role']})
  compat=[q for q in same if q['role'] in want and q['provider']==x['provider'] and q['eligibility']!='withheld' and (x['family'] is None or x['family']==q['family'])]
 s=S.get(x['labelId'])
 if s:
  assert s['sourceSha256']==inputs[k]['sha256'] and s['spanSha256']==g and s['sourceGeometryPrivate']
  if x['mode']==['configuration']:
   if s.get('settingSha256'):assert s['settingSha256']==sha(span(k,x['settingStart'],x['settingEnd']))
 decision='agreed' if compat or s and s['status']=='source-geometry-confirmed' else 'disputed'
 if s and s['status']!='source-geometry-confirmed':decision='disputed'
 y=dict(x,state='positive' if decision=='agreed' else 'unknown')
 outlabels.append(y)
 details.append({'id':x['labelId'],'fileId':k,'sourceSha256':inputs[k]['sha256'],'spanSha256':g,'endpoint':'phase10-public-source-v2','command':x['mode'][0],'authority':x['authority'],'origin':x['origin'],'operation':x['operation'],'role':x['role'],'family':x['family'],'provider':x['provider'],'configurationKind':x.get('setting'),'configurationSpanSha256':sha(span(k,x['settingStart'],x['settingEnd'])) if x['mode']==['configuration'] else None,'settingSpanIndependence':'both reviewers' if s and s.get('settingSha256') else 'A setting span only; B source operation span confirmed' if x['mode']==['configuration'] else None,'decision':decision,'initialReviewA':'sealed-positive','initialReviewB':'compatible-exact-span' if compat else 'unmatched-or-withheld','supplementalB':s['status'] if s else None,'reason':s['reason'] if s else 'Independent review exact geometry and compatible role/provider' if compat else 'No exact compatible independent source label, retain unknown.'})
write(out/'labels.json',outlabels);write(out/'details.json',details)
Afiles={r['id']:r for r in load(a/'review-a.json')};regions=load(a/'regions.json')
files=[]
for k in sorted(B):
 af=Afiles[k];bf=B[k]
 files.append({'id':k,'sourceSha256':inputs[k]['sha256'],'reviewA':af['reason'],'reviewB':bf['note'],'reviewBScope':bf['scope'],'reviewBSpanCount':len(bf['spans']),'reviewedSourceOnly':True,'ARegions':dict(collections.Counter(r['state'] for r in regions if r['fileId']==k)),'consensus':dict(collections.Counter(x['state'] for x in outlabels if x['fileId']==k)),'emptyPublicA':af['emptyPublic'],'emptyRegionB':bf.get('emptyRegion'),'scope':'source review, not inference of exact historical geometry or runtime presence; partial truth, precision withheld'})
write(out/'files.json',files)
reviewseal={'endpoint':'phase10-public-source-v2','A':filehash(a/'labels.json'),'B':filehash(b),'B-supplemental':filehash(supp) if supp.is_file() else None,'B-settings':filehash(settings),'labelsSha256':filehash(out/'labels.json'),'detailsSha256':filehash(out/'details.json'),'filesSha256':filehash(out/'files.json'),'files':len(B),'counts':dict(collections.Counter(x['state'] for x in outlabels))}
write(out/'seal.json',reviewseal);print(json.dumps(reviewseal,sort_keys=True))
