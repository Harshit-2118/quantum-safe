"""Reconcile approved prior-depth source labels; no scanner execution or raw source export."""
import argparse,collections,hashlib,json,pathlib,zipfile
arg=argparse.ArgumentParser();arg.add_argument('--depth',type=pathlib.Path,required=True);arg.add_argument('--output',type=pathlib.Path,required=True);args=arg.parse_args()
root=args.depth;out=args.output
sha=lambda b:hashlib.sha256(b).hexdigest()
read=lambda p:json.loads((root/p).read_bytes())
index=read('input/source-index.json');annotation=read('annotation/annotation-v2.json')
old=read('input/labels.json');rubric=read('input/rubric.json');historical=read('input/final-metrics.json')
v3=read('receipts/precision-v3-final.json');native=read('receipts/reviewer-precision-v2/native.json')
ctx=read('receipts/depth-purpose-context/v2-replay-final.json')
queue=read('input/queue.json');api=read('input/api2.json');digest=read('input/digest2.json');closure=read('input/ledger.json')
hashes={p:sha((root/p).read_bytes()) for p in [
'input/source-index.json','input/development-sources.zip','annotation/annotation-v2.json','annotation/annotation-v2-public.json','input/labels.json','input/rubric.json','input/final-metrics.json','receipts/precision-v3-final.json','receipts/reviewer-precision-v2/native.json','receipts/depth-purpose-context/v2-replay-final.json','input/queue.json','input/api2.json','input/digest2.json','input/ledger.json']}
assert hashes['annotation/annotation-v2.json']=='b500f3946f2341805b7cbd144a490c40d48147a66b49afd119f85009355c6c94'
assert hashes['annotation/annotation-v2-public.json']=='a96899bf62e076a04a5b94f1251d99712f951d5101e519435c626a57451a6d0b'
assert annotation['sourceIndexSha256']==hashes['input/source-index.json']
assert annotation['developmentSourcesSha256']==hashes['input/development-sources.zip']
sources={};source_lines={};entries={};aliases=collections.defaultdict(list);project_groups=collections.defaultdict(set);snapshot_groups=collections.defaultdict(set);entry_sha={}
with zipfile.ZipFile(root/'input/development-sources.zip') as z:
 for row in index['rows']:
  raw=z.read(row['path']);disk=(root/'corpus'/row['path']).read_bytes()
  assert raw==disk and sha(raw)==row['sha256']
  sid='src-'+row['sha256'][:16];alias='alias-'+sha(row['path'].encode())[:16]
  pid='project-'+sha(row['repo'].encode())[:16];snapshot='snapshot-'+sha((row['repo']+'\0'+row['commit']).encode())[:16]
  aliases[row['sha256']].append(alias);project_groups[pid].add(sid);snapshot_groups[snapshot].add(sid);entry_sha[row['id']]=row['sha256']
  sources[row['sha256']]=raw;source_lines[row['sha256']]=raw.decode().splitlines()
  entries.setdefault(row['sha256'],{'sourceId':sid,'sha256':row['sha256'],'projectId':pid,'snapshotId':snapshot,'lineCount':len(source_lines[row['sha256']]),'language':{'py':'python','js':'javascript','ts':'typescript'}[row['path'].rsplit('.',1)[-1]]})
assert len(entries)==12 and sum(len(x) for x in aliases.values())==13
assert all(len(source_lines[r['sha256']])==r['lines'] for r in index['rows'])
assert len(annotation['labels'])==2870 and len({r['id'] for r in annotation['labels']})==2870
labels=annotation['labels'];label_by_id={x['id']:x for x in labels}
scope=collections.Counter(x['scope'] for x in labels);state=collections.Counter(x['state'] for x in labels)
assert dict(scope)==annotation['counts']['scope']==v3['sourceLabelDisposition']
assert dict(state)==annotation['counts']['state']
assert scope['eligible-supported']==v3['eligible']==192
elig=[x for x in labels if x['scope']=='eligible-supported']
elig_lang=collections.Counter(entries[x['sha256']]['language'] for x in elig)
assert elig_lang=={'python':153,'javascript':37,'typescript':2}
unavailable_ids=set(v3['unavailableLabelIds'])
assert len(unavailable_ids)==39 and unavailable_ids=={x['id'] for x in elig if entries[x['sha256']]['language']!='python'}
assert v3['parsedEligible']==153 and v3['anchorExact']['tp']==153 and v3['anchorExact']['fn']==0
assert len(old['labels'])==1404 and sum(x['eligiblePositive'] for x in old['labels'])==767
old_dup=old['duplicateMapping'][0];assert entry_sha[old_dup['duplicateEntryId']]==entry_sha[old_dup['canonicalEntryId']]
# Immutable old labels stored by opaque hash in new crosswalk. No source snippets.
old_by_sha=collections.defaultdict(list)
for x in old['labels']:
 if x['entryId']==old_dup['duplicateEntryId']:continue
 old_by_sha[x['sha256']].append(x)
# Source-coordinate validity and local census.
def valid(dg,line,col):
 if not isinstance(line,int) or not isinstance(col,int) or line<1 or line>len(source_lines[dg]) or col<1:return False
 text=source_lines[dg][line-1].encode('utf-16-le')
 if (col-1)*2>len(text):return False
 try:text[:(col-1)*2].decode('utf-16-le');return True
 except UnicodeError:return False
for x in labels:
 dg=x['sha256'];assert dg in entries and x['sourceId']==entries[dg]['sourceId']
 assert valid(dg,x['startLine'],x['startColumn']) and valid(dg,x['endLine'],x['endColumn'])
 assert (x['startLine'],x['startColumn'])<(x['endLine'],x['endColumn'])
 if x['state']!='reference':
  for key in ('sourceAnchor','memberAnchor'):
   a=x[key];assert valid(dg,a['line'],a['column'])
# Prior detector anchors and review-queue candidate locations. Historical receipts only.
native_by_sha={f['sha256']:f for f in native['files']}
queue_by_sha=collections.defaultdict(list)
for q in queue:
 dg=entry_sha.get(q['caseId'])
 if dg:queue_by_sha[dg].append({'id':q['candidateId'],'line':q['line'],'column':q['column'],'lane':'original-queue'})
for c in api['cases']:
 dg=c['sourceSha256'];assert dg in entries
 for q in c['reviewCandidates']:
  queue_by_sha[dg].append({'id':q['candidateId'],'line':q['line'],'column':q['column'],'lane':'api2-candidate'})
for c in digest['cases']:
 dg=c['sha256'];assert dg in entries
 for i,q in enumerate(c['findingSites']):
  queue_by_sha[dg].append({'id':sha(json.dumps([dg,i,q['line'],q['algorithm']]).encode()),'line':q['line'],'column':None,'lane':'digest2-finding-line'})
def in_span(x,line,col):
 if col is None:return x['startLine']<=line<=x['endLine']
 return (x['startLine'],x['startColumn'])<=(line,col)<(x['endLine'],x['endColumn'])
rows=[];dispositions=collections.Counter();outside=collections.Counter();noncandidates=collections.Counter();sources_census=collections.defaultdict(collections.Counter)
# Preindex old labels by line for candidate span relation, distinguish exact anchor vs contextual overlap
old_index=collections.defaultdict(lambda:collections.defaultdict(list))
for dg,items in old_by_sha.items():
 for x in items:old_index[dg][x['line']].append(x)
for x in labels:
 dg=x['sha256'];sid=x['sourceId'];rec={k:x[k] for k in ['id','sourceId','sha256','startLine','startColumn','endLine','endColumn','family','role','provider','context','state','scope','confidence','eligibilityRationale','reason']}
 if 'sourceAnchor' in x:rec['sourceAnchor']=x['sourceAnchor']
 if 'memberAnchor' in x:rec['memberAnchor']=x['memberAnchor']
 rec['projectId']=entries[dg]['projectId']
 old_matches=[]
 for li in range(x['startLine'],x['endLine']+1):
  for o in old_index[dg][li]:
   if not in_span(x,o['line'],o['column']):continue
   pos=(o['line'],o['column'])
   a=x.get('sourceAnchor');m=x.get('memberAnchor')
   match='exact-source-anchor' if a and pos==(a['line'],a['column']) else 'exact-member-anchor' if m and pos==(m['line'],m['column']) else 'overlapping-span-reference'
   old_matches.append({'historicalLabelId':sha(o['id'].encode()),'relation':match,'historicalPositive':o['eligiblePositive'],'historicalFamily':o['family'],'historicalRole':o['role']})
 rec['historicalLabelCrosswalk']=old_matches # coordinate relation only, not semantic equality
 if x['state']=='operation':
  f=native_by_sha.get(dg)
  if not f or f['status']!='parsed':disp='parser-unavailable'
  else:
   a=x['sourceAnchor']
   same=[r for r in f['rows'] if r.get('sourceAnchor')==a and r['evidence']=='bound']
   display=[r for r in f['rows'] if in_span(x,r['line'],r['column'])]
   other=[q for q in queue_by_sha[dg] if in_span(x,q['line'],q['column'])]
   if same:disp='historical-bound-anchor-coordinate'
   elif display or other:disp='historical-candidate-overlap'
   else:disp='source-operation-outside-historical-candidate-spans'
   rec['historicalBoundAnchorRows']=[sha(json.dumps([dg,r['ordinal']]).encode()) for r in same]
   rec['historicalDisplayRows']=[sha(json.dumps([dg,r['ordinal']]).encode()) for r in display]
   rec['historicalCandidateRows']=[{'id':q['id'],'lane':q['lane']} for q in other]
  rec['candidateDisposition']=disp
  dispositions[disp]+=1
  if x['scope']=='outside-contract':outside[(x['provider'],x['family'],x['role'])]+=1
  if disp=='source-operation-outside-historical-candidate-spans':noncandidates[(x['provider'],x['family'],x['role'],x['scope'])]+=1
 sources_census[dg][x['scope']]+=1
 rows.append(rec)
assert len(rows)==2870
for dg,e in entries.items():
 e['pathAliases']=aliases[dg];e['scopeCounts']=dict(sources_census[dg])
 e['historicalParserStatus']=native_by_sha.get(dg,{}).get('status','unavailable')
# Old adjudications and context remain separate from extended labels.
assert ctx['before']['counts']=={'match':102,'unknown':36} and ctx['after']['counts']=={'match':126,'unknown':12}
jsc=historical['javascript']['analyzerAnchorCore']
assert len(jsc['extra'])==7 and len(jsc['missed'])==1
trans=closure['candidateTransitions'];assert trans['counts']['original']==217 and trans['counts']['candidate']==262
legacy={'rawLabelCount':len(old['labels']),'rawPositiveCount':sum(x['eligiblePositive'] for x in old['labels']),'canonicalLabelCount':sum(len(v) for v in old_by_sha.values()),'canonicalPositiveCount':sum(x['eligiblePositive'] for v in old_by_sha.values() for x in v),'frozenJsAnchorCount':len(rubric['eligibleLabelIds']),'extendedJsTsAnchorCount':39,'historicalJsTwentyAnchorStrict':{k:jsc[k] for k in ('tp','fp','fn','precision','recall','f1')},'historicalUnmatchedJsIds':[sha(x.encode()) for x in jsc['extra']],'historicalMissedJsLabelIds':[sha(x.encode()) for x in jsc['missed']],'historicalDecisionCounts':trans['originalDecisionCounts'],'historicalRecommendationCounts':trans['originalRecommendationCounts'],'candidateTransitions':trans['counts'],'knownRoleDisagreement':'createVerify source generic configuration historically froze signature-configuration; reported verification-configuration kept mismatch; extended taxonomy separately distinguishes roles. No old label changed.','priorJsRecordDispositionCounts':closure['jsRecordReconciliation']['dispositions'],'humanReview':'pending'}
context={'frozenBefore':ctx['before']['counts'],'revisedHistoricalDepth':ctx['after']['counts'],'contextDenominator':138,'unknowns':[sha(x['sourceLabelId'].encode()) for x in ctx['after']['rows'] if x['state']=='unknown'],'runtimePurpose':'unmeasured','annotationContexts':dict(collections.Counter(x['context'] for x in labels if x['state']=='operation'))}
result={'version':1,'scope':'Approved prior Depth source-only annotation; historical detector receipts used after new challenge seal. No current native FieldProof prediction credit, no holdout, no source text or paths. Coordinate crosswalk not semantic equality; parser unavailable not missed.','attestation':{'priorDepthExposure':True,'newFieldProofPredictionExposure':False,'humanReview':'pending'},'hashes':hashes,'counts':{'entryPaths':13,'uniqueFiles':12,'projects':len(project_groups),'snapshots':len(snapshot_groups),'annotationLabels':2870,'scope':dict(scope),'state':dict(state),'eligibleByLanguage':dict(elig_lang),'historicalEligibleUnavailable':39,'historicalEligibleParsed':153,'historicalCandidateDispositionForSourceOperations':dict(dispositions)},'projects':{k:sorted(v) for k,v in sorted(project_groups.items())},'snapshots':{k:sorted(v) for k,v in sorted(snapshot_groups.items())},'entries':list(entries.values()),'legacy':legacy,'context':context,'excludedOperationFamilies':[{'provider':p,'family':f,'role':r,'count':n} for (p,f,r),n in sorted(outside.items())],'outsideHistoricalCandidateFamilies':[{'provider':p,'family':f,'role':r,'scope':s,'count':n} for (p,f,r,s),n in sorted(noncandidates.items())],'labels':rows,'limitations':['A source operation outside selected historical candidate spans is a genuine source site not matched by the available historical receipt; outside-contract sites are not automatically false negatives. Display overlap may reflect a nested or other candidate and is not semantic evidence.','Historical JS/TS unavailable labels never counted as misses; current parser availability and new predictions require separate scoring.','Older source labels and v2 extended labels coexist; exact/overlapping coordinate relation does not transfer decision or review identity.','All review/uncertainty and prior 20-anchor strict mismatch preserved; complete human adjudication not claimed.']}
out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({'counts':result['counts'],'legacy':legacy,'sha256':sha(out.read_bytes())},sort_keys=True))
