"""Check development-only challenge seals, input digests, answer leakage and known duplication."""
import argparse,hashlib,json,pathlib,collections
p=argparse.ArgumentParser();p.add_argument('--depth',type=pathlib.Path,required=True);p.add_argument('--prior-depth',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
r=pathlib.Path(__file__).parent;sha=lambda b:hashlib.sha256(b).hexdigest()
def read(p):return json.loads(p.read_bytes())
seals=[]
expected=[('challenge-public.json','challenge-sealed.json','6b081d8ef3a720a67028405e2abb5a1ba0749d5fead4fb1130e1d7bc0d6c4c75','a24f38c733f4ecf2c3c4df96741469340534542e568c828cd040b7d49c0ba873',49),('challenge-public-v2.json','challenge-sealed-v2.json','fe12dc6816e791f973c23d7a2702b57012b7533eee0255de60391b86b2599c37','f49df626445b4ab6834a5b190e24ae4990b900fdf14b288d1a9fc63b1d403d51',100),('challenge-public-v3.json','challenge-sealed-v3.json','1b4f5ebacf73237ef33ec2d83abadf749a9fc9124244c4921fd543166d9bca8e','38d7417689ea2b40bca29e6e40aa166d490843626626323886df87bf8bfd97c5',111)]
prior_cases=[];prior_labels=[]
for pp,aa,ps,as_,n in expected:
 pp=r/pp;aa=r/'private'/aa
 assert sha(pp.read_bytes())==ps and sha(aa.read_bytes())==as_
 plan,answers=read(pp),read(aa)
 assert answers['planSha256']==ps and len(plan['cases'])==len(answers['labels'])==n
 assert plan['cases'][:len(prior_cases)]==prior_cases and answers['labels'][:len(prior_labels)]==prior_labels
 prior_cases=plan['cases'];prior_labels=answers['labels']
 assert all(set(c)=={'id','language','files','requirements'} for c in prior_cases)
 assert all(set(f)=={'path','source','sha256'} and sha(f['source'].encode())==f['sha256'] and '..' not in pathlib.PurePosixPath(f['path']).parts and not f['path'].startswith('/') for c in prior_cases for f in c['files'])
 assert {c['id'] for c in prior_cases}=={x['id'] for x in prior_labels}
 seals.append({'caseCount':n,'publicSha256':ps,'answerSha256':as_,'groups':dict(collections.Counter(x['track'] for x in prior_labels))})
# Match content-set signatures independent of virtual path to detect renames.
def fs_hash(files):
 return sha(json.dumps(sorted(sha(f['source'].encode()) for f in files),separators=(',',':')).encode())
def previous_files(c):
 f=c.get('files')
 if isinstance(f,list):
  return [x for x in f if isinstance(x,dict) and isinstance(x.get('source'),str)]
 if isinstance(f,dict):
  return [{'source':s} for s in f.values() if isinstance(s,str)]
 return []
plans=[a.depth/'plans/precision-challenge-plan.json',a.prior_depth/'scripts/depth-controls/depth-plan.json',a.prior_depth/'scripts/depth-controls/framework-triples-plan.json',a.prior_depth/'scripts/depth-m2-js-behavior-plan.json']
previous=set();previous_ids=set();prior_files=set();prior_meta=[]
for p in plans:
 j=read(p); cs=j.get('cases',j.get('fixtures',[])) if isinstance(j,dict) else []
 scanned=0
 for c in cs:
  f=previous_files(c)
  if not f:continue
  previous.add(fs_hash(f));prior_files.update(sha(x['source'].encode()) for x in f);scanned+=1
  if 'id' in c:previous_ids.add(c['id'])
 prior_meta.append({'digest':sha(p.read_bytes()),'fileSetsComparable':scanned})
dataset=[fs_hash(c['files']) for c in prior_cases];assert len(dataset)==len(set(dataset))==111
assert not set(dataset)&previous
assert not {c['id'] for c in prior_cases}&previous_ids
raw_index=read(a.depth/'input/source-index.json')
real={x['sha256'] for x in raw_index['rows']}
newfiles=[f['sha256'] for c in prior_cases for f in c['files']]
assert not set(newfiles)&real
# No prior corpus/plan full fixture duplicate; individual shared fragments may be legitimate.
repeated={k:v for k,v in collections.Counter(newfiles).items() if v>1}
overlap_prior=set(newfiles)&prior_files
# Verify exact answer anchor coordinates on inert source, no prediction lookup.
for c,x in zip(prior_cases,prior_labels):
 assert c['id']==x['id']
 fs={f['path']:f['source'] for f in c['files']}
 for q in x['expectedFacts']:
  lines=fs[q['path']].splitlines();line=q['line'];col=q['column']
  assert 1<=line<=len(lines) and 1<=col<=len(lines[line-1].encode('utf-16-le'))//2+1
  lines[line-1].encode('utf-16-le')[:(col-1)*2].decode('utf-16-le')
result={'version':1,'seals':seals,'finalCases':111,'uniqueWholeFixtureContentSets':111,'priorDevelopmentPlans':prior_meta,'priorComparableFixtureSets':len(previous),'priorFixtureSetDuplicates':0,'priorIdDuplicates':0,'approvedRealSourceFileDuplicates':0,'individualFileDigests':len(newfiles),'uniqueIndividualFileDigests':len(set(newfiles)),'repeatedIndividualDigests':repeated,'priorSyntheticIndividualDigestOverlapCount':len(overlap_prior),'publicSchemaNoAnswerFields':True,'allFileHashesAndAnchorCoordinatesValidated':True,'leakageLimit':'Seals and public schema verified; process restriction by convention, not adversarial OS isolation against same-user readers. Private answer generator and labels not provided to implementers. Prior Depth exposure disclosed; no new FieldProof prediction exposure before seal.'}
a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='seals'},sort_keys=True))
