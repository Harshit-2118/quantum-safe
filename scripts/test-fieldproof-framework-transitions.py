"""Source-only native worker transition lab. Never execute fixture modules."""
import argparse,collections,hashlib,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[1]
P=R/'scripts/fixtures/fieldproof-framework-plan.json';L=R/'scripts/fixtures/fieldproof-framework-labels.json'
sha=lambda b:hashlib.sha256(b).hexdigest()
plan=json.loads(P.read_bytes());labels=json.loads(L.read_bytes());assert sha(P.read_bytes())==labels['planSha256']
def runpy(worker,state,selector):
 req={'version':1,'files':[{k:f[k] for k in ('path','source')} for f in state['files']]}
 for key in ('selection','profiles'):
  if key in state:req[key]=state[key]
 p=subprocess.run([sys.executable,'-I','-B',str(worker),'--settings-context-v1','--redact'],input=json.dumps(req),text=True,capture_output=True,timeout=25)
 j=json.loads(p.stdout);assert p.returncode in (0,2) and (p.returncode==0)==(j['status']=='complete')
 assert 'FP06-CANARY' not in p.stdout+p.stderr and '"path":' not in p.stdout
 role_counts=dict(collections.Counter(f["framework"]+":"+f["role"] for f in j['frameworks']))
 if selector['kind']=='setting':
  rows=[v for v in j['settings'] if v['key']==selector['key'] and (v['container']==selector['container'] or selector['container']=='flask' and v['container'].startswith('@flask-app:'))]
  if selector.get('pick')=='first':
   def appkey(v):
    parts=v['container'].split(':');return (int(parts[1].split('-')[-1]),int(parts[2]),int(parts[3]))
   rows=sorted(rows,key=appkey)[:1]
  vals=[]
  for v in rows:
   value=v['value']
   if v['state']!='known':vals.append('unknown')
   elif isinstance(value,bool):vals.append('true' if value else 'false')
   elif isinstance(value,dict) and len(value.get('recognized',[]))==1:vals.extend(value['recognized'])
   elif isinstance(value,str):vals.append(value)
   else:vals.append('unknown')
 else:
  rows=[v for v in j['frameworks'] if v['framework']==selector['framework'] and v['role']==selector['role']]
  vals=[(v['detail'] or {}).get(selector['detail'],'unknown') for v in rows]
 value=vals[0] if len(set(vals))==1 else 'unknown' if vals else 'absent'
 return {'projection':value,'projectionCount':len(rows),'totalRecords':len(j['settings'])+len(j['frameworks']),'settingsCount':len(j['settings']),'roleCounts':role_counts,'status':j['status'],'reasons':j['reasons'],'exit':p.returncode,'mode':'native-python-source-context','runtimeEvidence':'not-collected'}
def runjava(root,state,selector):
 with tempfile.TemporaryDirectory(prefix='fp06-java-') as td:
  t=pathlib.Path(td);data=t/'virtual';data.mkdir();files=[]
  for f in state['files']:
   path=f['path'];raw=f['source'].encode();assert sha(raw)==f['sha256'];dest=data/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw);files.append({'path':path,'sha256':f['sha256']})
  manifest={'version':1,'files':files}
  if 'syntheticProfile' in state:manifest['syntheticProfile']=state['syntheticProfile']
  m=t/'manifest.json';o=t/'out.json';m.write_text(json.dumps(manifest))
  p=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(m),'--data-root',str(data),'--output',str(o)],text=True,capture_output=True,timeout=45)
  if not o.exists():return {'projection':'unavailable','projectionCount':0,'totalRecords':0,'roleCounts':{},'status':'unavailable','reasons':['no-java-receipt'],'exit':p.returncode,'mode':'unavailable'}
  raw=o.read_text();j=json.loads(raw)
  assert 'FP06-CANARY' not in raw and 'fieldproof.mode' not in raw and str(data) not in raw
  obs=[v for f in j['files'] for v in f['observations']]
  rows=[v for v in obs if v['role']==selector['role']]
  vals=[(v.get('configuration') or {}).get(selector['detail'],'unknown') if v['certainty'] in {'definite','possible'} else 'unknown' for v in rows]
  val=vals[0] if len(set(vals))==1 else 'unknown' if vals else 'absent'
  if j['status']=='parser-unavailable':val='unavailable'
  return {'projection':val,'projectionCount':len(rows),'totalRecords':len(obs),'roleCounts':dict(collections.Counter(v['role'] for v in obs)),'status':j['status'],'reasons':sorted({x for f in j['files'] for x in f.get('reasonCodes',[])}),'exit':p.returncode,'mode':'native-jdk-source-declarations','runtimeEvidence':'not-collected'}
def delta(a,b):
 if a in {'unknown','unavailable','missing'} or b in {'unknown','unavailable','missing'}:return 'incomparable'
 if a==b:return 'unchanged'
 if a=='absent':return 'added'
 if b=='absent':return 'removed'
 return 'changed'
def evaluate(actual):
 out=[];comps=[]
 for service in labels['services']:
  ss=service['states'];rs={r['id']:actual[r['id']] for r in ss if r['id'] in actual}
  for e in ss:
   if e['id'] not in rs:continue
   a=rs[e['id']];missing=[k for k in e['roles'] if not a['roleCounts'].get(k)]
   # JS declarations are explicitly test-only and separate from native facts.
   out.append({'id':e['id'],'framework':service['framework'],'expectedProjection':e['projection'],'actual':a,'missingDeclarationRoles':missing,'state':'pass' if a['projection']==e['projection'] and not missing else 'fail'})
  for c in service['comparisons']:
   if c['left'] not in rs or c['right'] not in rs:continue
   x,y=rs[c['left']],rs[c['right']];act=delta(x['projection'],y['projection'])
   same=x['projectionCount']==y['projectionCount'] and act=='changed'
   valid=act==c['expected'] and (not c['sameCountChange'] or same)
   # Even if delta coincidentally equals, require both state projections and required source declarations.
   valid=valid and all(z['state']=='pass' for z in out if z['id'] in {c['left'],c['right']})
   comps.append({'id':c['id'],'framework':service['framework'],'expected':c['expected'],'actual':act,'sameProjectionCountChange':same,'sameTotalRecordCount':x['totalRecords']==y['totalRecords'],'state':'pass' if valid else 'fail'})
 return out,comps
def main():
 p=argparse.ArgumentParser();p.add_argument('--python-worker',type=pathlib.Path);p.add_argument('--java-root',type=pathlib.Path);p.add_argument('--js-receipt',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 actual={}
 by={s['id']:s for s in labels['services']}
 for service in plan['services']:
  selector=by[service['id']]['selector']
  if service['framework'] in {'django','flask','fastapi'} and a.python_worker:
   for state in service['states']:actual[state['id']]=runpy(a.python_worker,state,selector)
  elif service['framework']=='spring' and a.java_root:
   for state in service['states']:actual[state['id']]=runjava(a.java_root,state,selector)
 if a.js_receipt:
  j=json.loads(a.js_receipt.read_bytes());assert j['planSha256']==sha(P.read_bytes())
  actual.update(j['actual'])
 rows,comps=evaluate(actual)
 negative=[]
 if a.java_root:
  extra=plan['extraNegativeTwins'][0];label=labels['extraNegativeTwins'][0];x=runjava(a.java_root,extra,label['selector'])
  negative.append({'id':extra['id'],'state':'pass' if x['projection']==label['projection'] else 'fail','actual':x,'expected':label['projection']})
 result={'version':1,'planSha256':sha(P.read_bytes()),'labelSha256':sha(L.read_bytes()),'mode':'native source/declaration evidence only; local transition comparator, not end-to-end product comparison','states':rows,'comparisons':comps,'negativeTwins':negative,'counts':{'states':len(rows),'statePass':sum(x['state']=='pass' for x in rows),'comparisons':len(comps),'comparisonPass':sum(x['state']=='pass' for x in comps),'negativePass':sum(x['state']=='pass' for x in negative)}}
 a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps(result['counts'],sort_keys=True))
 return int(result['counts']['statePass']!=len(rows) or result['counts']['comparisonPass']!=len(comps) or result['counts']['negativePass']!=len(negative))
if __name__=='__main__':raise SystemExit(main())
