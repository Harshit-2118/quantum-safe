"""Supplemental CLI diagnostics for every historically incomplete default/scale route.
Keeps actual child outcomes and closed reason codes, never raw source or private geometry.
"""
import argparse,collections as C,concurrent.futures,json,re,runpy,sys,tempfile,threading,os
from pathlib import Path
p=argparse.ArgumentParser()
for k in ('scanner','reference','outer','out'):p.add_argument(k,type=Path)
p.add_argument('--resume',action='store_true');p.add_argument('--capture',type=Path,help='Run all 185 original commands, storing validated receipts here while collecting incomplete-route diagnostics.');p.add_argument('--workers',type=int,choices=(1,2,3),default=2)
a=p.parse_args();root,ref,outer,out=[getattr(a,k).resolve()for k in ('scanner','reference','outer','out')];assert not any(out.is_relative_to(x)for x in (root,ref,outer)) and (a.resume or not out.exists())
kit=runpy.run_path(str(outer/'tools/accuracy.py'));kit['verify']();tree=kit['digest'](kit['collect'](root));sys.path.insert(0,str(root/'scripts'))
import parity_runner as runner,parity_provenance as provenance
scale=runpy.run_path(str(root/'scripts/scale-real-replay.py'));M=provenance.validate_manifest(ref);D={r['id']:r for r in M};assert len(D)==31
with tempfile.TemporaryDirectory()as t:node,python,identity=runner.local_tools(root,root,Path(t))
pinned=runner.kit_identity(ref,root);assert all(identity[k]==pinned[k]for k in ('typescript','ajv'));identity.update(pinned);manifest_sha=runner.sha(runner.canonical(M))
H=[x for x in map(json.loads,(outer/'history/detail-delta.jsonl').open()) if x['receiptSet']=='detail-final-causes' and x['command']!='source-inventory'];assert len(H)==67
if a.capture:
 cap=a.capture.resolve();assert (a.resume or not cap.exists()) and not any(cap.is_relative_to(x)for x in (root,ref,outer,out));cap.mkdir(exist_ok=a.resume);
 L=[x for x in map(json.loads,(outer/'history/detail-delta.jsonl').open()) if x['receiptSet']=='detail-legacy-completion'];assert len(L)==185
 incomplete={x['commandId']:x for x in H}
 bykey={(x['lane'],x['command'],x['mode'],tuple(sorted(f['after']['fileId']for f in x['files']))):x for x in L};assert len(bykey)==185
 groups=C.defaultdict(list)
 for m in M:groups[m['repo']].append(m)
 H=[]
 for lane in ('ordinary','scale'):
  cmds=runner.COMMANDS if lane=='ordinary'else scale['SCALE_COMMANDS'];ix=0
  for cmd in cmds:
   for mode in runner.MODES:
    rr=([m]for m in M)if mode=='isolated'else(groups[k]for k in sorted(groups))
    for r in rr:
     ix+=1;x=bykey[(lane,cmd,mode,tuple(sorted(m['id']for m in r)))];H.append(dict(id=x['id'],lane=lane,mode=mode,command=cmd,stageDigest=x['stageDigest'],files=[f['after']for f in x['files']],diagnosticId=incomplete.get(x['id'],{}).get('id'),checkpointOrdinal=ix))
 assert len(H)==185
 for lane in ('ordinary','scale'):(cap/lane/'checkpoints').mkdir(parents=True,exist_ok=a.resume)
out.mkdir(exist_ok=a.resume);(out/'checkpoints').mkdir(exist_ok=a.resume);raw_runner=runner.run_bounded;tls=threading.local()
def safe_code(v):return v if isinstance(v,str)and re.fullmatch(r'[a-z][a-z0-9-]{0,79}',v) else 'other-withheld'
def issue_counts(issues):return dict(C.Counter(safe_code(x.get('reason'))for x in issues if isinstance(x,dict)))
def wrapped(*args,**kw):
 raw=raw_runner(*args,**kw)
 if raw.get('exit')in(0,2) and tls.cmd!='source-inventory':
  d=runner.unique_json(raw['stdout']);syn=d.get('syntaxAnalysis')or{};limitations=d.get('limitations')or[]
  info={'summaryIncomplete':d.get('summary',{}).get('incomplete'),'syntaxStatus':dict(C.Counter(safe_code(z.get('status'))for z in syn.get('files',[]))), 'coverageFlags':{'errors':len((d.get('coverage')or{}).get('errors',[])),'longLines':len((d.get('coverage')or{}).get('longLines',[]))},'projectIssues':{},'skippedCalls':{},'pythonProject':{},'limitations':[],'graphIssues':[]}
  project_issues=set()
  for s in syn.get('files',[]):
   flow=s.get('flow')or{}
   for k,v in (flow.get('skippedCalls')or{}).items():
    if type(v)is int and v>0:code=safe_code(k);info['skippedCalls'][code]=info['skippedCalls'].get(code,0)+v
   proj=flow.get('project')or{}
   for j in proj.get('issues',[]):
    # Paths and raw module strings are withheld. Distinct issue identity hashed locally.
    if isinstance(j,dict):project_issues.add((safe_code(j.get('reason')),runner.sha(runner.canonical([j.get('path'),j.get('module'),j.get('reason')]))))
   for k,v in issue_counts(proj.get('issues',[])).items():info['projectIssues'][k]=info['projectIssues'].get(k,0)+v
  info['graphIssues']=[{'reason':r,'count':sum(x[0]==r for x in project_issues),'identityDigest':runner.sha(runner.canonical(sorted(x[1]for x in project_issues if x[0]==r)))}for r in sorted(set(x[0]for x in project_issues))]
  project=syn.get('pythonProject')or{};info['pythonProject']={'status':safe_code(project.get('status')),'limitReached':project.get('limitReached')is True,'issueCounts':issue_counts(project.get('issues')or[])}
  dep=(d.get('python')or{}).get('dependencies')or{};info['dependencyIssues']=issue_counts(dep.get('issues')or[])if isinstance(dep,dict)else{}
  for value,code in [('Scalability scope incomplete','scale-scope-incomplete'),('Scalability result cap reached','scale-result-cap'),('Project lexical inventory reached','lexical-cap'),('Source privacy applies','privacy-withheld'),('JS/TS AES coverage is incomplete','js-aes-incomplete'),('Semantic syntax unavailable','semantic-syntax-unavailable'),('Python control-flow coverage is incomplete','python-flow-incomplete')]:
   if any(isinstance(x,str)and x.startswith(value)for x in limitations):info['limitations'].append(code)
  q=(d.get('sourceTls')or{}).get('coverage')or{};info['tlsModes']=dict(C.Counter(safe_code(x.get('mode'))for x in q.values()if isinstance(x,dict)))
  tls.diags.append(info)
 return raw
runner.run_bounded=wrapped
kw=dict(source_root=root,node=node,python=python,identity=identity,manifest_sha=manifest_sha,tree=tree,timeout=120)
def atomic(path,data):
 if path.exists():
  assert path.read_bytes()==data;return
 with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.pending-',delete=False)as f:
  tmp=Path(f.name);f.write(data);f.flush();os.fsync(f.fileno())
 assert not path.exists();tmp.rename(path)
def job(h):
 retain=out/'checkpoints'/(h['id']+'.json')
 if retain.exists():
  q=runner.unique_json(retain.read_bytes());r=q['receipt'];outrow=q['diagnostic'];assert r['benchmarkTree']==tree and r['runtime']==identity and r['sourceDigestBefore']==h['stageDigest'] and r['command']==h['command'] and r['mode']==h['mode']
 else:
  tls.diags=[];tls.cmd=h['command'];subset=[D[f['fileId']]for f in h['files']];args=(ref,subset,h['command'],h['mode']);r=(runner.run_one(*args,runtime_root=root,**kw)if h['lane']=='ordinary'else scale['run_scaled'](*args,**kw))
  outrow=dict(id=h['id'],tree=tree,lane=h['lane'],mode=h['mode'],command=h['command'],fileIds=sorted(x['id']for x in subset),exit=r['exit'],failure=r['failure'],stageDigest=r['sourceDigestBefore'],historicalStageEqual=r['sourceDigestBefore']==r['sourceDigestAfter']==h['stageDigest'],diagnostic=tls.diags,files=[dict(id=f['fileId'],status=f['status'],reasons=f['reasons'],parserStatus=f['parserStatus'],coverage=f['coverage'],predictions=len(f['predictions']))for f in r['files']]);
  atomic(retain,runner.canonical({"receipt":r,"diagnostic":outrow})+b"\n")
 if a.capture:
  lane=h['lane'];n=h['checkpointOrdinal'];path=cap/lane/'checkpoints'/f'C{n:03}.json';atomic(path,runner.canonical(r)+b'\n');
  if h.get('diagnosticId'):
   outrow['id']=h['diagnosticId'];atomic(out/(outrow['id']+'.json'),runner.canonical(outrow)+b'\n')
  return (outrow,r,bool(h.get('diagnosticId')))
 atomic(out/(h['id']+'.json'),runner.canonical(outrow)+b'\n');return outrow
with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers)as pool:results=list(pool.map(job,H))
capture_ok=True
if a.capture:
 import parity_matching as matching
 for lane in ('ordinary','scale'):
  rr=[r for o,r,isdiag in results if o['lane']==lane];assert len(rr)==(111 if lane=='ordinary'else 74)
  if lane=='ordinary':runner.validate_receipts(ref,rr,tree=tree);report=matching.build_report(ref,rr)
  else:scale['validate_scaled'](rr,M,tree=tree,identity=identity);report=scale['summarize_scale'](ref,rr)
  atomic(cap/lane/'receipts.jsonl',b''.join(runner.canonical(r)+b'\n'for r in rr));atomic(cap/lane/'analysis.json',kit['canon'](report))
  capture_ok=capture_ok and all(r['failure']is None for r in rr)
  print(json.dumps({'lane':lane,'rows':len(rr),'exits':C.Counter(r['exit']for r in rr)}),flush=True)
 results=[o for o,r,isdiag in results if isdiag];assert len(results)==67
atomic(out/'diagnostics.jsonl',b''.join(runner.canonical(r)+b'\n'for r in results));assert kit['digest'](kit['collect'](root))==tree
ok=sum(r['failure']is None and r['historicalStageEqual'] for r in results);print(json.dumps({'commands':len(results),'acceptedAndStageEqual':ok,'exitCounts':C.Counter(r['exit']for r in results)},sort_keys=True));raise SystemExit(int(ok!=len(results)or not capture_ok))
