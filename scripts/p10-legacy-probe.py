"""Targeted original CLI diagnostic: redact report details before return.
Not a scoring endpoint; never executes admitted source.
"""
import argparse,collections,json,re,runpy,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser()
for k in ('scanner','reference','outer'):p.add_argument(k,type=Path)
p.add_argument('--lane',choices=('ordinary','scale'),required=True)
p.add_argument('--mode',choices=('isolated','project'),required=True)
p.add_argument('--command',choices=('default-scan','default-python-syntax','source-inventory'),required=True)
p.add_argument('--group',required=True)
a=p.parse_args();root,h,outer=[getattr(a,k).resolve()for k in ('scanner','reference','outer')]
kit=runpy.run_path(str(outer/'tools/accuracy.py'));kit['verify']()
tree=kit['digest'](kit['collect'](root))
sys.path.insert(0,str(root/'scripts'))
import parity_runner as runner,parity_provenance as provenance
scale=runpy.run_path(str(root/'scripts/scale-real-replay.py'))
manifest=provenance.validate_manifest(h);subset=[r for r in manifest if r['id'if a.mode=='isolated'else'repo']==a.group];assert subset
manifest_sha=runner.sha(runner.canonical(manifest))
with tempfile.TemporaryDirectory(prefix='p10-probe-runtime-')as t:node,python,identity=runner.local_tools(root,root,Path(t))
pinned=runner.kit_identity(h,root);assert all(identity[k]==pinned[k]for k in ('typescript','ajv'));identity.update(pinned)
raw_runner=runner.run_bounded
def safe_code(v):return v if isinstance(v,str)and re.fullmatch(r'[a-z][a-z0-9-]{0,79}',v) else 'other-withheld'
def issue_counts(issues):return dict(collections.Counter(safe_code(x.get('reason'))for x in issues if isinstance(x,dict)))
diagnostics=[]
def wrapped(*args,**kw):
 raw=raw_runner(*args,**kw)
 if raw.get('exit') in (0,2)and a.command!='source-inventory':
  d=runner.unique_json(raw['stdout']);syn=d.get('syntaxAnalysis')or{};limitations=d.get('limitations')or[]
  info={'summaryIncomplete':d.get('summary',{}).get('incomplete'),'syntaxStatus':dict(collections.Counter(safe_code(z.get('status'))for z in syn.get('files',[]))),
   'coverageFlags':{'errors':len((d.get('coverage')or{}).get('errors',[])),'longLines':len((d.get('coverage')or{}).get('longLines',[]))},
   'projectIssues':{},'skippedCalls':{},'pythonProject':{},'limitations':[]}
  for s in syn.get('files',[]):
   flow=s.get('flow')or{}
   for k,v in (flow.get('skippedCalls')or{}).items():
    if type(v)is int and v>0:code=safe_code(k);info['skippedCalls'][code]=info['skippedCalls'].get(code,0)+v
   proj=flow.get('project')or{}
   for k,v in issue_counts(proj.get('issues',[])).items():info['projectIssues'][k]=info['projectIssues'].get(k,0)+v
  project=syn.get('pythonProject')or{}
  info['pythonProject']={'status':safe_code(project.get('status')),'limitReached':project.get('limitReached')is True,'issueCounts':issue_counts(project.get('issues')or[])}
  dep=(d.get('python')or{}).get('dependencies')or{}
  info['dependencyIssues']=issue_counts(dep.get('issues')or[])if isinstance(dep,dict)else {}
  for value,code in [('Scalability scope incomplete','scale-scope-incomplete'),('Scalability result cap reached','scale-result-cap'),('Project lexical inventory reached','lexical-cap'),('Source privacy applies','privacy-withheld'),('JS/TS AES coverage is incomplete','js-aes-incomplete'),('Semantic syntax unavailable','semantic-syntax-unavailable'),('Python control-flow coverage is incomplete','python-flow-incomplete')]:
   if any(isinstance(x,str)and x.startswith(value)for x in limitations):info['limitations'].append(code)
  tls=(d.get('sourceTls')or{}).get('coverage')or{}
  info['tlsModes']=dict(collections.Counter(safe_code(x.get('mode'))for x in tls.values()if isinstance(x,dict)))
  diagnostics.append(info)
 return raw
runner.run_bounded=wrapped
kw=dict(source_root=root,node=node,python=python,identity=identity,manifest_sha=manifest_sha,tree=tree,timeout=120)
r=runner.run_one(h,subset,a.command,a.mode,runtime_root=root,**kw)if a.lane=='ordinary'else scale['run_scaled'](h,subset,a.command,a.mode,**kw)
print(json.dumps({'tree':tree,'lane':a.lane,'mode':a.mode,'command':a.command,'groupSha256':runner.sha(a.group.encode()),'fileIds':[x['id']for x in subset],'exit':r['exit'],'failure':r['failure'],'files':[{'id':f['fileId'],'status':f['status'],'reasons':f['reasons'],'parserStatus':f['parserStatus'],'coverage':f['coverage'],'predictions':len(f['predictions'])}for f in r['files']], 'diagnostic':diagnostics},sort_keys=True))
raise SystemExit(int(r['failure']is not None))
