"""Independent synthetic audit against the matching reference; not real accuracy."""
import hashlib,json,pathlib,runpy
from pathlib import Path
M=runpy.run_path(str(Path(__file__).parent/'metric_controls.py'));E,P,C,macro=(M[k] for k in ('E','P','compare','macro'))
out=[]
def check(id,fn):
 try:ok,actual=fn();out.append({'id':id,'state':'pass' if ok else 'fail','actual':actual})
 except Exception as e:out.append({'id':id,'state':'fail','actual':type(e).__name__})
def duplicate_label():
 try:C([E('A',1),E('B',1)],[P('X',1)]);return False,'contradictory duplicate core silently scored'
 except ValueError:return True,'duplicate exact-core labels rejected as ambiguous input; preserve source adjudication'
def overlap_scope():
 x=C([E('A',1),E('B',1,state='unsupported',family='AES-SIV',role='encryption')],[P('X',1),P('Y',1,family='AES-SIV',role='encryption')])
 return x['exact']['tp']==1 and x['exact']['fp']==0 and x['coverage']['compatibleOutsideScopeIds']==['Y'],{'exact':x['exact'],'outside':x['coverage']['compatibleOutsideScopeIds']}
def availability():
 try:C([E('A',1),E('B',2,available=False)],[]);return False,'same-file parser status contradiction silently scored'
 except ValueError:return True,'same-file availability contradiction rejected'
def lineage():
 try:macro([E('A',1,project='one')],[P('X',1,project='two')]);return False,'same source assigned two projects in macro'
 except ValueError:return True,'cross-project source identity conflict rejected'
check('MET-A01',duplicate_label);check('MET-A02',overlap_scope);check('MET-A03',availability);check('MET-A04',lineage)
j={'version':1,'mode':'synthetic-metrics-adversarial','workerSha256':hashlib.sha256((Path(__file__).parent/'metric_controls.py').read_bytes()).hexdigest(),'pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out),'results':out}
print(json.dumps(j,sort_keys=True,indent=2));raise SystemExit(bool(j['fail']))
