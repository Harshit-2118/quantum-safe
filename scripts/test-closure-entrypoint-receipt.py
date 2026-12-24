"""Independent tamper controls for the new versioned receipt validation."""
import copy,json,pathlib,runpy,sys,subprocess
R=pathlib.Path(__file__).resolve().parents[1];v=runpy.run_path(str(R/'scripts/closure-receipts.py'))['validate']
p=subprocess.run([sys.executable,'-I','-S','-B',str(R/'scripts/test-closure-entrypoint-v2.py')],capture_output=True,text=True,timeout=60)
base=json.loads(p.stdout);rows=[]
def add(id,fn,expect):
 try:fn();observed='accepted'
 except (ValueError,KeyError,TypeError):observed='rejected'
 rows.append({'id':id,'state':'pass' if observed==expect else 'fail','expected':expect,'observed':observed})
add('entrypoint-v2-genuine',lambda:v('entrypoint-v2',p.stdout,p.returncode),'accepted')
for id,k,z in [('stale','currentSha256','0'*64),('wrong-prior','priorSha256','0'*64),('dropped','scanned',129),('false-cross','falseCrossBound',1),('false-clean','scanExit',0),('wrong-project','projectStatus','parsed'),('help-failed','optInHelpExit',1)]:
 x=copy.deepcopy(base);x['results'][0][k]=z
 add('entrypoint-v2-'+id,lambda x=x:v('entrypoint-v2',json.dumps(x),0),'rejected')
add('entrypoint-v2-duplicate',lambda:v('entrypoint-v2',json.dumps({'results':base['results']*2}),0),'rejected')
add('entrypoint-v2-false-exit',lambda:v('entrypoint-v2',p.stdout,1),'rejected')
print(json.dumps({'version':1,'results':rows,'counts':{'pass':sum(x['state']=='pass' for x in rows),'fail':sum(x['state']=='fail' for x in rows)}}))
sys.exit(int(any(x['state']=='fail' for x in rows)))
