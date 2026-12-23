"""Native inert controls for settings AST admission and traversal caps."""
import argparse,ast,hashlib,json,pathlib,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=ROOT/'src/lib/python-settings-context.py'
p=argparse.ArgumentParser();p.add_argument('--approved-depth',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path);p.add_argument('--worker',type=pathlib.Path);a=p.parse_args()
if a.worker:WORKER=a.worker
def fi(path,source):return {'path':path,'source':source}
def run(id,files,check):
 q=subprocess.run([sys.executable,'-I','-B',str(WORKER),'--settings-context-v1','--redact'],input=json.dumps({'version':1,'files':files}),text=True,capture_output=True,timeout=40)
 j=json.loads(q.stdout);ok=check(j,q.returncode)
 return {'id':id,'state':'pass' if ok else 'fail','exit':q.returncode,'status':j['status'],'reasons':j['reasons'],'coverage':j['coverage'],'fileStates':[f['status'] for f in j['files']],'frameworkRoles':[f['role'] for f in j['frameworks']]}
small=fi('a.py','from flask import Flask\napp=Flask(__name__)\n')
large=''.join(f'v{i}=0\n' for i in range(5000))
medium=''.join(f'w{i}=1\n' for i in range(3200))
cost=''.join(f'def f{i}():pass\n' for i in range(750))
res=[]
if a.approved_depth:
 r=a.approved_depth;idx=json.load(open(r/'input/source-index.json'));files=[]
 for row in idx['rows']:
  if row['path'].endswith('.py'):
   b=(r/'corpus'/row['path']).read_bytes();assert hashlib.sha256(b).hexdigest()==row['sha256']
   files.append(fi(row['path'],b.decode()))
 res.append(run('FP06-B01',files,lambda j,rc:j['status'] in {'complete','partial'} and j['coverage']['admittedFiles']==6 and j['coverage']['parsedPythonFiles']==6 and 'ast-node-limit' not in j['reasons']))
res.append(run('FP06-B02',[small,fi('b.py',large)],lambda j,rc:j['status']=='partial' and j['coverage']['admittedFiles']==2 and j['coverage']['parsedPythonFiles']==1 and 'app-declaration' in [x['role'] for x in j['frameworks']] and 'ast-node-limit' in j['reasons']))
res.append(run('FP06-B03',[small,*[fi(f'b{i}.py',medium) for i in range(4)]],lambda j,rc:j['status']=='partial' and j['coverage']['admittedFiles']==5 and 1<j['coverage']['parsedPythonFiles']<5 and 'ast-aggregate-limit' in j['reasons'] and 'app-declaration' in [x['role'] for x in j['frameworks']]))
res.append(run('FP06-B04',[small,fi('b.py',cost)],lambda j,rc:j['status']=='partial' and j['coverage']['admittedFiles']==2 and j['coverage']['parsedPythonFiles']==2 and 'ast-traversal-file-limit' in j['reasons'] and 'app-declaration' in [x['role'] for x in j['frameworks']]))
res.append(run('FP06-B05',[small,*[fi(f'b{i}.py',cost) for i in range(4)]],lambda j,rc:j['status']=='partial' and j['coverage']['admittedFiles']==5 and j['coverage']['parsedPythonFiles']==5 and 'ast-traversal-aggregate-limit' in j['reasons'] and 'app-declaration' in [x['role'] for x in j['frameworks']]))
res.append(run('FP06-B06',[small,*[fi(f'b{i}.py',large) for i in range(4)]],lambda j,rc:j['status']=='partial' and j['coverage']['admittedFiles']==5 and j['coverage']['parsedPythonFiles']==1 and j['coverage'].get('visitedAstNodes')==64000 and 'ast-aggregate-limit' in j['reasons'] and 'ast-node-limit' in j['reasons'] and 'app-declaration' in [x['role'] for x in j['frameworks']]))
out={'version':1,'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'nativePython':sys.version.split()[0],'results':res,'pass':sum(x['state']=='pass' for x in res),'fail':sum(x['state']=='fail' for x in res)}
txt=json.dumps(out,sort_keys=True,indent=2)+'\n'
if a.out:a.out.write_text(txt)
else:print(txt,end='')
raise SystemExit(bool(out['fail']))
