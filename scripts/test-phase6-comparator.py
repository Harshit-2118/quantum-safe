"""Actual CLI fixtures + distinct evidence-integrity mutations. No target executes."""
import argparse,base64,copy,hashlib,json,os,platform,runpy,subprocess,sys,tempfile,threading
from pathlib import Path
R=Path(__file__).resolve().parents[1]
M=runpy.run_path(str(R/'scripts/phase6-report-diff.py'))
sha=M['sha'];canon=M['canon'];capture=M['capture'];compare=M['compare']
SOURCE='import {createHash as hash} from "node:crypto";\nhash("md5");\nhash("sha1");\n'
def run(root,target):
 e=dict(os.environ,QS_PHASE1_RUNTIME=str(root),QS_PHASE1_SOURCE_ROOT=str(root),GOPROXY='off',NEXT_TELEMETRY_DISABLED='1',LC_ALL='C.UTF-8',TZ='UTC')
 command=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(target),'--format','json']
 stdout=bytearray();stderr=bytearray();overflow=[]
 with subprocess.Popen(command,cwd=root,env=e,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
  def drain(stream,data,cap):
   while True:
    chunk=stream.read(65536)
    if not chunk:return
    if len(data)+len(chunk)>cap:
     overflow.append(True);p.kill();return
    data.extend(chunk)
  ts=[threading.Thread(target=drain,args=(p.stdout,stdout,16*1024**2),daemon=True),threading.Thread(target=drain,args=(p.stderr,stderr,64*1024),daemon=True)]
  for t in ts:t.start()
  try:p.wait(timeout=120)
  except subprocess.TimeoutExpired:p.kill();p.wait(timeout=10);raise RuntimeError('actual CLI timeout')
  for t in ts:t.join(timeout=10)
  if overflow or any(t.is_alive() for t in ts) or p.returncode not in (0,2) or not stdout or stderr:raise RuntimeError(f'actual CLI unavailable exit {p.returncode}, stderr digest '+sha(stderr))
 return bytes(stdout),p.returncode
def main():
 p=argparse.ArgumentParser();p.add_argument('--baseline',type=Path,required=True);p.add_argument('--repeat',type=Path,required=True);p.add_argument('--candidate',type=Path,default=R);p.add_argument('--baseline-tree',required=True);p.add_argument('--candidate-tree',required=True);p.add_argument('--only');p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 roots=[x.resolve() for x in (a.baseline,a.repeat,a.candidate)]
 schema=roots[0]/'schemas'
 rows=[]
 def check(id,expected,fn):
  if a.only and id not in a.only.split(','):return
  try:
   result=fn();ok=result['exit']==expected
  except (ValueError,RuntimeError,KeyError,TypeError) as e:result={'exit':2 if isinstance(e,ValueError) else 3,'reason':str(e)[:120]};ok=result['exit']==expected
  rows.append(dict(id=id,state='pass' if ok else 'fail',expectedExit=expected,observed=result))
 with tempfile.TemporaryDirectory(prefix='phase6-compare-') as temp:
  target=Path(temp)/'fixture';target.mkdir();(target/'entry.js').write_text(SOURCE)
  raw=[]
  for root in roots:raw.append(run(root,target))
  identity=lambda t:dict(tree=t,fixture=sha(SOURCE.encode()),root=sha(str(target).encode()),runtime=sha(canon([platform.python_version(),subprocess.check_output(['node','--version'],text=True).strip(),'typescript-5.9.3',sha((roots[0]/'scripts/test-phase1-writer-loader.mjs').read_bytes())])),command=sha(canon(['cli','--format','json','ordinary'])),mode='isolated-in-one-project',schema='ordinary')
  ia=identity(a.baseline_tree);ic=identity(a.candidate_tree)
  x,y,z=[capture(i,b,e,schema) for i,(b,e) in zip((ia,ia,ic),raw)]
  base=json.loads(raw[0][0]);assert len(base['inventory'])>=2 and len(base['inventory'][0]['locations'])>=1 and base['summary']['totalFindings']>=2
  def mutate(f,exit=None):
   obj=copy.deepcopy(base);f(obj)
   return capture(ic,canon(obj),raw[0][1] if exit is None else exit,schema)
  def trial(f,exit=None):return compare(x,mutate(f,exit),ia,ic,schema)
  def loc(obj):return obj['inventory'][0]['locations'][0]
  def invalid_field(f):
   obj=copy.deepcopy(base);f(obj)
   try:capture(ic,canon(obj),raw[0][1],schema)
   except ValueError as e:return {'exit':2,'state':'invalid','reason':str(e)}
   return {'exit':0,'state':'unexpected-valid'}
  check('baseline-repeat',0,lambda:compare(x,y,ia,ia,schema))
  check('candidate-preservation',0,lambda:compare(x,z,ia,ic,schema))
  check('32-01',1,lambda:trial(lambda o:o['inventory'].pop()))
  check('32-02',0,lambda:trial(lambda o:o.update(generatedAt='2026-01-01T00:00:00.000Z')))
  check('32-03',1,lambda:trial(lambda o:o['inventory'].append(copy.deepcopy(o['inventory'][0]))))
  check('32-04',1,lambda:trial(lambda o:o['inventory'].reverse()))
  check('32-05',1,lambda:trial(lambda o:loc(o).update(id='qs1-'+'a'*64)))
  check('32-06',1,lambda:trial(lambda o:loc(o).update(evidenceHash='b'*64)))
  check('32-07',1,lambda:trial(lambda o:loc(o)['dataFlow'].update(resolvedCallee='crypto.createHash')))
  check('32-08',2,lambda:invalid_field(lambda o:loc(o)['dataFlow'].update(resolvedCallee=7)))
  check('32-09',1,lambda:trial(lambda o:o['inventory'][0].update(algorithm='SHA-512')))
  check('32-10',2,lambda:invalid_field(lambda o:o['inventory'][0].update(algorithm=None)))
  check('32-11',1,lambda:trial(lambda o:o['inventory'][0].update(confidence='Unsupported altered certainty')))
  check('32-12',2,lambda:invalid_field(lambda o:o['inventory'][0].pop('confidence')))
  def scope_promotion():
   obj=copy.deepcopy(base);loc(obj)['evidenceScope']='metadata-only'
   first=capture(ia,canon(obj),raw[0][1],schema)
   return compare(first,z,ia,ic,schema)
  check('32-13',1,scope_promotion)
  check('32-14',2,lambda:invalid_field(lambda o:loc(o).update(evidenceScope='runtime-proven')))
  check('32-15',1,lambda:trial(lambda o:loc(o).update(column=loc(o)['column']+1)))
  check('32-16',2,lambda:invalid_field(lambda o:loc(o).update(line=-1)))
  check('32-17',1,lambda:trial(lambda o:o['inventory'][0].update(recommendedChange='Altered recommendation text')))
  check('32-18',2,lambda:invalid_field(lambda o:o['inventory'][0].update(recommendedChange=False)))
  check('32-19',1,lambda:trial(lambda o:None,2 if raw[0][1]==0 else 0))
  check('32-20',3,lambda:trial(lambda o:None,1))
  check('32-21',2,lambda:compare(x,{**z,'identity':{**ic,'tree':'0'*64}},ia,ic,schema))
  check('32-22',2,lambda:compare(x,z,ia,{**ic,'fixture':'0'*64},schema))
  duplicate=raw[0][0].rstrip()[:-1]+b',"schemaVersion":"1.13"}'
  check('32-23',2,lambda:capture(ic,duplicate,0,schema))
  check('32-24',2,lambda:compare(x,{**z,'rawSha256':'0'*64},ia,ic,schema))
  # Extra malformed base cannot be mistaken for matching failure.
  check('invalid-both',2,lambda:compare({}, {},ia,ic,schema))
  check('invalid-other-unavailable',2,lambda:compare({**x,'exit':1}, {},ia,ic,schema))
  check('raw-forged',2,lambda:compare(x,{**z,'semanticSha256':'0'*64},ia,ic,schema))
  check('unknown-field',2,lambda:invalid_field(lambda o:o.update(unexpectedEvidence=True)))
  info=dict(fixtureSha256=sha(SOURCE.encode()),baselineTree=ia['tree'],candidateTree=ic['tree'],rawReportDigests=[v['rawSha256'] for v in (x,y,z)],semanticDigests=[v['semanticSha256'] for v in (x,y,z)],exits=[v['exit'] for v in (x,y,z)])
 a.output.write_bytes(b''.join(canon(dict(**r,**info))+b'\n' for r in rows))
 print(json.dumps(dict(cases=len(rows),passCount=sum(r['state']=='pass' for r in rows),fails=[r['id'] for r in rows if r['state']!='pass'])))
 return int(any(r['state']!='pass' for r in rows))
if __name__=='__main__':raise SystemExit(main())
