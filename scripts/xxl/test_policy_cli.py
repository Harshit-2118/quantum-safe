"""Independent actual policy CLI transport; synthetic fixtures only."""
import argparse,copy,json,pathlib,runpy,subprocess,sys,tempfile,hashlib,os
P=pathlib.Path;R=P(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--root',type=P,default=R);p.add_argument('--fixtures',type=P,required=True);a=p.parse_args()
root=a.root.resolve();model=runpy.run_path(str(root/'scripts/xxl/inventory_model.py'));policy=runpy.run_path(str(root/'scripts/xxl/policy_evidence.py'))
data=json.loads(a.fixtures.read_text());rows=[]
with tempfile.TemporaryDirectory(prefix='qs-policy-cli-') as td:
 out=P(td)
 def run(id,inventory,declarations,local=False):
  f=out/(id+'-i.json');g=out/(id+'-d.json');h=out/(id+'-o.json')
  f.write_text(json.dumps(inventory));g.write_text(declarations if type(declarations)is str else json.dumps(declarations))
  q=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/advanced-policy.py'),'--inventory',str(f),'--declarations',str(g),'--output',str(h),*(['--local']if local else [])],cwd=root,capture_output=True,timeout=20)
  result=json.loads(h.read_bytes())if h.exists() else None
  safe=b'Traceback'not in q.stderr and str(out).encode()not in q.stderr and str(root).encode()not in q.stderr and (not h.exists()or b'PRIVATE_FAKE'not in h.read_bytes())
  return q.returncode,result,safe
 def check(id,cond):rows.append({'id':id,'state':'pass'if cond else 'fail'})
 rc,o,s=run('local',data['inventory'],data['declarations'],True);check('POLCLI-LOCAL',rc==0 and s and o==data['local'])
 rc,o,s=run('restricted',data['inventory'],data['declarations']);check('POLCLI-RESTRICTED',rc==0 and s and o==data['restricted'])
 d=copy.deepcopy(data['declarations']);d['inventoryDigest']='0'*64;rc,o,s=run('stale',data['inventory'],d);check('POLCLI-STALE',rc==1 and o is None and s)
 rc,o,s=run('duplicate',data['inventory'],'{"version":1,"version":2}');check('POLCLI-DUPLICATE',rc==1 and o is None and s)
 rc,o,s=run('cbom',model['cbom'](data['inventory']),data['declarations']);check('POLCLI-CBOM',rc==0 and s and o==data['restricted'])
 i=copy.deepcopy(data['inventory']);i['coverage'][0].update(status='partial',reason='partial-source');i['status']='partial';d=copy.deepcopy(data['declarations']);d['inventoryDigest']=policy['sha'](i);rc,o,s=run('partial',i,d);check('POLCLI-PARTIAL',rc==2 and s and o and o['coverage']=='partial'and all(r['reason']=='incomplete-coverage'for r in o['advice']))
 # Explicit input path hardening, all paths inside this inert temp fixture.
 source=out/'explicit.json';source.write_text(json.dumps(data['inventory']))
 declaration=out/'explicit-declarations.json';declaration.write_text(json.dumps(data['declarations']))
 def custom(id,source,declaration,dest=None):
  h=dest or out/(id+'-out.json')
  q=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/advanced-policy.py'),'--inventory',str(source),'--declarations',str(declaration),'--output',str(h)],cwd=root,capture_output=True,timeout=5)
  return q.returncode==1 and not h.exists() and b'Traceback'not in q.stderr and str(out).encode()not in q.stderr
 if os.name!='nt':
  leaf=out/'linked.json';leaf.symlink_to(source);check('POLCLI-NOFOLLOW-LEAF',custom('leaf',leaf,declaration))
  private=out/'synthetic-real-dir';private.mkdir();orig=private/'input.json';orig.write_text(json.dumps(data['inventory']));alias=out/'synthetic-ancestor-alias';alias.symlink_to(private,target_is_directory=True);check('POLCLI-NOFOLLOW-ANCESTOR',custom('ancestor',alias/'input.json',declaration))
  fifo=out/'synthetic-fifo.json';os.mkfifo(fifo);check('POLCLI-NONREGULAR-FIFO',custom('fifo',fifo,declaration))
 # Reserved name here is only a synthetic test token under caller-created temp,
 # not any real reserved input or path.
 reserved=out/'reserved';reserved.mkdir();r=reserved/'input.json';r.write_text(json.dumps(data['inventory']))
 check('POLCLI-RESERVED-INPUT',custom('reserved-in',r,declaration))
 check('POLCLI-RESERVED-OUTPUT',custom('reserved-out',source,declaration,reserved/'out.json'))
 check('POLCLI-NONABSOLUTE-INPUT',custom('relative',pathlib.Path(os.path.relpath(source,root)),declaration))
 print(json.dumps({'version':1,'results':rows,'counts':{'pass':sum(r['state']=='pass'for r in rows),'fail':sum(r['state']=='fail'for r in rows)},'cliSha256':hashlib.sha256((root/'scripts/advanced-policy.py').read_bytes()).hexdigest()},sort_keys=True))
raise SystemExit(any(r['state']!='pass'for r in rows))
