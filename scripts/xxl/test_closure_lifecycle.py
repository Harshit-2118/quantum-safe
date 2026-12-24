"""One batched CLI source inventory plus typed Ajv and policy compare for declared KMS intervals."""
import argparse,hashlib,json,runpy,subprocess,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);p.add_argument('--without-option',action='store_true');a=p.parse_args();R=a.root.resolve()
CLI=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')]
B='import boto3\nk=boto3.client("kms")\n'
S={
 'rotation.py':B+'days=180\nk.enable_key_rotation(KeyId="alias/PRIVATE_SYNTHETIC",RotationPeriodInDays=days)\n',
 'deletion.py':B+'k.schedule_key_deletion(KeyId="alias/PRIVATE_SYNTHETIC",PendingWindowInDays=19)\n',
 'omitted.py':B+'k.enable_key_rotation(KeyId=alias)\n',
 'unknown.py':B+'k.schedule_key_deletion(KeyId=alias,PendingWindowInDays=runtime)\n',
 'bad_bool.py':B+'k.enable_key_rotation(KeyId=alias,RotationPeriodInDays=True)\n',
 'wrong_owner.py':'k=fake\nk.enable_key_rotation(KeyId=alias,RotationPeriodInDays=34)\n',
 'irrelevant.py':B+'k.disable_key_rotation(KeyId=alias)\n',
 'bad_slot.py':B+'k.schedule_key_deletion(KeyId=alias,RotationPeriodInDays=99)\n',
 'conditional.py':B+'if flag:\n    k.schedule_key_deletion(KeyId=alias,PendingWindowInDays=13)\n',
 'over_limit.py':B+'k.enable_key_rotation(KeyId=alias,RotationPeriodInDays=99999)\n',
 'shadowed.py':B+'k.enable_key_rotation=other\nk.enable_key_rotation(KeyId=alias,RotationPeriodInDays=365)\n',
}
rows=[]
def check(id,expect,actual,fn):
 ok=fn(actual);rows.append(dict(id=id,state='pass' if ok else 'fail',expected=expect,observed=json.dumps(actual,sort_keys=True,separators=(',',':'))[:500]))
with tempfile.TemporaryDirectory(prefix='qs-lifecycle-') as td:
 t=Path(td);root=t/'data';root.mkdir();man=t/'manifest.json'
 def get(stuff,where,extra):
  for k,v in stuff.items():(root/k).write_bytes(v.encode())
  man.write_text(json.dumps(dict(version=1,files=[dict(path=k,sha256=hashlib.sha256(v.encode()).hexdigest()) for k,v in stuff.items()])))
  q=subprocess.run(CLI+['scan','--manifest',str(man),'--data-root',str(root),'--output',str(where),*extra],capture_output=True,timeout=120)
  return (q.returncode,json.loads(where.read_bytes()) if where.is_file() else None)
 flag=[] if a.without_option else ['--lifecycle-details']
 rc,x=get(S,t/'with.json',['--local',*flag]);raw=json.dumps(x)
 def ops(x):return [r for r in (x or {}).get('components',[]) if r.get('kind')=='operation']
 def detail(n):return [o['detail'] for o in ops(x) if o['position']['ordinal']==list(S).index(n)+1 and (o['detail'] or {}).get('kind')=='key-lifecycle-request']
 def lit(v,days,req):return len(v)==1 and v[0]==dict(kind='key-lifecycle-request',request=req,state='literal',days=days,unit='days',effectiveState='not-observed')
 check('30-10','exact declared rotation interval in days, no active policy claim',detail('rotation.py'),lambda v:lit(v,180,'rotation-policy'))
 check('30-15','exact declared deletion request window in days, no effective retention claim',detail('deletion.py'),lambda v:lit(v,19,'delete-request'))
 check('KLC-03','omission is not a provider default',detail('omitted.py'),lambda v:len(v)==1 and v[0]['state']=='omitted' and 'days' not in v[0])
 check('KLC-04','unknown value does not imply any effective request interval',detail('unknown.py'),lambda v:len(v)==1 and v[0]['state']=='unknown' and 'days' not in v[0])
 check('KLC-05','boolean is not an integer interval',detail('bad_bool.py'),lambda v:len(v)==1 and v[0]['state']=='unknown' and 'days' not in v[0])
 check('KLC-06','lookalike method has no typed interval detail',detail('wrong_owner.py'),lambda v:not v)
 check('KLC-07','rotation disable has no fabricated interval',detail('irrelevant.py'),lambda v:not v)
 check('KLC-08','wrong API argument excluded from typed detail',detail('bad_slot.py'),lambda v:not v)
 check('KLC-09','conditional request preserves declared interval and conditional evidence',[(o['evidence'],o['detail']) for o in ops(x) if o['position']['ordinal']==9 and (o['detail'] or {}).get('kind')=='key-lifecycle-request'],lambda v:len(v)==1 and v[0][0]=='conditional-call' and lit([v[0][1]],13,'delete-request'))
 check('KLC-10','outside bounded literal interval withheld',detail('over_limit.py'),lambda v:len(v)==1 and v[0]['state']=='unknown' and 'days' not in v[0])
 check('KLC-11','mutated receiver authority is not a lifecycle fact',detail('shadowed.py'),lambda v:not v)
 check('KLC-12','no raw key alias or source name exported',('PRIVATE_SYNTHETIC' in raw,'rotation.py' in raw),(lambda v:v==(False,False)))
 # Verify both readers and restricted CBOM actual CLI output, with flags preserving defaults.
 rc,z=get({'a.py':S['rotation.py']},t/'default.json',['--local'])
 check('KLC-13','default output has no opt-in life detail',len([r for r in ops(z) if (r['detail'] or {}).get('kind')=='key-lifecycle-request']),lambda v:v==0)
 rc2,b=get({'a.py':S['rotation.py']},t/'before.json',['--local',*flag])
 rc3,c=get({'a.py':S['rotation.py'].replace('180','181')},t/'after.json',['--local',*flag])
 q=subprocess.run(CLI+['compare',str(t/'before.json'),str(t/'after.json'),'--output',str(t/'compare.json')],capture_output=True,timeout=60)
 d=json.loads((t/'compare.json').read_bytes()) if (t/'compare.json').is_file() else {}
 check('KLC-14','same-count distinct request interval changes visible in compare',[(v.get('detail'),v['before'],v['after']) for v in d.get('changes',[]) if (v.get('detail') or {}).get('kind')=='key-lifecycle-request'],lambda v:len(v)==2 and {i[0]['days'] for i in v}=={180,181} and {(i[1],i[2]) for i in v}=={(1,0),(0,1)})
 q=subprocess.run(CLI+['export',str(t/'before.json'),'--output',str(t/'export.json')],capture_output=True,timeout=60)
 ex=json.loads((t/'export.json').read_bytes()) if (t/'export.json').is_file() else {}
 check('KLC-15','restricted CBOM retains bounded numeric request and removes all sites',[(v['detail'],v['position']) for v in ops(ex.get('inventory')) if (v['detail'] or {}).get('kind')=='key-lifecycle-request'],lambda v:len(v)==1 and v[0][1] is None and lit([v[0][0]],180,'rotation-policy'))
 if b:
  import copy
  cases=[b]
  bad=copy.deepcopy(b)
  next((r for r in ops(bad) if (r['detail'] or {}).get('kind')=='key-lifecycle-request'),{}).update(detail=dict(kind='key-lifecycle-request',request='rotation-policy',state='unknown',days=180,unit='days',effectiveState='not-observed'))
  cases.append(bad)
  bad=copy.deepcopy(b)
  next((r for r in ops(bad) if (r['detail'] or {}).get('kind')=='key-lifecycle-request'),{}).update(detail=dict(kind='key-lifecycle-request',request='rotation-policy',state='literal',days=180,unit='days',effectiveState='active'))
  cases.append(bad)
  p=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(Path(__file__).with_name('test_closure_crypto_graph.mjs')),str(R)],input=json.dumps(cases),text=True,capture_output=True,timeout=30)
  check('KLC-16','typed Ajv actual reader accepts v1 and rejects unknown-state days and forged active state',json.loads(p.stdout) if p.returncode==0 else None,lambda v:v==[True,False,False])
print(json.dumps(dict(rows=rows,counts=dict(pass_=sum(r['state']=='pass' for r in rows),fail=sum(r['state']=='fail' for r in rows)))))
sys.exit(any(r['state']=='fail' for r in rows))
