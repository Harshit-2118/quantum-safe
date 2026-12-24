"""Actual manifest/scan/export/review privacy boundaries with injected inert canaries."""
import argparse,collections,copy,hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);root=p.parse_args().root.resolve();cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')];rows=[]
F='QS_FAKE_FILENAME_69';S='QS_FAKE_SOURCE_69';E='QS_FAKE_ENV_NAME_69';V='QS_FAKE_ENV_VALUE_69';K='QS_FAKE_KMS_IDENTIFIER_69'
markers=[x.encode() for x in (F,S,E,V,K)]
def test(id,want,fn):
 try:got=fn()
 except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):got='rejected'
 rows.append({'id':id,'expected':want,'observed':got,'state':'pass' if got==want else 'fail'})
with tempfile.TemporaryDirectory(prefix='qs-closure-privacy-') as temp:
 t=P(temp);s=t/'src';s.mkdir();m=t/'manifest.json';seq=0;markers.append(str(t).encode())
 def clean(raw):return all(x not in raw for x in markers) and b'Traceback' not in raw
 def call(args,env=None,out=None):
  global seq
  seq+=1;out=out or t/('out-'+str(seq)+'.json');proc=subprocess.run(cli+args+['--output',str(out)],cwd=root,capture_output=True,timeout=80,env=env)
  raw=out.read_bytes() if out.exists() else b'';safe=clean(proc.stdout+proc.stderr+raw)
  x=json.loads(raw) if raw else None
  return proc.returncode,x,safe,out
 def source(files):
  entries=[]
  for name,raw in files.items():
   (s/name).write_text(raw);entries.append({'path':name,'sha256':hashlib.sha256((s/name).read_bytes()).hexdigest()})
  m.write_text(json.dumps({'version':1,'files':entries}));return entries
 def scan(local=True,env=None):
  return call(['scan','--manifest',str(m),'--data-root',str(s),'--cbom']+(['--local'] if local else []),env)
 def save(x):
  global seq
  seq+=1;p=t/('input-'+str(seq)+'.json');p.write_text(json.dumps(x));return p
 def validate(x):return call(['validate',str(save(x))])
 def reject(result):return result[0]==1 and result[1] is None and result[2]
 def ops(x):return [v for v in x['inventory']['components'] if v['kind']=='operation']
 def private(x):return all(v.get('position') is None for v in x['inventory']['components']) and x['inventory']['sourceIdentity'] is None
 py='import hashlib,os,boto3\n'+f'hashlib.sha256({S!r}.encode())\nkms=boto3.client("kms")\nkms.describe_key(KeyId={K!r})\nvalue=os.environ.get({E!r})\nhashlib.sha256(value.encode())\n'
 # Explicit minimal synthetic child env. No capture of ambient variables.
 entries=source({F+'.py':py});tool_path=os.pathsep.join(sorted({str(P(sys.executable).parent),str(P(shutil.which('node') or sys.executable).parent)}));runtime={'PATH':tool_path}
 # Windows subprocesses need SystemRoot for native runtime initialization.
 if os.name=='nt':runtime['SystemRoot']=os.environ['SystemRoot']
 env={**runtime,E:V}
 rc,x,safe,local=scan(env=env);rc2,y,safe2,restricted=scan(False,env=env)
 test('69-01',True,lambda:rc in (0,2) and safe and x is not None and any(v['family']=='SHA-256' for v in ops(x)))
 def bad_manifest_path():
  m.write_text(json.dumps({'version':1,'files':[entries[0]|{'path':str(s/(F+'.py'))}]}))
  try:return reject(scan())
  finally:m.write_text(json.dumps({'version':1,'files':entries}))
 test('69-02',True,bad_manifest_path)
 # Interrupted output path conflict must not overwrite prior bytes.
 def existing_destination():
  prev=restricted.read_bytes();q=call(['export',str(local)],out=restricted)
  return q[0]==1 and restricted.read_bytes()==prev and clean(prev)
 test('69-03',True,existing_destination)
 test('69-04',True,lambda:rc2 in (0,2) and safe2 and private(y) and len(ops(y))>0)
 def forge(key,value):
  a=copy.deepcopy(x);a['inventory']['components'][0][key]=value;return reject(validate(a))
 test('69-05',True,lambda:forge('source',S))
 def failed_parse():
  source({'bad.py':f'bad = {S!r} +\n'});a,b,c,d=scan(False);return a==2 and b is not None and b['inventory']['status']=='partial' and c
 test('69-06',True,failed_parse)
 test('69-07',True,lambda:safe and safe2 and any(v['family']=='SHA-256' for v in ops(x)))
 test('69-08',True,lambda:forge('environmentValue',V))
 def absent_host_value():
  source({'env.py':f'import os,hashlib\nhashlib.sha256(os.environ.get({E!r}).encode())\n'});absent=runtime.copy();a,b,c,d=scan(False,absent)
  return a in (0,2) and c and b is not None and any(v['family']=='SHA-256' for v in ops(b))
 test('69-09',True,absent_host_value)
 test('69-10',True,lambda:safe and any(v['provider']=='python-boto3-kms' and v['operation']=='key-read' for v in ops(x)) and not any(v['provider']=='python-boto3-kms' and v['operation'] in ('key-handle','sign','verify','encrypt','decrypt') for v in ops(x)))
 test('69-11',True,lambda:forge('kmsIdentifier',K))
 def unknown_key():
  source({'dynamic.py':f'import boto3\nk=boto3.client("kms")\nk.describe_key(KeyId=unknown({K!r}))\n'})
  a,b,c,d=scan(False);return a in (0,2) and c and b is not None and any(v['provider']=='python-boto3-kms' for v in ops(b))
 test('69-12',True,unknown_key)
 def bad_unicode():
  source({'bad.py':'ok=1'});raw=(s/'bad.py').read_bytes()+b'\xff'+S.encode();(s/'bad.py').write_bytes(raw);m.write_text(json.dumps({'version':1,'files':[{'path':'bad.py','sha256':hashlib.sha256(raw).hexdigest()}]}));return reject(scan())
 test('69-13',True,bad_unicode)
 def malformed_report():
  a=t/'malformed.json';a.write_text('{"version":1,"version":2,"'+S+'":0}');return reject(call(['validate',str(a)]))
 test('69-14',True,malformed_report)
 def missing():
  source({F+'.py':py});(s/(F+'.py')).unlink();a,b,c,d=scan();return a==1 and b is None and c
 test('69-15',True,missing)
 # Explicit review report/privacy error surfaces use a closed schema.
 report=save(x);records=t/'bad-record.json';records.write_text(json.dumps([{'comment':S}]))
 test('69-review-reject',True,lambda:reject(call(['review-check',str(report),'--records',str(records),'--today','2027-01-01'])))
counts=dict(collections.Counter(v['state'] for v in rows));print(json.dumps({'rows':rows,'counts':counts},sort_keys=True));sys.exit(bool(counts.get('fail')))
