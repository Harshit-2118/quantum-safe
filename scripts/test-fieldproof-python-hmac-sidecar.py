"""Native opt-in sidecar controls. Data is inert; no provider imported or executed."""
import hashlib,json,pathlib,subprocess,sys,tempfile
root=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[1]
cases=[
 ("P-SIDE-POS",'import hmac as m,hashlib as h\nm.new(key,b"PRIVATE_HMAC_CANARY",digestmod=h.sha256)\n',[("HMAC-SHA256","mac")]),
 ("P-SIDE-NEG",'import hmac as m\nm=other\nm.new(key,data,digestmod="sha256")\n',[]),
 ("P-SIDE-UNKNOWN",'import hmac as m\nm.new(key,data,digestmod=unknown)\n',[]),
 ("P-SIDE-REFERENCE",'from hashlib import sha256\nimport hmac\nf=hmac.new\n',[]),
]
rows=[]
with tempfile.TemporaryDirectory() as tmp:
 p=pathlib.Path(tmp);tree=p/'tree';tree.mkdir()
 for i,(case,src,expected) in enumerate(cases):
  source=tree/'private-file.py';source.write_text(src)
  digest=hashlib.sha256(source.read_bytes()).hexdigest();manifest=p/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':source.name,'sha256':digest}]}))
  for restricted in (False,True) if i==0 else (False,):
   output=p/(case+str(restricted)+'.json')
   command=[sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(manifest),'--data-root',str(tree),'--output',str(output),'--enable-python-source','--python',sys.executable]+(['--redact'] if restricted else [])
   q=subprocess.run(command,capture_output=True,timeout=60);raw=output.read_bytes();j=json.loads(raw)
   if restricted:
    actual=sorted((v['family'],v['role']) for v in j.get('distribution',[]));ok=q.returncode==0 and j['readiness'] is None and j.get('observations')==len(expected) and actual==expected and all(x.encode() not in raw for x in [digest,source.name,'PRIVATE_HMAC_CANARY','"line"','"column"',str(tree)]) and all('observations' not in f for f in j['files'])
   else:
    actual=sorted((v['family'],v['role']) for f in j.get('files',[]) for v in f['observations']);ok=q.returncode==0 and actual==expected and j.get('readiness') is None
   rows.append(dict(id='FP03-'+case+('-redacted' if restricted else ''),status='pass' if ok else 'fail',expected=expected,actual=actual,exit=q.returncode,reportStatus=j['status']))
print(json.dumps(dict(rows=rows,counts={s:sum(x['status']==s for x in rows) for s in ['pass','fail']}),sort_keys=True))
raise SystemExit(any(x['status']=='fail' for x in rows))
