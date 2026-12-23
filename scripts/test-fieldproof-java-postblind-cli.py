"""Actual opt-in depth CLI + installed Ajv proof of new Java vocabulary and uncertainty."""
import hashlib,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[1];S=R/'scripts/depth-inventory.py';schema=R/'schemas/depth-inventory-1.0.schema.json'
source='import java.security.MessageDigest; import javax.crypto.Cipher; class Q{void f(int mode)throws Exception{MessageDigest.getInstance("SHA-224");Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(mode,key);}} // QS_POSTBLIND_PRIVATE_CANARY'
out=[]
with tempfile.TemporaryDirectory(prefix='qs-java-postblind-cli-') as td:
 t=pathlib.Path(td);d=t/'input';d.mkdir();raw=source.encode();(d/'Case.java').write_bytes(raw);dg=hashlib.sha256(raw).hexdigest()
 m=t/'manifest.json';m.write_text(json.dumps({'version':1,'files':[{'path':'Case.java','sha256':dg}]}))
 for redact in (False,True):
  o=t/('restricted.json' if redact else 'local.json');q=subprocess.run([sys.executable,'-I','-B',str(S),'--manifest',str(m),'--data-root',str(d),'--output',str(o),'--enable-java-source',*(['--redact'] if redact else [])],text=True,capture_output=True,timeout=60)
  j=json.loads(o.read_bytes());text=o.read_text()
  validation=subprocess.run(['node','-e','const fs=require("fs"),Ajv=require("ajv");const ajv=new Ajv({allErrors:true});const ok=ajv.validate(JSON.parse(fs.readFileSync(process.argv[1])),JSON.parse(fs.readFileSync(process.argv[2])));process.exit(ok?0:2)',str(schema),str(o)],cwd=R,text=True,capture_output=True,timeout=20)
  if redact:
   validfacts=any(v['family']=='SHA-224' and v['role']=='factory' and v['certainty']=='definite-static' for v in j['distribution']) and any(v['family']=='AES' and v['role']=='initialize' and v['certainty']=='unknown' for v in j['distribution'])
  else:
   obs=j['files'][0]['observations'];validfacts=any(v['family']=='SHA-224' and v['role']=='factory' and v['certainty']=='definite-static' for v in obs) and any(v['family']=='AES' and v['role']=='initialize' and v['certainty']=='unknown' for v in obs)
  privacy='QS_POSTBLIND_PRIVATE_CANARY' not in text and str(d) not in text and (not redact or dg not in text)
  ok=q.returncode==0 and j['status']=='complete' and j['observations']==3 and validfacts and validation.returncode==0 and privacy and j['readiness'] is None
  out.append({'id':'JPOST-CLI-RESTRICTED' if redact else 'JPOST-CLI-LOCAL','state':'pass' if ok else 'fail','cliExit':q.returncode,'ajvExit':validation.returncode,'schemaValid':validation.returncode==0,'observations':j['observations'],'validFacts':validfacts,'privacy':privacy})
r={'version':1,'mode':'actual opt-in Java integrated CLI + installed Ajv','pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out),'results':out};print(json.dumps(r,sort_keys=True));raise SystemExit(bool(r['fail']))
