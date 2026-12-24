"""Independent v2 Java anchor reader rejection controls and actual CLI roundtrip."""
import argparse,copy,hashlib,importlib.util,json,shutil,subprocess,sys,tempfile,time
from pathlib import Path
R=Path(__file__).resolve().parent
def load(path):
 s=importlib.util.spec_from_file_location("java_anchor",path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser();p.add_argument("--scanner",type=Path,default=R.parent);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 J=load(a.scanner/'scripts/java-depth-scan.py');java=shutil.which('java')
 source='import java.security.MessageDigest;\r\nclass T { void f() throws Exception {String t="𝄞"; MessageDigest.getInstance("SHA-256").digest();}}'
 raw=source.encode();sha=hashlib.sha256(raw).hexdigest();files=[(sha,raw,source)];results=[];t=time.monotonic()
 def record(id,ok):results.append({'id':id,'state':'pass' if ok else 'fail'})
 v=J.scan(files,[],{},java,canonical_anchors=True);v={k:v[k] for k in ('version','status','files')}
 rows=v['files'][0]['observations'];record('JV-ANCHOR-VERSION-2',v['version']==2 and len(rows)==2 and all(x['canonicalAnchor'] for x in rows))
 def mutate(id,fn):
  x=copy.deepcopy(v);fn(x)
  try:J.validate_response(x,files,canonical_anchors=True);ok=False
  except (J.Invalid,KeyError,TypeError,ValueError):ok=True
  record(id,ok)
 mutate('JV-ANCHOR-MIXED-VERSION',lambda x:x.update(version=1))
 mutate('JV-ANCHOR-BAD-BOOL',lambda x:x.update(version=True))
 mutate('JV-ANCHOR-OMITTED',lambda x:x['files'][0]['observations'][0].pop('canonicalAnchor'))
 mutate('JV-ANCHOR-WRONG-TOKEN',lambda x:x['files'][0]['observations'][0].update(canonicalAnchor=rows[0]['start']))
 mutate('JV-ANCHOR-OUTSIDE-SPAN',lambda x:x['files'][0]['observations'][0].update(canonicalAnchor={'line':1,'column':1}))
 mutate('JV-ANCHOR-FORGED-BOM',lambda x:(x.update(status='partial'),x['files'][0].update(status='partial',reasonCodes=['leading-bom-normalized'])))
 mutate('JV-ANCHOR-EXTRA-PRIVATE',lambda x:x['files'][0]['observations'][0]['canonicalAnchor'].update(raw='SYNTHETIC_PRIVATE'))
 mutate('JV-ANCHOR-DUPLICATE-ROW',lambda x:x['files'][0]['observations'].append(copy.deepcopy(rows[0])))
 with tempfile.TemporaryDirectory(prefix='qs-jvm-anchor-contract-') as tmp:
  root=Path(tmp);data=root/'data';data.mkdir();(data/'T.java').write_bytes(raw)
  manifest=root/'approved.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':'T.java','sha256':sha}]}))
  env=[sys.executable,'-I','-S','-B',str(a.scanner/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(manifest),'--data-root',str(data),'--output']
  outputs=[]
  for ver,flags in ((1,[]),(2,['--canonical-anchors'])):
   out=root/f'out{ver}.json';q=subprocess.run(env+[str(out)]+flags,capture_output=True,timeout=30);o=json.loads(out.read_text()) if out.is_file() else {};outputs.append(o)
   record(f'JV-ANCHOR-CLI-V{ver}',q.returncode==0 and o.get('version')==ver and 'T.java' not in out.read_text() and '𝄞' not in out.read_text())
  arows=outputs[0]['files'][0]['observations'];brows=outputs[1]['files'][0]['observations']
  record('JV-ANCHOR-CLI-LEGACY-IDENTITY',arows==[{k:v for k,v in r.items() if k!='canonicalAnchor'} for r in brows] and all('canonicalAnchor' not in r for r in arows))
 obj={'version':1,'mode':'native JDK + forged response controls','duration':time.monotonic()-t,'pass':sum(x['state']=='pass' for x in results),'fail':sum(x['state']=='fail' for x in results),'results':results};a.output.write_text(json.dumps(obj,sort_keys=True)+'\n');print(json.dumps(obj));return bool(obj['fail'])
if __name__=='__main__':raise SystemExit(main())
