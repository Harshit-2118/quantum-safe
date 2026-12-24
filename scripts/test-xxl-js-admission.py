"""Actual disposable symlink admission control for JS source authority."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
root=pathlib.Path(os.environ.get('XXL_JS_ROOT',str(pathlib.Path(__file__).resolve().parents[1]))).resolve()
rows=[]
with tempfile.TemporaryDirectory() as folder:
 base=pathlib.Path(folder).resolve()
 data=base/'admitted';data.mkdir()
 outside=base/'external.ts';outside.write_text('export const hash=0;\n')
 link=data/'virtual.ts'
 try:link.symlink_to(outside)
 except OSError:
  rows.append({'id':'XXL-JS-SYMLINK-ADMISSION','state':'skip','expected':True,'actual':'symlink-creation-unavailable'})
 else:
  m=base/'manifest.json';out=base/'report.json'
  m.write_text(json.dumps({'version':1,'files':[{'path':'virtual.ts','sha256':hashlib.sha256(outside.read_bytes()).hexdigest()}]}))
  p=subprocess.run([sys.executable,'-I','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(m),'--data-root',str(data),'--output',str(out),'--enable-js-source','--redact'],capture_output=True,text=True,timeout=30)
  x=json.loads(out.read_bytes()) if out.exists() else {}
  expected=p.returncode==2 and x.get('status')=='rejected' and x.get('files')==[] and not str(base) in json.dumps(x)
  rows.append({'id':'XXL-JS-SYMLINK-ADMISSION','state':'pass' if expected else 'fail','expected':True,'actual':{'exit':p.returncode,'status':x.get('status'),'files':len(x.get('files',[]))}})
counts={s:sum(r['state']==s for r in rows) for s in ('pass','fail','skip')}
print(json.dumps({'version':1,'counts':counts,'rows':rows}))
raise SystemExit(1 if counts['fail'] else 2 if counts['skip'] else 0)
