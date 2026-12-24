"""Create one inert source and run native viewer build/DOM adapter checks."""
import tempfile,pathlib,hashlib,json,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix='qs-xxl-viewer-') as td:
 t=pathlib.Path(td);s=t/'src';s.mkdir();p=s/'app.mjs';p.write_text('import {createHash} from "node:crypto";\ncreateHash("sha384");\n')
 m=t/'manifest.json';m.write_text(json.dumps({'version':1,'files':[{'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}]}));o=t/'out.json'
 q=subprocess.run([sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py'),'scan','--manifest',str(m),'--data-root',str(s),'--output',str(o),'--local','--cbom'],cwd=R,capture_output=True,timeout=120)
 if q.returncode!=0:print(json.dumps({'rows':[{'id':'viewer-cli-fixture','state':'fail'}],'cliExit':q.returncode}));raise SystemExit(1)
 v=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').resolve().as_uri(),str(R/'scripts/xxl/test_advanced_viewer.mjs')],input=o.read_bytes(),cwd=R,capture_output=True,timeout=90)
 sys.stdout.buffer.write(v.stdout);raise SystemExit(v.returncode)
