"""Produce inert CBOM, run actual viewer module with controlled browser API doubles."""
import argparse,json,pathlib,runpy,subprocess,sys
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);r=p.parse_args().root.resolve()
M=runpy.run_path(str(r/'scripts/xxl/inventory_model.py'));x=M['cbom'](M['build']([{'ordinal':1,'line':1,'column':1,'language':'python','family':'SHA-256','parameter':None,'provider':'python-stdlib','operation':'digest','evidence':'bound-call','reason':None}],[{'ordinal':1,'language':'python','status':'parsed','reason':None}],source_identity='d'*64))
q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(r/'scripts/pq-test-register.mjs').as_uri(),str(P(__file__).resolve().with_suffix('.mjs')),str(r)],cwd=r,input=json.dumps(x).encode(),capture_output=True,timeout=90)
sys.stdout.buffer.write(q.stdout);sys.stderr.buffer.write(q.stderr);sys.exit(q.returncode)
