"""Compare original production source-launch and compiled trusted-worker launch on one cold synthetic Java request."""
import argparse,hashlib,json,pathlib,subprocess,sys,tempfile,time
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--compiled-launch',type=P,required=True);p.add_argument('--java',default='/usr/bin/java');p.add_argument('--output',type=P,required=True);a=p.parse_args()
root=a.checkout.resolve();plan=json.loads(P(__file__).resolve().with_name('plan.json').read_bytes());case=next(x for x in plan['cases'] if x['language']=='java')
def sha(b):return hashlib.sha256(b).hexdigest()
with tempfile.TemporaryDirectory(prefix='qs-launch-parity-') as d:
 d=P(d).resolve();target=d/'source';target.mkdir()
 for f in case['files']:
  path=target/f['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(f['source'].encode())
 manifest=d/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':[{k:f[k] for k in ('path','sha256')} for f in case['files']]}))
 reports={};data={}
 for name,launcher in [('source-launch',a.java),('compiled-worker',str(a.compiled_launch.resolve()))]:
  out=d/(name+'.json');start=time.monotonic()
  q=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(manifest),'--data-root',str(target),'--output',str(out),'--java',launcher],cwd=d,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
  rr=json.loads(out.read_text()) if out.is_file() else {}
  reports[name]={'exit':q.returncode,'sha256':sha(out.read_bytes()) if out.is_file() else None,'elapsedMs':round((time.monotonic()-start)*1000,3),'status':rr.get('status'),'fileStatuses':[v['status'] for v in rr.get('files',[])],'observations':sum(len(v['observations']) for v in rr.get('files',[]))}
  data[name]=rr
 equal=data['source-launch']==data['compiled-worker'] and reports['source-launch']['observations']>0 and reports['source-launch']['exit'] in (0,2)
 result={'case':case['id'],'sourceDigest':case['files'][0]['sha256'],'launches':reports,'exactReceiptEqual':equal,'claim':'One cold positive source launcher receipt equality only; not whole production launcher parity.'}
 a.output.parent.mkdir(parents=True,exist_ok=True)
 with a.output.open('x') as f:f.write(json.dumps(result,sort_keys=True)+'\n')
 print(json.dumps(result))
 raise SystemExit(0 if equal else 1)
