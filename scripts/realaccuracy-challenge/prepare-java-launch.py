"""Compile only the supplied trusted scanner worker once into fresh private output.
Produce POSIX wrapper that accepts exactly the original adapter invocation.
This changes launch mode only: original source-only parser, request and validation remain.
"""
import argparse,hashlib,json,os,pathlib,shlex,shutil,subprocess,time
P=pathlib.Path
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--output',type=P,required=True);p.add_argument('--java',default=shutil.which('java'));a=p.parse_args()
root=a.checkout.resolve();out=a.output.resolve()
if os.name!='posix' or not a.java or out.exists() or out.is_relative_to(root):raise SystemExit('requires POSIX explicit fresh outside-root output')
worker=root/'scripts/JavaSourceInventory.java';helper=P(__file__).resolve().with_name('CompileTrustedWorker.java')
assert worker.is_file() and helper.is_file()
out.mkdir();classes=out/'classes';classes.mkdir();empty=out/'empty';empty.mkdir()
start=time.monotonic()
r=subprocess.run([a.java,'-Xmx256m',str(helper),str(worker),str(classes),str(empty)],cwd=out,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,env={'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
if r.returncode!=0 or not (classes/'JavaSourceInventory.class').is_file():raise SystemExit('trusted compiler lane unavailable')
launch=out/'java-launch'
q=shlex.quote
launch.write_text('#!/bin/sh\n[ "$#" -eq 2 ] && [ "$1" = "-Xmx256m" ] && [ "$2" = '+q(str(worker.resolve()))+' ] || exit 91\nexec '+q(str(P(a.java).resolve()))+' -Xmx256m -cp '+q(str(classes))+' JavaSourceInventory\n',encoding='utf8')
launch.chmod(0o700)
receipt={'mode':'compiled-trusted-worker-launch','workerSha256':sha(worker),'helperSha256':sha(helper),'classCount':len(list(classes.glob('*.class'))),'compiledClassDigests':sorted(sha(p) for p in classes.glob('*.class')),'elapsedMs':round((time.monotonic()-start)*1000,3),'exit':r.returncode,'targetCompilation':False}
(out/'receipt.json').write_text(json.dumps(receipt,sort_keys=True)+'\n')
print(json.dumps(receipt))
