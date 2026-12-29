#!/usr/bin/env python3
"""Independent source inventory scrypt regression; only parses generated source."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile
SAMPLE='''import hashlib as lib
class K:
    work = 1 << 14
    stride = 8
    parallel = 2
    max_memory = 0
    def derive(self, password, salt, cost=None):
        cost = cost or self.work
        return lib.scrypt(password, salt=salt, n=cost, r=self.stride, p=self.parallel, maxmem=self.max_memory)
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--source-root',type=pathlib.Path,required=True);p.add_argument('--case',choices=['42-09','42-10'],required=True);a=p.parse_args()
 root=a.source_root.resolve();py=str(pathlib.Path(sys.executable).resolve());node=shutil.which('node');assert node
 # Use explicit arithmetic form supported by pinned extraction; no crypto run.
 source=SAMPLE.replace('1 << 14','2**14')
 if a.case=='42-10':source=source.replace('def derive(self, password, salt, cost=None):','def derive(self, password, salt, cost=None, lib=None):')
 with tempfile.TemporaryDirectory(prefix='p6-scrypt-twin-') as td:
  d=pathlib.Path(td);f=d/'case.py';f.write_text(source)
  q=subprocess.run([node,'scripts/recovery-inventory.mjs','--root',str(d),'--file','case.py','--python',py],cwd=root,capture_output=True,stdin=subprocess.DEVNULL,timeout=30,env={'PATH':os.environ.get('PATH',''),'HOME':td,'TMPDIR':td,'TZ':'UTC','LANG':'C.UTF-8'})
  x=json.loads(q.stdout);assert q.returncode==0 and len(x['files'])==1
  rows=[r for r in x['files'][0]['facts'] if r['operation']=='configuration' and r['family']=='scrypt']
  if a.case=='42-09':
   assert len(rows)==4
   names={source[r['anchorStart']:r['anchorEnd']] for r in rows}
   assert names=={'work','stride','parallel','max_memory'}
   assert all(r['provider']=='hashlib' and r['evidenceTier']=='source-only' and r['uncertainty']=='effective-setting-unresolved' and r['start']<=r['anchorStart']<r['anchorEnd']<=r['end'] for r in rows)
  else:assert not rows
  print(json.dumps({'id':a.case,'state':'pass','exit':q.returncode,'configurationFacts':len(rows),'sourceOnly':True,'stderrSha256':hashlib.sha256(q.stderr).hexdigest(),'stdoutSha256':hashlib.sha256(q.stdout).hexdigest()}))
 return 0
if __name__=='__main__':sys.exit(main())
