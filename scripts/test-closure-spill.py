"""Paired baseline/candidate CLI proof of isolated Python spill batching.
No fixture is imported or executed. Real TypeScript/Ajv Node type-strip harness,
not installed tsx. All generated project content stays in temporary storage.
"""
import argparse,hashlib,json,pathlib,runpy,sys,tempfile,time,collections
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--baseline',type=P,required=True);p.add_argument('--checkout',type=P,required=True);a=p.parse_args()
root=a.checkout.resolve();base=a.baseline.resolve();rows=[]
def add(id,expected,observed,ok):
 rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expected,'observed':observed,'mode':'native'})
def scan(checkout,tree,restricted=False):
 proc=runpy.run_path(str(checkout/'scripts/depth-inventory.py'))['bounded_process'];start=time.monotonic()
 argv=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(checkout/'scripts/pq-test-register.mjs').as_uri(),str(checkout/'scripts/systems-cli-runner.mjs'),str(checkout),str(tree),'--format','json','--python-syntax',sys.executable]
 if restricted:argv.append('--redact')
 raw,rc=proc(argv,timeout=60,output_limit=16*1024*1024);r=json.loads(raw);r.pop('generatedAt',None)
 return rc,r,round((time.monotonic()-start)*1000,3)
def digest(o):return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':')).encode()).hexdigest()
with tempfile.TemporaryDirectory(prefix='qs-spill-') as d:
 tree=P(d)/'synthetic';tree.mkdir()
 for i in range(128):
  (tree/f'a{i:03}.py').write_text('import hashlib\nhashlib.sha256(data)\n' if i%17==0 else 'def stable(v): return v\n')
 fixtures={
  'b000.py':'from hashlib import sha512 as digest\ndigest(data)\n',
  'b001.py':'from b000 import digest\ndigest(opaque)\n',
  'b002.py':'import hashlib\nhashlib.sha1(data)\n',
  'b003.js':'const crypto = require("node:crypto"); crypto.createHash("sha384");\n',
  'b004.py':'from cryptography.hazmat.primitives.ciphers.aead import AESGCM\ne=AESGCM(key)\ne.encrypt(nonce,data,None)\n',
  'b005.py':'def broken(\n',
  'b006.py':'import hashlib\nhashlib.md5(data)\n',
  'b007.py':'import hashlib\nlabel="😀"; hashlib.sha256(data)\n',
  'b008.py':'import hashlib\n'+'#x'*1100+'\nhashlib.sha512(data)\n',
  'b009.py':'# bounded synthetic large member\n'+('# '+('a'*1023)+'\n')*1030+'import hashlib\nhashlib.sha256(data)\n',
  'b010.py':'import hashlib\nhashlib.sha256(data)\n',
 }
 for n,v in fixtures.items():(tree/n).write_text(v)
 for i in range(70):(tree/f'c{i:03}.py').write_text('import hashlib\nhashlib.sha512(data)\n' if i%3==0 else 'x=0\n')
 reports={}
 for mode in (False,True):
  old=scan(base,tree,mode);new=scan(root,tree,mode);reports[mode]=(old,new)
  # Same input/resolution, exact full report except generatedAt.
  ok=old[0]==new[0] and old[1]==new[1]
  differences=[k for k in set(old[1])|set(new[1]) if old[1].get(k)!=new[1].get(k)]
  add('spill-restricted-pair' if mode else 'spill-local-pair','old and new actual report equal after timestamp removal',{'equal':ok,'exit':[old[0],new[0]],'differentKeys':sorted(differences),'before':digest(old[1]),'after':digest(new[1]),'ms':[old[2],new[2]]},ok)
 old,new=reports[False];report=new[1]
 # Do not assume how legacy report represents unknown cross-file context: preserve its actual output.
 inv=report['inventory'];loc=[(x['algorithm'],l) for x in inv for l in x.get('locations',[])]
 # Scope protection makes path ordinals opaque; use only the known inert
 names=sorted(q.name for q in tree.iterdir());opaque={name:f'file-{i+1:04d}' for i,name in enumerate(names)}
 def at(p):return [(alg,l) for alg,l in loc if l.get('path') in (p,opaque[p])]
 def syntax(p):return next((q for q in report['syntaxAnalysis']['files'] if q.get('path') in (p,opaque[p])),{})
 def resolved(p):return syntax(p).get('flow',{}).get('resolvedCalls',0)
 add('spill-no-cross-member-join','spill alias in another module does not get a bound SHA512 operation',{'observations':len(at('b001.py')),'resolved':resolved('b001.py')},resolved('b001.py')==0)
 add('spill-mixed-js','intervening JS site remains admitted and independent',{'algorithms':[alg for alg,_ in at('b003.js')]},any(alg=='SHA-384' for alg,_ in at('b003.js')))
 add('spill-parse-error','ordinary malformed source remains explicit and does not lose neighbors',{'parseError':syntax('b005.py').get('status')=='parse-error','next':len(at('b006.py'))},syntax('b005.py').get('status')=='parse-error' and bool(at('b006.py')))
 add('spill-batch-boundary','all admitted files preserved across multiple bounded spill batches',{'scanned':report['summary']['totalFilesScanned'],'expected':209,'partial':report['syntaxAnalysis']['pythonProject']['status']},report['summary']['totalFilesScanned']==209 and report['syntaxAnalysis']['pythonProject']['status']=='project-size-limit')
 add('spill-large-member','large independent file is retained through legacy path',{'findings':len(at('b009.py'))},bool(at('b009.py')))
 print(json.dumps({'version':1,'fidelity':'real scanner CLI via native Node strip with real TS and Ajv; no installed tsx credit','results':rows,'counts':dict(collections.Counter(x['state'] for x in rows))},sort_keys=True,separators=(',',':')))
raise SystemExit(int(any(r['state']=='fail' for r in rows)))
