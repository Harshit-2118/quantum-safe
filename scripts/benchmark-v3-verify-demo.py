"""Developer walkthrough: scanner-owned CLI, inert synthetic bytes, no execution.
Real-source accuracy is measured separately. This demo proves developer workflow.
"""
import argparse,hashlib,json,pathlib,subprocess,sys
P=pathlib.Path
def sha(data):return hashlib.sha256(data).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=P);ap.add_argument('--output',required=True,type=P);a=ap.parse_args()
 root=a.root.resolve();out=a.output.resolve()
 if out.exists() or out.is_relative_to(root):raise ValueError('fresh external outputs only')
 out.mkdir(mode=0o700);source=out/'synthetic';source.mkdir()
 path=source/'private-fake-identifier.mjs';manifest=out/'manifest.json'
 before=b'import {createHash} from "node:crypto";\ncreateHash("sha1").update(data);\ncreateHash("sha512").update(other);\nconst ordinary="QS_DEMO_FAKE_CANARY";\n'
 after=before.replace(b'createHash("sha1")',b'createHash("sha256")')
 def setbytes(b):
  path.write_bytes(b);manifest.write_text(json.dumps({'version':1,'files':[{'path':path.name,'sha256':sha(b)}]})+'\n')
 cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')]
 runs=[]
 def call(name,args,allowed=(0,)):
  dest=out/(name+'.json')
  q=subprocess.run(cli+args+['--output',str(dest)],cwd=root,capture_output=True,timeout=90)
  raw=dest.read_bytes() if dest.exists() else b''
  runs.append({'name':name,'exit':q.returncode,'sha256':sha(raw)})
  if q.returncode not in allowed:raise RuntimeError('unexpected CLI nonzero: '+name)
  return json.loads(raw),raw
 def scan(name,allowed=(0,)):return call(name,['scan','--manifest',str(manifest),'--data-root',str(source),'--local','--cbom'],allowed)[0]
 def ops(report):
  return [c for c in report['inventory']['components'] if c['kind']=='operation']
 def families(report):return {c['family'] for c in ops(report) if c['evidence']=='bound-call'}
 setbytes(before);base=scan('before');setbytes(after);final=scan('after')
 comp,_=call('comparison',['compare',str(out/'before.json'),str(out/'after.json')])
 restricted,raw=call('restricted',['export',str(out/'after.json')])
 explain,_=call('explain',['explain',str(out/'after.json')])
 setbytes(b'import {createHash} from "node:crypto";\nconst algo=flag?"sha256":"sha384";createHash(algo);\n');ambiguous=scan('ambiguous',(0,2))
 setbytes(before);rollback=scan('rollback')
 tests={
  'correct-diagnosis':'SHA-1' in families(base) and 'SHA-1' not in families(final) and 'SHA-256' in families(final),
  'uncertain-not-definite':not any(c['family'] in ('SHA-256','SHA-384') and c['evidence']=='bound-call' for c in ops(ambiguous)),
  'preserved-unrelated':'SHA-512' in families(base)&families(final),
  'coverage-comparable':comp['coverageComparable'] is True,
  'restricted-canaries':restricted['inventory']['disclosure']=='restricted' and all(v not in raw for v in (path.name.encode(),b'QS_DEMO_FAKE_CANARY',str(out).encode())),
  'human-review-pending':explain['humanReview']=='pending',
  'exact-rollback':(out/'rollback.json').read_bytes()==(out/'before.json').read_bytes() and rollback==base and path.read_bytes()==before
 }
 result={'version':1,'scope':'synthetic application source repair, not a real V3 detector improvement','tests':{k:'pass' if v else 'fail' for k,v in tests.items()},'runs':runs,'beforeBoundFamilies':sorted(families(base)),'afterBoundFamilies':sorted(families(final)),'inputDigests':{'before':sha(before),'after':sha(after),'rollback':sha(path.read_bytes())}}
 (out/'summary.json').write_text(json.dumps(result,sort_keys=True)+'\n');print(json.dumps(result));return int(not all(tests.values()))
if __name__=='__main__':sys.exit(main())
