from pathlib import Path
import re,json,hashlib,shutil
r=Path(__import__('sys').argv[1]).resolve(); s=r/'source'
orig=json.loads((r/'SEALED.json').read_text())
assert all(hashlib.sha256((r/f).read_bytes()).hexdigest()==h for f,h in orig['files'].items())
for d in s.iterdir():
  main=next(d.glob('service.*')); body=main.read_text()
  m=re.search(r"import \{([^}]+)\} from ['\"]\./runtime(?:\.js)?['\"];",body)
  if m:
    names=[x.strip() for x in m[1].split(',')]
    prefix="declare const injected: Record<string, any>;\n" if main.suffix=='.ts' else "const injected = globalThis.__transferRuntime;\n"
    (d/('runtime.ts' if main.suffix=='.ts' else 'runtime.js')).write_text(prefix+'\n'.join(f'export const {x} = injected.{x};' for x in names)+'\n',newline='\n')
    if main.suffix=='.js': (d/'package.json').write_text('{"private":true,"type":"module"}\n',newline='\n')
  elif main.suffix=='.cjs':
    rt=d/('runtime.cjs' if './runtime.cjs' in body else 'runtime.js')
    rt.write_text("module.exports = globalThis.__transferRuntime;\n",newline='\n')
  else: raise AssertionError(d)
(r/'PRE_STUB_SEAL.json').write_bytes((r/'SEALED.json').read_bytes())
readme=(r/'README.md').read_text().replace('runtime imports intentionally remain unresolved; package imports describe provider semantics and are not executed.','runtime imports resolve to authored inert adapter stubs with opaque injected data; the explicitly missing edge remains unresolved in T17. Package imports describe provider semantics and are not executed.')
readme+='\nPre-output graph-cleanliness revision adds runtime stubs and minimal ESM package manifests without changing original assertion files, labels, offsets, or original source hashes. PRE_STUB_SEAL.json preserves the prior authored seal.\n'
(r/'README.md').write_text(readme,newline='\n')
files={p.relative_to(r).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(r.rglob('*')) if p.is_file() and p.name!='SEALED.json'}
seal={**orig,'files':files,'revision':'pre-output graph-cleanliness stubs; assertion source and labels unchanged','prior_seal_sha256':hashlib.sha256((r/'PRE_STUB_SEAL.json').read_bytes()).hexdigest()}
(r/'SEALED.json').write_text(json.dumps(seal,indent=2,sort_keys=True)+'\n',newline='\n')
print(hashlib.sha256((r/'SEALED.json').read_bytes()).hexdigest(),len(files),sum(k.startswith('source/') for k in files))
