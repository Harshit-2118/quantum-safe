"""Inert direct-callable AEAD source-site ambiguity controls."""
import ast,runpy,sys,json
from pathlib import Path
w=runpy.run_path(sys.argv[1] if len(sys.argv)>1 else str(Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"))
pre='from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as C, AESGCM as A\n'
helper='def build(factory):\n return factory(key)\n'
cases=[
 ('POLY-01',pre+helper+'build(C)\nbuild(unknown)\n',[],True),
 ('POLY-02',pre+helper+'build(unknown)\nbuild(C)\n',[],True),
 ('POLY-03',pre+helper+'build(C)\nbuild(A)\n',[],True),
 ('POLY-04',pre+helper+'build(C)\n',[(3,'ChaCha20-Poly1305','aead-configuration')],False),
 ('POLY-05',pre+helper+'build(C)\nbuild(C)\n',[(3,'ChaCha20-Poly1305','aead-configuration')],False),
 ('POLY-06',pre+helper+'build(C).encrypt(n,p,a)\nbuild(A).decrypt(n,p,a)\n',[(4,'ChaCha20-Poly1305','encryption'),(5,'AES-GCM','decryption')],True),
 ('POLY-07',pre+'def build(factory):\n return C(key)\nbuild(C)\nbuild(unknown)\n',[(3,'ChaCha20-Poly1305','aead-configuration')],False),
 ('POLY-08',pre+helper+'@decorate(build(C))\ndef f(): pass\n@decorate(build(unknown))\ndef g(): pass\n',[],True),
]
results=[]
for id,s,expected,amb in cases:
 r=w['analyze_flow'](ast.parse(s),s,'synthetic.py')
 actual=[(x['start']['line'],x['algorithm'],x.get('operation')) for x in r['calls']]
 found_amb=r['skippedCalls'].get('ambiguous-aead-callable-parameter',0)==1
 passed=sorted(actual)==sorted(expected) and found_amb==amb
 results.append(dict(id=id,state='pass' if passed else 'fail',expected=expected,actual=actual,expectedAmbiguous=amb,actualAmbiguous=found_amb))
print(json.dumps(results,indent=2))
print(sum(x['state']=='pass' for x in results),'/',len(results),file=sys.stderr)
sys.exit(0 if all(x['state']=='pass' for x in results) else 1)
