"""Inert source controls for bound AEAD methods and conservative buffer evidence."""
import ast,runpy,sys,json
from pathlib import Path
worker=runpy.run_path(sys.argv[1] if len(sys.argv)>1 else str(Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"))
pre='from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as C, AESGCM as A\n'
cases={
'CHA-01':(pre+'x=C(key)\ny=x\ny.encrypt(n,p,a)\nx.decrypt(n,p,a)\ny.encrypt_into(n,p,a,b)\nx.decrypt_into(n,p,a,b)\n',[(4,'ChaCha20Poly1305.encrypt'),(5,'ChaCha20Poly1305.decrypt'),(6,'ChaCha20Poly1305.encrypt_into'),(7,'ChaCha20Poly1305.decrypt_into')]),
'CHA-02':(pre+'class Other:\n def encrypt(self,*a): pass\nx=Other()\nx.encrypt(n,p,a)\n',[]),
'CHA-03':(pre+'def f(C):\n x=C(key)\n x.encrypt(n,p,a)\n',[]),
'CHA-04':(pre+'x=C(key)\nif cond: x=unknown()\nx.encrypt(n,p,a)\n',[]),
'CHA-05':(pre+'x=C(key)\ny=x\nescape(x)\ny.encrypt(n,p,a)\n',[]),
'CHA-06':(pre+'x=C(key)\ny=x\nx.encrypt=unknown\ny.encrypt(n,p,a)\n',[]),
'CHA-07':(pre+'x=C(key)\nif cond: x=A(key)\nx.encrypt(n,p,a)\n',[]),
 'CHA-09':(pre+'x=C(key)\nescape([x])\nx.encrypt(n,p,a)\n',[]),
 'CHA-10':(pre+'x=C(key)\nC.encrypt=unknown\nx.encrypt(n,p,a)\n',[]),
 'CHA-11':(pre+'x=C(key)\nm=x.encrypt\nescape(m)\nx.encrypt(n,p,a)\n',[]),
'CHA-08':(pre+'class Test:\n @opaque\n def test(self):\n  x=C(key)\n  x.decrypt(n,p,a)\n',[(6,'ChaCha20Poly1305.decrypt')]),
'GCM-01':(pre+'x=A(key)\ny=x\ny.encrypt_into(n,p,a,b)\nx.decrypt_into(n,p,a,b)\n',[(4,'AESGCM.encrypt_into'),(5,'AESGCM.decrypt_into')]),
'GCM-02':(pre+'x=A(key)\ny=x\nescape(x)\ny.decrypt_into(n,p,a,b)\n',[]),
'GCM-03':(pre+'class Other:\n def encrypt_into(self,*a): pass\nx=Other()\nx.encrypt_into(n,p,a,b)\n',[]),
'GCM-04':(pre+'x=A(key)\nif cond: x=C(key)\nx.decrypt_into(n,p,a,b)\n',[]),
'GCM-05':(pre+'x=A(key)\ny=x\nx.decrypt_into=unknown\ny.decrypt_into(n,p,a,b)\n',[]),
}
results=[]
for id,(s,expected) in cases.items():
 r=worker['analyze_flow'](ast.parse(s),s,'control.py')
 rows=[x for x in r['calls'] if x.get('operation') in ('encryption','decryption')]
 actual=[(x['start']['line'],'.'.join(x['resolvedCallee'].split('.')[-2:])) for x in rows]
 ok=actual==expected
 if id=='GCM-01' and rows:
  ok &= all(x['aes']['authentication']=='unknown' and 'authenticationOrder' not in x['aes'] for x in rows)
 results.append(dict(id=id,state='pass' if ok else 'fail',expected=expected,actual=actual))
print(json.dumps(results,indent=2))
print(sum(x['state']=='pass' for x in results),'/',len(results),file=sys.stderr)

sys.exit(0 if all(x["state"]=="pass" for x in results) else 1)
