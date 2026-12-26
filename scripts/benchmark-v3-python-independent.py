import runpy,json,hashlib,pathlib,sys
roots=dict(zip(("baseline","qs-work"), map(pathlib.Path,sys.argv[1:]))) if len(sys.argv)==3 else {n:pathlib.Path("..")/n for n in ("baseline","qs-work")}
assert len(roots)==2
cases={}
helper='import hashlib\ndef helper(x):\n    return hashlib.sha256(x)\n'
# Calls across module boundaries must share a single lexical escape summary
# but maintain every encounter's independent binding semantics.
body='from helper import helper as h\nimport hashlib as hd\n'+'h(b"x")\n'*85+'hd.sha512(b"x")\n'
cases['ordinary-load']={'helper.py':helper,'main.py':body}
cases['opaque-escape']={'helper.py':helper,'main.py':body.replace('import hashlib as hd\n','import hashlib as hd\nopaque(h)\n')}
cases['different-aliases-one-escape']={'helper.py':helper,'main.py':body.replace('from helper import helper as h\n','from helper import helper as h, helper as j\nopaque(h)\n').replace('h(b"x")','j(b"x")')}
cases['late-shadow']={'helper.py':helper,'main.py':body.replace('hd.sha512(b"x")','h=opaque\nh(b"x")\nhd.sha512(b"x")')}
for phase in ['baseline','qs-work']:
 p=roots[phase]/'src/lib/python-flow.py';P=runpy.run_path(str(p))['ProjectFlow']
 for key,sources in cases.items():
  f=P(sources);r=f.analyze();calls=[(i['path'],i['algorithm'],i['resolvedCallee'],i['conditional'],len(i['callChains'])) for i in r['calls']];assert (r['limitReached'] if phase=='baseline' else not r['limitReached']) and len(calls)==(1 if phase=='baseline' else 2) and calls[0][:4]==('helper.py','SHA-256','hashlib.sha256',True) and (phase=='baseline' or calls[1][:4]==('main.py','SHA-512','hashlib.sha512',False));print(json.dumps({'phase':phase,'workerSha256':hashlib.sha256(p.read_bytes()).hexdigest(),'case':key,'cap':r['limitReached'],'calls':calls,'steps':f.runtime['steps']}))
helper='def make():\n    return {"n":16384,"r":8,"p":1}\n'
base='from helper import make as factory\nimport hashlib\nhashlib.scrypt(password,salt=salt,**factory())\n'
cases={
 'kdf-safe':base,
 'kdf-escape':base.replace('hashlib.scrypt','opaque(factory)\nhashlib.scrypt'),
 'kdf-alias-escape-other':base.replace('from helper import make as factory','from helper import make as factory, make as f2\nopaque(f2)'),
 'kdf-rebind':base.replace('hashlib.scrypt','factory=opaque\nhashlib.scrypt'),
}
for phase in ['baseline','qs-work']:
 p=roots[phase]/'src/lib/python-flow.py';P=runpy.run_path(str(p))['ProjectFlow']
 for key,body in cases.items():
  f=P({'helper.py':helper,'main.py':body});r=f.analyze();calls=[(i['path'],i['algorithm'],i.get('kdfParameters')) for i in r['calls']];assert not r['limitReached'] and len(calls)==1 and calls[0][2]==({'N':16384,'r':8,'p':1} if key=='kdf-safe' else {}) and bool(f.runtime.get('kdfUnsafeFactories',[]))==(key in ('kdf-escape','kdf-alias-escape-other'));print(json.dumps({'phase':phase,'case':key,'cap':r['limitReached'],'calls':calls,'unsafe':sorted(f.runtime.get('kdfUnsafeFactories',[])),'steps':f.runtime['steps']}))
