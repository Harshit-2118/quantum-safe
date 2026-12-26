import ast,pathlib,runpy,sys,json,hashlib
P='import hmac as hm\n'
Q='from hashlib import pbkdf2_hmac as kd\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM as C\n'
m="hm.digest(k,msg,'sha256')"
k="kd('sha256',pw,salt,1000)"
cases=[]
def a(id,s,expected,callee='hmac.digest'):cases.append((id,s,expected,callee))
yes='consumer-mac-comparison'; key='consumer-aead-key'
a('PYI01',P+f'compare=hm.compare_digest\nproof={m}\nx=compare(expected,proof)',yes)
a('PYI02',P+f'proof={m}\nexpected=proof\nx=hm.compare_digest(expected,proof)',None)
a('PYI03',P+f'proof={m}\nproof=proof\nx=hm.compare_digest(expected,proof)',yes)
a('PYI04',P+f'proof={m}\nshadow=proof\nx=hm.compare_digest(expected,shadow)',yes)
a('PYI05',P+f'proof={m}\nshadow=proof\nsecond=shadow\nx=hm.compare_digest(expected,second)',None)
a('PYI06',P+f'proof={m}\nobj.value=proof\nx=hm.compare_digest(expected,proof)',None)
a('PYI07',P+f'hm.compare_digest=opaque\nproof={m}\nx=hm.compare_digest(expected,proof)',None)
a('PYI08',P+f'compare=hm.compare_digest\nproof={m}\ncompare=proof\nx=compare(expected,proof)',None)
a('PYI09',P+f'proof={m}\ntry:\n x=hm.compare_digest(expected,proof)\nexcept TypeError: pass',None)
a('PYI10',P+f'def f(flag):\n if flag:\n  proof={m}\n  x=hm.compare_digest(expected,proof)\nf(True)',None)
a('PYI11',P+f'def f(flag):\n proof={m}\n if flag: return hm.compare_digest(expected,proof)\nf(True)',None)
a('PYI12',P+f'proof={m}; x=hm.compare_digest(expected,proof)',yes)
a('PYI13',P+f'proof={m}\nclass W:\n compare_digest=hm.compare_digest\nvalue=W().compare_digest(expected,proof)',None)
a('PYI14',P+f'proof={m}\nvalue=hm.compare_digest(expected,proof) if flag else False',None)
a('PYI15',Q+f'material={k}\nconstructor=C\nobj=constructor(material)',None,'hashlib.pbkdf2_hmac')
a('PYI16',Q+f'constructor=C\nmaterial={k}\nobj=constructor(material)',key,'hashlib.pbkdf2_hmac')
a('PYI17',Q+f'material={k}\nC=material\nobj=C(material)',None,'hashlib.pbkdf2_hmac')
a('PYI18',Q+f'material={k}\nobj=C(material,extra)',None,'hashlib.pbkdf2_hmac')
a('PYI19',Q+f'class W:\n def __call__(self,x):return x\nmaterial={k}\nobj=W()(material)',None,'hashlib.pbkdf2_hmac')
a('PYI20',Q+'material=kd("sha256",pw,salt,iterations=1000,dklen=16)\nobj=C(material)',key,'hashlib.pbkdf2_hmac')
a('PYI21',Q+'material=kd("sha256",pw,salt,1000,iterations=2000)\nobj=C(material)',None,'hashlib.pbkdf2_hmac')
a('PYI22',P+f'proof={m}\nif flag: proof=opaque\nx=hm.compare_digest(expected,proof)',None)
worker=pathlib.Path(sys.argv[1]);scan=runpy.run_path(str(worker))['analyze_flow']
rows=[]
for id,source,expected,callee in cases:
 z=scan(ast.parse(source),source,'case.py')
 selected=[r for r in z['calls'] if r['resolvedCallee']==callee]
 markers=sorted({e['kind'] for r in selected for e in r['evidence'] if e['kind'].startswith('consumer-')})
 result=markers==([expected] if expected else []) and not z['limitReached']
 rows.append(dict(id=id,expected=expected,observed=markers,count=len(selected),state='pass' if result else 'fail'))
print(json.dumps({'rows':rows,'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest()},separators=(',',':')))
sys.exit(int(any(r['state']!='pass' for r in rows)))
