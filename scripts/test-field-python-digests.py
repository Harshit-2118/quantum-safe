import ast, runpy, json,sys,hashlib
from pathlib import Path
cases = [
("D01","from cryptography.hazmat.primitives import hashes\nx=hashes.SHA256()\n",[(2,'SHA-256','cryptography.hazmat.primitives.hashes.SHA256')]),
("D02","from cryptography.hazmat.primitives.hashes import SHA512 as H\nx=H()\n",[(2,'SHA-512','cryptography.hazmat.primitives.hashes.SHA512')]),
("D03","from cryptography.hazmat.primitives import hashes\nreference=hashes.SHA256\n",[]),
("D04","from cryptography.hazmat.primitives import hashes\nhashes=unknown\nhashes.SHA256()\n",[]),
("D05","from cryptography.hazmat.primitives import hashes\nhashes.SHA256=unknown\nhashes.SHA256()\n",[]),
("D06","from cryptography.hazmat.primitives import hashes\ndef f():\n return hashes.SHA256()\n",[(3,'SHA-256','cryptography.hazmat.primitives.hashes.SHA256')]),
("D07","import hashlib\nhashlib.new('md5', name='sha1')\n",[]),
("D08","import hashlib\nhashlib.new('md5', **unknown)\n",[]),
("D09","import hmac\nhmac.new(key, msg, 'md5', digestmod='sha1')\n",[]),
("D10","import hmac\nhmac.new(key, msg, digestmod='md5', **unknown)\n",[]),
("D11","import hashlib\nfrom cryptography.hazmat.primitives.hashes import SHA256\nhashlib.new(SHA256)\n",[]),
("D12","import hashlib\nhashlib.new(name='sha1')\n",[(2,'SHA-1','hashlib.new')]),
("D13","import hashlib, hmac\nhmac.new(key, msg, digestmod=hashlib.md5)\n",[(2,'HMAC-MD5','hmac.new')]),
("D14","import hashlib\nhashlib.new(hashlib.md5)\n",[]),
("D15","import hmac\nhmac.new(key,msg,digestmod=unknown)\n",[]),
("D16","import hmac\nhmac.new(key,msg,'md5', unknown)\n",[]),
("D17","import hashlib\nhashlib.new('md5', name='md5')\n",[]),
("D18","import hashlib\nhashlib.new(*unknown, name='md5')\n",[]),
]
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"; analyze=runpy.run_path(str(p))['analyze_flow']
rows=[]
for i,s,e in cases:
 a=analyze(ast.parse(s),s,'case.py')
 v=[(c['start']['line'],c['algorithm'],c['resolvedCallee']) for c in a['calls']]
 rows.append(dict(id=i,expected=e,actual=v,status='pass' if e==v else 'fail',limitReached=a['limitReached']))
out=dict(workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows)
print(json.dumps(out,sort_keys=True))

raise SystemExit(int(any(r["status"]!="pass" or r["limitReached"] for r in rows)))
