"""Post-exposure general source-only regression controls; no fixture execution."""
import ast,hashlib,json,runpy,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
H='import hashlib as h\n';M='import hmac as m\n'
CASES=[
 ('PST-LIST-01',H+'select=["sha1","sha384","sha512"]\nh.new(select[-2],data)\n',[(3,'SHA-384','hashlib.new')]),
 ('PST-LIST-02',H+'h.new(["sha1","sha256"][1],data)\n',[(2,'SHA-256','hashlib.new')]),
 ('PST-LIST-03',H+'select=["sha1","sha384"]\nselect[1]="md5"\nh.new(select[1],data)\nh.sha512(data)\n',[(5,'SHA-512','hashlib.sha512')]),
 ('PST-LIST-04',H+'select=["sha1","sha384"]\nopaque(select)\nh.new(select[1],data)\nh.sha512(data)\n',[(5,'SHA-512','hashlib.sha512')]),
 ('PST-LIST-05',H+'select=["sha1","sha384"]\na=select\na[1]=other\nh.new(select[1],data)\n',[]),
 ('PST-LIST-06',H+'select=["sha1","sha384"]\nh.new(select[unknown],data)\nh.new(select[7],data)\n',[]),
 ('PST-LIST-07',H+'def f():\n labels=["sha256","sha512"]\n return h.new(labels[0],data)\nf()\n',[(4,'SHA-256','hashlib.new')]),
 ('PST-TUPLE-01',H+'first,second=(h.sha384,h.sha512)\nfirst(data); second(data)\n',[(3,'SHA-384','hashlib.sha384'),(3,'SHA-512','hashlib.sha512')]),
 ('PST-TUPLE-02',H+'digest,unused=(h.sha256,h.sha1)\ndigest=data\ndigest(payload)\nunused(payload)\n',[(5,'SHA-1','hashlib.sha1')]),
 ('PST-TUPLE-03',H+'a,b=(h.sha1,unknown)\na(data)\nb(data)\nh.sha512(data)\n',[(5,'SHA-512','hashlib.sha512')]),
 ('PST-TUPLE-04',H+'a,*b=(h.sha1,h.sha512)\na(data)\nh.sha256(data)\n',[(4,'SHA-256','hashlib.sha256')]),
 ('PST-TUPLE-05',H+'a,b=(h.sha1,h.sha512,h.sha384)\na(data)\nh.sha256(data)\n',[(4,'SHA-256','hashlib.sha256')]),
 ('PST-TUPLE-06',H+'a,b=(h.sha1,h.sha512)\nh.sha512=unknown\nb(data)\n',[]),
 ('PST-MAC-01',M+'m.digest(key,msg,"SHA-512")\n',[(2,'HMAC-SHA512','hmac.digest')]),
 ('PST-MAC-02',M+H+'m.new(key,msg,digestmod=h.sha512)\n',[(3,'HMAC-SHA512','hmac.new')]),
 ('PST-MAC-03',M+'m.digest(key,msg,"sha512",digest="sha1")\n',[]),
 ('PST-MAC-04',M+'m.digest(key,msg,digest=external)\n',[]),
 ('PST-MAC-05','from fake import digest\ndigest(key,msg,"sha512")\n',[]),
 ('PST-MAC-06',M+'m.digest(key,msg,"sha512",**external)\n',[]),
]
def run(root):
 w=runpy.run_path(str(root/'src/lib/python-flow.py'));rows=[]
 for id,s,e in CASES:
  out=w['analyze_flow'](ast.parse(s),s,'input.py');actual=sorted((x['start']['line'],x['algorithm'],x['resolvedCallee']) for x in out['calls'])
  rows.append(dict(id=id,state='pass' if actual==sorted(e) and not out['limitReached'] else 'fail',expected=sorted(e),observed=actual))
 inputs=[dict(id=i,source=s,language='python',sha256=hashlib.sha256(s.encode()).hexdigest()) for i,s,e in CASES if i in {'PST-LIST-01','PST-TUPLE-01','PST-MAC-01'}]
 q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/field-source-scan.mjs'),str(root),sys.executable],input=json.dumps(inputs).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=root,timeout=60)
 if q.returncode!=0:
  rows.append(dict(id='PST-TYPED',state='fail',expected='3 exact typed scanner projections',observed={'exit':q.returncode}));return rows
 by={x[0]:x[2] for x in CASES}
 for x in json.loads(q.stdout)['files']:
  actual=sorted((y['sourceAnchor']['line'],y['rule'],y['callee']) for y in x['rows'] if y['evidence']=='bound' and y.get('sourceAnchor'))
  expect=sorted(by[x['id']]);good=actual==expect
  if x['id']=='PST-MAC-01':good=good and all(y['assessment']=='inventory-only' and y['fieldAdvice']['scoreCredit']==0 and y['fieldAdvice']['runtimeEvidence']=='not-collected' for y in x['rows'] if y['evidence']=='bound')
  rows.append(dict(id=x['id']+'-TYPED',state='pass' if good else 'fail',expected=expect,observed=actual))
 return rows
if __name__=='__main__':
 root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
 rows=run(root);print(json.dumps(dict(version=1,results=rows,counts={x:sum(r['state']==x for r in rows) for x in ('pass','fail')}),sort_keys=True));raise SystemExit(any(r['state']=='fail' for r in rows))
