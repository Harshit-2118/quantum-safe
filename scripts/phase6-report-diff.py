"""Bounded offline report differential; receipts are local-only raw data.
Use the original schema and pinned identities. No detector, mapping or scoring changes.
Exit 0 equal, 1 delta, 2 invalid evidence, 3 unavailable prerequisite/outcome.
"""
import argparse,base64,collections,datetime,hashlib,json,math,re,sys
from pathlib import Path
CAP=16*1024*1024
SCHEMAS={'ordinary':'inventory-1.13.schema.json','optional':'recovery-source-v1.schema.json','aggregate':'scale-coverage-1.0.schema.json'}
IDENTITY_KEYS={'tree','fixture','root','runtime','command','mode','schema'}
RECEIPT_KEYS={'version','identity','exit','raw','rawSha256','semanticSha256','volatileSha256'}
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate-json-field')
  d[k]=v
 return d
def reject(x):raise ValueError('non-finite-number')
def parse(raw):
 if not raw or len(raw)>CAP:raise ValueError('raw-budget')
 x=json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_constant=reject)
 stack=[(x,0)];n=0
 while stack:
  obj,depth=stack.pop();n+=1
  if depth>64 or n>300000:raise ValueError('object-budget')
  if isinstance(obj,dict):stack.extend((v,depth+1) for v in obj.values())
  elif isinstance(obj,list):stack.extend((v,depth+1) for v in obj)
  elif type(obj) is float and not math.isfinite(obj):raise ValueError('non-finite-number')
 return x
def check_identity(i):
 if type(i) is not dict or set(i)!=IDENTITY_KEYS or any(type(v) is not str or not v or len(v)>250 for v in i.values()):raise ValueError('identity-shape')
 if i['schema'] not in SCHEMAS:raise ValueError('schema-kind')
 for key in ('tree','fixture','root','runtime','command'):
  if not re.fullmatch('[a-f0-9]{64}',i[key]):raise ValueError('identity-digest')
def normalize(raw,kind,schema_root):
 x=parse(raw)
 try:import jsonschema
 except ImportError:raise RuntimeError('missing-jsonschema')
 name=SCHEMAS[kind];p=Path(schema_root)/name
 if not p.is_file():raise RuntimeError('missing-original-schema')
 s=parse(p.read_bytes())
 try:jsonschema.Draft7Validator(s).validate(x)
 except jsonschema.ValidationError as e:raise ValueError('schema-invalid:'+sha(canon(list(e.absolute_path))))
 v={}
 if kind=='ordinary' and 'generatedAt' in x:
  ts=x['generatedAt']
  if not isinstance(ts,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',ts):raise ValueError('generatedAt-type')
  datetime.datetime.fromisoformat(ts.replace('Z','+00:00'))
  v['/generatedAt']=ts;x={k:v for k,v in x.items() if k!='generatedAt'}
 return x,v
def capture(i,raw,exit,schema_root):
 check_identity(i)
 if type(exit) is not int:raise ValueError('exit-type')
 if exit not in (0,2):raise RuntimeError('unavailable-or-nonaccepted-exit')
 data,volatile=normalize(raw,i['schema'],schema_root)
 return dict(version=1,identity=i,exit=exit,raw=base64.b64encode(raw).decode(),rawSha256=sha(raw),semanticSha256=sha(canon(data)),volatileSha256=sha(canon(volatile)))
def validate(r,i,schema_root):
 check_identity(i)
 if type(r) is not dict or set(r)!=RECEIPT_KEYS or type(r['version']) is not int or r['version']!=1 or r['identity']!=i:raise ValueError('receipt-identity')
 if type(r['raw']) is not str or len(r['raw'])>(CAP*4//3+8):raise ValueError('raw-budget')
 try:raw=base64.b64decode(r['raw'],validate=True)
 except Exception:raise ValueError('raw-base64') from None
 fresh=capture(i,raw,r['exit'],schema_root)
 if fresh!=r:raise ValueError('receipt-hash-or-normalization')
 return normalize(raw,i['schema'],schema_root)[0]
def deltas(a,b):
 changes=[];more=0
 def add(path,kind,x=None,y=None):
  nonlocal more
  item={'pathSha256':sha(canon(path)),'kind':kind}
  if x is not None:item['beforeSha256']=sha(canon(x))
  if y is not None:item['afterSha256']=sha(canon(y))
  if len(changes)<128:changes.append(item)
  else:more+=1
 def visit(x,y,p):
  if type(x) is not type(y):add(p,'type',x,y);return
  if isinstance(x,dict):
   for k in sorted(set(x)|set(y)):
    if k not in x:add(p+[k],'added',y=y[k])
    elif k not in y:add(p+[k],'dropped',x=x[k])
    else:visit(x[k],y[k],p+[k])
  elif isinstance(x,list):
   a=collections.Counter(sha(canon(v)) for v in x);b=collections.Counter(sha(canon(v)) for v in y)
   if a!=b:add(p,'multiset',dict(a),dict(b))
   if len(x)!=len(y):add(p,'length',len(x),len(y))
   for i,(l,r) in enumerate(zip(x,y)):visit(l,r,p+[i])
  elif x!=y:add(p,'value',x,y)
 visit(a,b,[])
 return changes,more
def compare(a,b,ia,ib,schema_root):
 try:
  values=[];errors=[]
  for r,i in ((a,ia),(b,ib)):
   try:values.append(validate(r,i,schema_root))
   except RuntimeError as e:errors.append((3,str(e)));values.append(None)
   except (ValueError,KeyError,TypeError,RecursionError,UnicodeError) as e:errors.append((2,str(e)[:120]));values.append(None)
  if errors:
   code,reason=min(errors,key=lambda x:x[0])
   return dict(state='invalid' if code==2 else 'unavailable',exit=code,reason=reason)
  x,y=values
  # Only tree differs across reviewed builds; roots, fixture and command identity cannot be masked.
  if any(ia[k]!=ib[k] for k in IDENTITY_KEYS if k!='tree'):raise ValueError('incomparable-inputs')
  delta,more=deltas(x,y);exitdelta=a['exit']!=b['exit']
  return dict(state='delta' if delta or more or exitdelta else 'equal',exit=1 if delta or more or exitdelta else 0,changes=delta,truncated=more,exitDelta=exitdelta,beforeRaw=a['rawSha256'],afterRaw=b['rawSha256'],beforeSemantic=a['semanticSha256'],afterSemantic=b['semanticSha256'],beforeVolatile=a['volatileSha256'],afterVolatile=b['volatileSha256'])
 except RuntimeError as e:return dict(state='unavailable',exit=3,reason=str(e))
 except (ValueError,KeyError,TypeError,RecursionError,UnicodeError) as e:return dict(state='invalid',exit=2,reason=str(e)[:120])
def main():
 p=argparse.ArgumentParser();p.add_argument('--baseline',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--baseline-identity',type=Path,required=True);p.add_argument('--candidate-identity',type=Path,required=True);p.add_argument('--schemas',type=Path,required=True);a=p.parse_args()
 try:r=compare(parse(a.baseline.read_bytes()),parse(a.candidate.read_bytes()),parse(a.baseline_identity.read_bytes()),parse(a.candidate_identity.read_bytes()),a.schemas)
 except (ValueError,OSError,RecursionError) as e:r=dict(state='invalid',exit=2,reason=type(e).__name__)
 print(json.dumps(r,sort_keys=True,separators=(',',':')));return r['exit']
if __name__=='__main__':raise SystemExit(main())
