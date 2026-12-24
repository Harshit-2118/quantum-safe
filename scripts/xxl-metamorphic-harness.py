"""Source-first synthetic differential harness helpers.

No target module is imported or executed. Source plans, independent label
multisets and measured predictions are separate. AST normalization is only
a duplicate audit; it is not proof that arbitrary programs are equivalent.
"""
import ast,collections,hashlib,json,random,subprocess
def canonical(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def _source(s):
 if type(s)is not str or not s or len(s.encode('utf8'))>64*1024:raise ValueError('synthetic source budget')
 return s
def seeded_variants(seed,count):
 if type(seed)is not int or not 0<=seed<=2**32-1 or type(count)is not int or not 1<=count<=128:raise ValueError('seed or count cap')
 r=random.Random(seed)
 out=[]
 for i in range(count):
  alias=f'provider_{r.randrange(1,10**8)}';padding=r.randrange(0,4);wrap=bool(r.randrange(2))
  body=f'def operation(data):\n return {alias}.sha256(data)\n' if wrap else f'{alias}.sha256(data)\n'
  source=f'import hashlib as {alias}\n'+'\n'*padding+body
  out.append({'variant':i+1,'alias':alias,'padding':padding,'wrap':wrap,'source':source,'expected':[['hashlib','SHA-256','digest']]})
 return out
def deduplicate_python(sources):
 if type(sources)is not list or not 0<len(sources)<=256:raise ValueError('source roster cap')
 seen={};unique=[];duplicates=[];rejected=[]
 for s in sources:
  try:
   _source(s);source_digest=digest(s);tree=ast.parse(s);tree_digest=digest(ast.dump(tree,include_attributes=False))
  except (ValueError,TypeError,SyntaxError,UnicodeError,RecursionError,MemoryError):
   rejected.append({'index':len(unique)+len(duplicates)+len(rejected),'reason':'source-or-parser-rejected'});continue
  if tree_digest in seen:duplicates.append({'sourceDigest':source_digest,'canonicalSourceDigest':seen[tree_digest],'astDigest':tree_digest})
  else:seen[tree_digest]=source_digest;unique.append({'sourceDigest':source_digest,'astDigest':tree_digest})
 return {'unique':unique,'duplicates':duplicates,'rejected':rejected}
def _facts(rows):
 if type(rows)is not list or len(rows)>4096:raise ValueError('fact roster cap')
 for row in rows:
  if not isinstance(row,(tuple,list)) or len(row)!=3 or any(type(v)is not str or not 1<=len(v)<=128 for v in row):raise ValueError('invalid closed fact shape')
 return collections.Counter(tuple(x) for x in rows)
def _relation(a,b):return 'same' if _facts(a)==_facts(b) else 'different'
def mutant_disposition(id,declared,label_before,label_after,pred_before,pred_after):
 if type(id)is not str or not 1<=len(id)<=128 or declared not in ('same','different'):raise ValueError('identity or relation')
 independent=_relation(label_before,label_after)
 if independent!=declared:raise ValueError('independent semantic oracle contradicts declared transform')
 actual=_relation(pred_before,pred_after)
 exact=_facts(label_before)==_facts(pred_before) and _facts(label_after)==_facts(pred_after)
 state=('invariant-held' if declared=='same' else 'killed') if exact else 'survived'
 return {'id':id,'declared':declared,'actual':actual,'state':state,'exact':exact,'firstPredictionDigest':digest([pred_before,pred_after]),'oracleDigest':digest([label_before,label_after])}
def minimize_lines(source,predicate,*,budget=64):
 _source(source)
 if type(budget)is not int or not 1<=budget<=256 or not callable(predicate):raise ValueError('minimization cap')
 if not predicate(source):raise ValueError('initial case does not reproduce')
 lines=source.splitlines(keepends=True);attempts=0;index=0
 while index<len(lines) and attempts<budget:
  trial=lines[:index]+lines[index+1:];attempts+=1
  if trial and predicate(''.join(trial)):lines=trial;index=0
  else:index+=1
 return {'source':''.join(lines),'attempts':attempts,'budgetExhausted':index<len(lines)}
def seal_plan(plan):
 if type(plan)is not list or not 1<=len(plan)<=256:raise ValueError('plan cap')
 ids=set()
 for x in plan:
  if type(x)is not dict or set(x)!={'id','source'} or type(x['id'])is not str or not x['id'] or x['id'] in ids:raise ValueError('invalid plan')
  _source(x['source']);ids.add(x['id'])
 return digest(plan)
def check_plan(plan,expected):
 if seal_plan(plan)!=expected:raise ValueError('fixture digest mismatch')
 return True
def classify_process(argv,timeout):
 # Only caller-owned trusted test command, never target or fixture execution.
 if type(timeout) not in (int,float) or not 0<timeout<=10:raise ValueError('timeout cap')
 try:q=subprocess.run(argv,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=timeout)
 except subprocess.TimeoutExpired:return {'state':'timeout','exit':None}
 except OSError:return {'state':'unavailable','exit':None}
 return {'state':'pass' if q.returncode==0 else 'fail','exit':q.returncode}
def quarantine_invariant(id,declared,label_before,label_after):
 actual=_relation(label_before,label_after)
 if declared not in ('same','different') or declared==actual:raise ValueError('no conflicting invariant')
 return {'id':id,'state':'quarantined','declared':declared,'oracle':actual,'eligible':False,'oracleDigest':digest([label_before,label_after]),'reason':'independent oracle contradicts inferred invariant'}
def promote_failure(previous,disposition):
 if type(previous)is not list or len(previous)>=256 or disposition.get('state')!='survived' or any(x.get('id')==disposition.get('id') for x in previous):raise ValueError('invalid failure promotion')
 return [*previous,{k:disposition[k] for k in ('id','declared','actual','state','firstPredictionDigest','oracleDigest')}]
