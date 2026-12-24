import argparse,copy,json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from label_contract import *
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--public',type=P);p.add_argument('--labels',type=P);a=p.parse_args()
results=[]
def check(id,e,fn):
 try:o=fn();s='pass' if e==o else 'fail'
 except ValueError as err:o=str(err);s='pass' if e==o else 'fail'
 except Exception as err:o=type(err).__name__;s='fail'
 results.append({'id':id,'state':s,'expected':str(e),'observed':str(o)})
check('02-01',True,lambda:fact_class('digest','bound-static','definite-static',family='SHA-256')['operation'])
check('02-02',False,lambda:fact_class('declaration','declaration','definite-static')['operation'])
check('02-03',False,lambda:fact_class('factory','bound-static','definite-static',family='AES')['parameterKnown'])
# Source labels bind a provider from syntax, not identifier spelling; actual sealed controls below verify negative case presence.
check('02-04',(False,True),lambda:(fact_class('digest','bound-static','definite-static',family='SHA-256',authority='local-lookalike')['operation'],fact_class('digest','bound-static','definite-static',family='SHA-256')['operation']))
check('02-05','test-body',lambda:fact_class('digest','bound-static','possible',context='test-body',family='SHA-256')['context'])
check('02-06',(True,False),lambda:(lambda x:(x['configuration'],x['deployed']))(fact_class('configuration','configured-policy','possible',family='AES')))
check('02-07',True,lambda:fact_class('digest','bound-static','possible',family='SHA-256')['potential'])
check('02-08',(True,False),lambda:(lambda r:(r['sourceOperation'],r['operation']))(fact_class('digest','bound-static','possible',family='SHA-256',reachability='unreachable')))
check('02-09',True,lambda:fact_class('factory','unsupported','unavailable')['uncertain'])
check('02-10',(64,True),lambda:(len(opaque_id('x',1,1,1,'digest')),opaque_id('x',1,1,1,'digest')!=opaque_id('x',1,1,1,'mac')))
check('02-11','span-surrogate',lambda:utf16_position('😀x\n',1,2))
check('02-12','missing-negative-rationale',lambda:require_rationale('negative',' '))
check('02-13','missing-unknown-rationale',lambda:require_rationale('unknown',''))
check('02-14',{'unique':2,'duplicate':2,'conflicts':1},lambda:(lambda x:deduplicate_labels([x,x,dict(x,disposition='unknown'),dict(x,role='mac')]))({'source':'s','line':1,'column':1,'role':'digest','disposition':'eligible'}))
check('02-15',['x'],lambda:label_consensus({'x':'unknown'},{'x':'eligible'})['unresolved'])
check('02-16',['a'],lambda:amendment({'a':'unknown','b':'negative'},{'a':'eligible','b':'negative'},'old','new','adjudication')['changedIds'])
check('02-17','premature-answer-access',lambda:exposure_log(['labels-sealed','answers-opened']))
if a.public and a.labels:
 raw=a.public.read_bytes(); lab=a.labels.read_bytes();r=sealed(raw,lab);plan=json.loads(raw);labels=json.loads(lab);by={x['id']:x for x in labels['labels']}
 check('02-18',169,lambda:r['uniqueContentSets'])
 for num,lang in zip(range(19,24),('python','javascript','typescript','java','go')):
  check(f'02-{num}',9 if lang=='go' else 40,lambda lang=lang:r['byLanguage'][lang])
 # Cross-language expectation equivalence without inventing a runtime transition.
 def has_equivalent():
  langs=collections.defaultdict(set)
  for c in plan['cases']:
   for f in by[c['id']]['expectedFacts']:
    if f['family']=='SHA-256':langs[f['family']].add(c['language'])
  return len(langs['SHA-256'])
 check('02-24',5,has_equivalent)
 check('02-25',True,lambda:any(x['disposition']=='negative' and any(w in x['reason'] for w in ('lookalike','counterfeit','local')) for x in labels['labels']))
 check('02-26',34,lambda:sum(x['disposition']=='negative' and not x['expectedFacts'] for x in labels['labels']))
 check('02-27',True,lambda:r['planSha256']=='c141cb77dc7a6c4eb2ae228e9fa64de41d941ebaa4bd8b2b0d68d1c46dda765f' and r['labelSha256']=='5239901a4a0d7e91e06fa361758fffc427d7a24868f1986a54d050658a83a2ec')
else:
 r=None
 for num in range(18,28):results.append({'id':f'02-{num}','state':'skip','expected':'sealed source-first plan required','observed':'not provided'})
print(json.dumps({'version':1,'results':results,'seal':r,'summary':dict(collections.Counter(x['state'] for x in results))},sort_keys=True));raise SystemExit(any(x['state']=='fail' for x in results))
