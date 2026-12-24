"""Independent malformed receipt controls using only sanitized scoring output."""
import argparse,copy,json,pathlib,runpy,sys
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);p.add_argument('--score',required=True,type=P);p.add_argument('--breakdowns',required=True,type=P);a=p.parse_args()
f=a.checkout.resolve()/'scripts/xxl-accuracy-integration.py';m=runpy.run_path(str(f)) if f.is_file() else {};s=json.load(open(a.score));b=json.load(open(a.breakdowns));rows=[]
def reject(f):
 try:f();return False
 except (ValueError,KeyError,TypeError):return True
def add(id,expected,run):
 try:ok=run() if m else False
 except Exception:ok=False
 rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expected,'observed':'rejected or exact positive accepted' if ok else 'contract absent or failed','mode':'synthetic'})
def mutate(fun):
 x=copy.deepcopy(s);fun(x);return reject(lambda:m['challenge_audit'](x,b))
add('AUDIT-positive','unchanged exact sanitized score reconciles all cases',lambda:bool(m['challenge_audit'](s,b)['phases']))
add('AUDIT-denominator','mutated case denominator rejected',lambda:mutate(lambda x:x['first']['perCase'][0].update(eligible=999)))
add('AUDIT-duplicate-case','duplicate match/case row rejected',lambda:mutate(lambda x:x['first']['perCase'].append(x['first']['perCase'][0])))
add('AUDIT-slice-drift','per-language total drift rejected even when ratio corrected',lambda:mutate(lambda x:x['first']['metricRows'][0].update(tp=0,fp=0,fn=0,eligible=0,precision=None,recall=None,f1=None)))
add('AUDIT-exposure','answer-open event before first prediction rejected',lambda:mutate(lambda x:x['exposure']['events'].__setitem__(slice(0,4),['labels-sealed','answers-opened','baseline-predictions-sealed','first-predictions-sealed'])))
def family_drift():
 y=copy.deepcopy(b);r=y['rows'][0];r['families'][next(iter(r['families']))]['tp']+=1
 return reject(lambda:m['challenge_audit'](s,y))
add('AUDIT-family-drift','family table inconsistent with exact aggregate rejected',family_drift)
add('AUDIT-private-export','a claimed private answer export invalidates this public audit contract',lambda:mutate(lambda x:x.update(privateAnswersExported=True)))
add('AUDIT-gate-false-green','pass state with nonzero process exit rejected',lambda:reject(lambda:m['gates']({'results':[{'id':'native','state':'pass','exit':1}]})))
add('AUDIT-gate-duplicate','duplicate gate IDs rejected rather than overwritten',lambda:reject(lambda:m['gates']({'results':[{'id':'native','state':'pass','exit':0},{'id':'native','state':'pass','exit':0}]})))
print(json.dumps({'version':1,'results':rows,'counts':{x:sum(r['state']==x for r in rows) for x in ['pass','fail','skip']}},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)
