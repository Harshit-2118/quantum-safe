"""Aggregate actual trusted release receipts without converting failures to passes."""
import argparse,collections,json,pathlib,sys
p=argparse.ArgumentParser();p.add_argument('--strict',type=pathlib.Path,required=True);p.add_argument('--depth',type=pathlib.Path,required=True);p.add_argument('--baseline-strict',type=pathlib.Path,required=True);p.add_argument('--syntax',type=pathlib.Path,required=True);a=p.parse_args()
s=json.load(open(a.strict));d=json.load(open(a.depth));b=json.load(open(a.baseline_strict));t=json.load(open(a.syntax));rows=[]
def row(id,state,expected,observed):rows.append({'id':id,'state':state,'expected':expected,'observed':observed})
sc=dict(collections.Counter(r['state'] for r in s['results']));bc=dict(collections.Counter(r['state'] for r in b['results']))
assert len({r['id'] for r in s['results']})==len(s['results'])
row('42-10','pass' if t['parserChecks']['pass']>0 and t['parserChecks']['fail']==0 else 'fail','actual supplied TypeScript parser/changed-source syntax checks',t['parserChecks'])
row('42-12','pass' if set(d['counts'])=={'pass'} else 'disputed','all applicable Depth suites executed; retain nonpasses',d['counts'])
row('42-13','pass' if set(sc)=={'pass'} else 'disputed','actual strict installed scoped gate, not alternate credit',{'baseline':bc,'final':sc})
typecheck=next(r for r in s['results'] if r['id']=='typecheck')
row('42-15','pass' if typecheck['state']=='pass' else 'disputed','actual semantic tsc noEmit gate; missing type dependencies remain nonpass',{'state':typecheck['state'],'exit':typecheck.get('exit'),'diagnostics':t.get('typecheck')})
print(json.dumps({'version':1,'rows':rows,'counts':dict(collections.Counter(r['state'] for r in rows))},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state']=='disputed' for r in rows) else 0)
