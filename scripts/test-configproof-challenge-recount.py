#!/usr/bin/env python3
"""Adversarial mutation controls for independent challenge accounting."""
import argparse,copy,importlib.util,json,pathlib
p=argparse.ArgumentParser();p.add_argument('plan',type=pathlib.Path);p.add_argument('rows',type=pathlib.Path);p.add_argument('--receipt',type=pathlib.Path);a=p.parse_args()
spec=importlib.util.spec_from_file_location('configproof_recount',pathlib.Path(__file__).with_name('configproof-challenge-recount.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
plan,expected=m.load_plan(a.plan);base=m.jsonl(a.rows)
# Pair and placement uniqueness use canonical source+dependency bytes; no file-ID credit.
fingerprint=lambda f:json.dumps([f['source'],f['dependencies']],sort_keys=True,ensure_ascii=False)
positives={fingerprint(x['positive']) for x in plan['pairs']}
pairs={(fingerprint(x['positive']),fingerprint(x['negative'])) for x in plan['pairs']}
ambiguous={fingerprint(x['case']) for x in plan['ambiguous']}
status=lambda x:'pass' if x else 'fail'
tests={'plan-unique-pair-bundles':status(len(pairs)>=130 and len(pairs)==len(plan['pairs'])),'plan-unique-positive-bundles':status(len(positives)>=130),'plan-unique-ambiguous-controls':status(len(ambiguous)>=40 and len(ambiguous)==len(plan['ambiguous'])),'plan-js-ts-mix':status({x[1]['language'] for x in expected.values()}=={'javascript','typescript'}),'plan-both-modes-exact-identities':status(len(expected)==2*(2*len(pairs)+len(ambiguous)))}
def t(name, fn, accept=False):
    rows=copy.deepcopy(base);fn(rows)
    try:m.inspect(expected,rows,a.rows);ok=accept
    except (AssertionError,KeyError,TypeError,ValueError):ok=not accept
    tests[name]='pass' if ok else 'fail'
r=next(i for i,row in enumerate(base) if row['observation']['facts'])
dep=next(i for i,row in enumerate(base) if row['dependencySha256s'])
def setrow(q,k,v):q[r][k]=v
def setfact(q,k,v):q[r]['observation']['facts'][0][k]=v
t('valid',lambda q:None,True)
t('order-independent',lambda q:q.reverse(),True)
t('missing-row',lambda q:q.pop())
t('duplicate-row',lambda q:q.append(copy.deepcopy(q[0])))
t('wrong-id',lambda q:setrow(q,'id','invented'))
t('stale-source',lambda q:setrow(q,'sourceSha256','0'*64))
t('wrong-mode',lambda q:setrow(q,'mode','project' if q[r]['mode']=='isolated' else 'isolated'))
t('wrong-kind',lambda q:setrow(q,'kind','ambiguous'))
t('wrong-family',lambda q:setrow(q,'family','fabricated'))
t('wrong-feature',lambda q:setrow(q,'feature','fabricated'))
t('wrong-expectation',lambda q:setrow(q,'expectation','withhold'))
t('wrong-dependency-seal',lambda q:q[dep]['dependencySha256s'][0].__setitem__(1,'0'*64))
t('wrong-call-boundary',lambda q:q[r]['target']['call'].__setitem__(1,0))
t('wrong-selector-boundary',lambda q:q[r]['target']['sel'].__setitem__(0,-1))
t('wrong-domain-config',lambda q:q[r]['target']['config'].__setitem__(0,-1))
t('wrong-domain-category',lambda q:q[r]['target'].__setitem__('category','invented'))
t('wrong-domain-relation',lambda q:q[r]['target'].__setitem__('relation','invented'))
t('duplicate-fact',lambda q:q[r]['observation']['facts'].append(copy.deepcopy(q[r]['observation']['facts'][0])))
t('extra-field-secret',lambda q:setfact(q,'secret','non-sensitive-test-canary'))
t('unsupported-basis-promotion',lambda q:setfact(q,'basis','installed-authenticated'))
t('unsupported-completeness',lambda q:setfact(q,'completeness','runtime-effective'))
t('negative-span',lambda q:setfact(q,'start',-1))
t('reversed-config-span',lambda q:setfact(q,'configEnd',0))
t('non-integer-anchor',lambda q:setfact(q,'anchorStart',True))
t('wrong-matching-count',lambda q:q[r]['observation'].__setitem__('matching',999))
t('wrong-anchored-count',lambda q:q[r]['observation'].__setitem__('anchored',999))
t('wrong-overlap-count',lambda q:q[r]['observation'].__setitem__('overlapping',999))
t('wrong-exact-count',lambda q:q[r]['observation'].__setitem__('exact',999))
t('wrong-semantic-boolean',lambda q:setrow(q,'semantic',not q[r]['semantic']))
t('wrong-exact-boolean',lambda q:setrow(q,'exact',not q[r]['exact']))
t('wrong-anchor-negative',lambda q:setrow(q,'anchorNegative',True))
t('wrong-overlap-negative',lambda q:setrow(q,'overlapNegative',True))
t('unknown-operation',lambda q:setfact(q,'operation','secret-canary'))
t('unknown-operation-kind',lambda q:setfact(q,'operationKind','secret-canary'))
t('unknown-category',lambda q:setfact(q,'category','secret-canary'))
t('unknown-relation',lambda q:setfact(q,'relation','secret-canary'))
fail=sum(v=='fail' for v in tests.values())
receipt={'tests':tests,'checks':len(tests),'pass':len(tests)-fail,'fail':fail}
if a.receipt:a.receipt.write_text(json.dumps(receipt,sort_keys=True)+'\n',encoding='utf8')
print(json.dumps(receipt,sort_keys=True));raise SystemExit(bool(fail))
