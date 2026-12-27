#!/usr/bin/env python3
"""Independent reconciliation invariants and contrary controls; no target execution."""
import argparse,collections,copy,hashlib,importlib.util,json,sys
from pathlib import Path
P=Path(__file__).with_name('jsbench-source-reconcile.py')
S=importlib.util.spec_from_file_location('jsbench_reconcile',P); m=importlib.util.module_from_spec(S);S.loader.exec_module(m)
def rows(p):return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines()]
def must(condition):
    if not condition:raise AssertionError('assertion failed')
def fails(fn):
    try:fn()
    except (ValueError,KeyError):return
    raise AssertionError('corruption accepted')
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--input',type=Path,required=True);ap.add_argument('--first',type=Path,required=True);ap.add_argument('--review',type=Path,required=True);a=ap.parse_args()
    first=m.index(rows(a.first/'detail-jsbench-source-sites.jsonl'))
    old=m.index(rows(a.input/'history/detail-v3-labels.jsonl'))
    prior=m.index(rows(a.input/'prior/detail-jsproof-feasibility.jsonl'))
    review=m.index(rows(a.review/'detail-jsbench-source-review.jsonl'))
    proposals=m.index(rows(a.review/'detail-jsbench-source-proposals.jsonl'))
    tests={}; assertions=0
    def test(name,fn):
        nonlocal assertions
        try:fn();tests[name]='pass';assertions+=1
        except Exception as e:tests[name]='fail';print(name,type(e).__name__,str(e),file=sys.stderr)
    k='V3-R12-0127';r=first[k];label=old[k];previous=prior[k]
    test('categories-all-identities',lambda:must(all(m.category(x,old[k])==prior[k]['category'] for k,x in first.items())))
    test('full-legacy-label-partition',lambda:must(len(old)==479 and sum(x['inclusion']=='eligible' for x in old.values())==315 and set(first)==set(review)==set(prior) and len(first)==123))
    test('independent-source-support-four',lambda:must(sum(x['sourceReference'] is not None for x in review.values())==4))
    test('metadata-unavailable-not-source-match',lambda:must(all(x['sourceReference'] is None for x in review.values() if x['independentCategoryRule']!='single-ast')))
    test('strict-reference-unchanged',lambda:must(all(r['reference']=={f:old[k][f] for f in ('provider','operation','family','role','evidenceTier')} for k,r in review.items())))
    test('one-context-role-proposal',lambda:must(review[k]['sourceReference']['role']=='comparison' and review[k]['reference']['role']=='verification' and sum(x['field']=='role' for x in proposals.values())==1))
    test('caller-provider-split-proposals',lambda:must(sum(x['field']=='provider/caller/request' for x in proposals.values())==57 and all(not p['legacyMutation'] and p['status']=='pending-human-review' for p in proposals.values())))
    test('all-proposals-counterexamples',lambda:must(all(p['counterexample'] and p['reproducibleCheck'] and p['sourceSha256'] for p in proposals.values())))
    test('stable-proposal-ids',lambda:must(all(p==proposals[p['id']] for k,r in first.items() for p in m.review(r,old[k],prior[k])[1])))
    test('source-reference-role-adapter-trace',lambda:must(review[k]['sourceReference']['basis']=='independent-first-seal-source-tuple' and review[k]['sourceReference']['rawTuple']['family']=='generic-compare'))
    test('forged-source-hash-rejected',lambda:fails(lambda:m.review({**r,'sourceSha256':'0'*64},label,previous)))
    test('foreign-file-reference-rejected',lambda:fails(lambda:m.review(r,{**label,'file':'R11'},previous)))
    test('selector-span-tamper-rejected',lambda:fails(lambda:m.review(r,{**label,'anchorStart':label['anchorStart']+1},previous)))
    test('ineligible-label-tamper-rejected',lambda:fails(lambda:m.review(r,{**label,'inclusion':'unknown'},previous)))
    test('split-borrow-rejected',lambda:fails(lambda:m.review(r,label,{**previous,'split':'replication'})))
    test('provider-authority-fabrication-rejected',lambda:fails(lambda:m.source_reference({**r,'providerAuthority':'authenticated-package'})))
    test('generic-family-upgrade-rejected',lambda:fails(lambda:m.source_reference({**r,'family':'AES'})))
    test('nonexact-call-tamper-rejected',lambda:fails(lambda:m.source_reference({**r,'exactCallSelector':False})))
    test('duplicate-id-rejected',lambda:fails(lambda:m.index([r,r])))
    test('duplicate-json-key-rejected',lambda:fails(lambda:json.loads('{"x":1,"x":2}',object_pairs_hook=m.unique_obj)))
    test('authority-never-qualified',lambda:must(all(x['authenticatedAuthority']=='not-established' and x['endpointDecisions']['packageAuthority']=='unavailable' for x in review.values())))
    test('original-exposure-explicit',lambda:must(all('post-source-first-seal' in x['exposure'] for x in review.values())))
    test('no-automatic-approval',lambda:must(all(x['humanReview']=='pending' for x in review.values()) and all(x['status']=='pending-human-review' for x in proposals.values())))
    count=sum(x=='pass' for x in tests.values());print(json.dumps({'suite':'source-reconcile','tests':tests,'checks':count,'assertions':assertions,'total':len(tests)},sort_keys=True))
    if count!=len(tests):sys.exit(1)
if __name__=='__main__':main()
