"""Replay disputes independently at the ordinary source-inventory entry point.

Run only after a first-look challenge receipt was sealed. The reviewer does
not read production source changes during scoring. Per-case eligibility and
taxonomy expectations are copied verbatim from the prior sealed plan.
"""
import argparse, hashlib, importlib.util, json, pathlib, sys
P=pathlib.Path
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checkout',type=P,required=True);p.add_argument('--mode',choices=['isolated','project'],required=True)
    p.add_argument('--prior-rows',type=P,required=True);p.add_argument('--output-dir',type=P,required=True)
    p.add_argument('--plan',type=P,default=P(__file__).with_name('jsproof-challenge-plan.json'))
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location('sealed_challenge_runner',P(__file__).with_name('jsproof-challenge-runner.py'))
    runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
    cases={c['id']:c for c in runner.read_plan(a.plan)}
    prior_raw=a.prior_rows.read_bytes();prior={r['id']:r for r in map(json.loads,prior_raw.splitlines())}
    assert set(prior)==set(cases) and all(r['mode']==a.mode for r in prior.values())
    # Selector-only disputes must be retained even if strict semantic score
    # passed. Unknown controls with zero facts are not automatically losses.
    dispute=[r['id'] for r in prior.values() if r['strict'] is not True or r['selector'] is False or r.get('role') is False]
    subset=[cases[id] for id in dispute];a.output_dir.mkdir(exist_ok=False,parents=True)
    if not subset:
        print(json.dumps({'scope':'no-disputes','priorSha256':sha(prior_raw),'cases':0,'exit':0}));return 0
    result=[];batches=[]
    for i,group in enumerate(runner.partition(subset),1):
        by,receipt=runner.run_batch(a.checkout.resolve(),a.output_dir.resolve(),a.mode,group,i);batches.append(receipt)
        for c in group:
            new=runner.score(c,by,a.mode,'dispute-replay');old=prior[c['id']]
            # IDs of facts and coordinates are path/source stable. Compare
            # actual observed native receipts, rather than just counts.
            keys=('strict','normalized','selector','status','reasons','factCount','available','observed')
            matched=all(new[k]==old[k] for k in keys)
            result.append(dict(id=c['id'],same=matched,previous={k:old[k] for k in keys},replay={k:new[k] for k in keys},sourceSha256=c['sha256']))
    runner.write_rows(a.output_dir/'rows.jsonl',result)
    receipt=dict(scope='first-look-dispute-replay',mode=a.mode,priorSha256=sha(prior_raw),planSha256=runner.PLAN_SHA,cases=len(result),reproduced=sum(r['same'] for r in result),batches=batches,rowsSha256=sha((a.output_dir/'rows.jsonl').read_bytes()))
    (a.output_dir/'summary.json').write_text(json.dumps(receipt,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in receipt.items() if k!='batches'},sort_keys=True))
    return 0 if receipt['reproduced']==len(result) else 2
if __name__=='__main__':raise SystemExit(main())
