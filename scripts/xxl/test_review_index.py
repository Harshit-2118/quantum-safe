"""Distinct reviewer index check after trusted original archive validation."""
import argparse,csv,json,pathlib,sys
p=argparse.ArgumentParser();p.add_argument('--evidence',type=pathlib.Path,required=True);p.add_argument('--review-plan',type=pathlib.Path,required=True);a=p.parse_args()
doc=(a.evidence/'REVIEW.md').read_text();plan=json.load(open(a.review_plan))
ledger=[json.loads(l) for l in (a.evidence/'tasks.jsonl').read_text().splitlines() if l]
ids={r['id'] for r in ledger};sample=plan.get('sample',[]);flags=plan.get('reviewAll',[])
ok=len(ids)==1134 and bool(sample) and len(sample)==len(set(sample)) and set(sample+flags)<=ids and all(name in doc for name in ('REPLAY.md','LIMITS.md','tasks.jsonl','batches.jsonl','metrics.jsonl','gates.jsonl')) and 'review pending' in doc.lower()
print(json.dumps({'version':1,'rows':[{'id':'42-27','state':'pass' if ok else 'fail','sampleCount':len(sample),'flaggedCount':len(flags),'taskCount':len(ids)}]},sort_keys=True));sys.exit(not ok)
