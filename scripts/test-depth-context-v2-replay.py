"""Reproduce frozen v2 purpose context and replay candidate on same approved anchors."""
import argparse,collections,hashlib,json,pathlib,runpy,zipfile
P=pathlib.Path
parser=argparse.ArgumentParser()
for name in ('base-root','index','labels','sources-zip','receipt','expected-metrics','output'):
 parser.add_argument('--'+name,type=P,required=True)
args=parser.parse_args()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
index=json.loads(args.index.read_bytes())
labels=json.loads(args.labels.read_bytes())['labels']
sources={}
with zipfile.ZipFile(args.sources_zip) as z:
 for row in index['rows']:
  raw=z.read(row['path']);assert hashlib.sha256(raw).hexdigest()==row['sha256']
  sources[row['sha256']]=raw.decode()
receipt=json.loads(args.receipt.read_bytes())
candidate_root=P(__file__).resolve().parents[1]
old=runpy.run_path(str(args.base_root/'scripts/closure-evaluation.py'))['context_measure'](labels,receipt,sources)
new=runpy.run_path(str(candidate_root/'scripts/closure-evaluation.py'))['context_measure'](labels,receipt,sources)
assert old==json.loads(args.expected_metrics.read_bytes())['context']
assert old['eligibleSourceContextLabels']==new['eligibleSourceContextLabels']==138
prior={r['sourceLabelId']:r for r in old['rows']}
changed=[{'id':r['sourceLabelId'],'before':prior[r['sourceLabelId']]['actual'],'after':r['actual'],'expected':r['expected'],'state':r['state']} for r in new['rows'] if prior[r['sourceLabelId']]['actual']!=r['actual']]
# Under the frozen same-anchor receipt, all positive test-context classifications
# are matched to eligible labels. This is not population precision or recall.
unmatched_positive=sum(v for k,v in new['actualContexts'].items() if k!='unknown')-new['counts'].get('match',0)
assert unmatched_positive==0
out={'version':1,'fidelity':'source-only replay on exact approved historical native receipt','before':old,'after':new,'changed':changed,'unmatchedPositiveContextsOnReceipt':unmatched_positive,'sourceIndexSha256':sha(args.index),'sourceArchiveSha256':sha(args.sources_zip),'labelSha256':sha(args.labels),'historicalReceiptSha256':sha(args.receipt),'expectedMetricsSha256':sha(args.expected_metrics),'workerSha256':sha(candidate_root/'scripts/closure-context.py'),'scope':'Frozen original 138 context labels and detected bound anchors; unchanged denominator, source-only contextual hypothesis, no purpose/deployment/runtime claim.'}
assert not args.output.exists()
args.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
print(json.dumps({'before':old['counts'],'after':new['counts'],'changed':len(changed),'unmatchedPositiveContextsOnReceipt':unmatched_positive},sort_keys=True))
