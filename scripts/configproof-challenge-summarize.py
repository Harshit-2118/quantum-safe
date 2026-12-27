#!/usr/bin/env python3
"""Package compact redacted evidence, never synthetic source bytes or raw logs."""
import argparse,collections,hashlib,json,pathlib,shutil
p=argparse.ArgumentParser();p.add_argument('checkpoints',type=pathlib.Path);p.add_argument('evidence',type=pathlib.Path);p.add_argument('handoff',type=pathlib.Path);a=p.parse_args()
root=a.checkpoints;out=a.evidence
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
write=lambda p,rows:p.write_bytes((''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in rows)).encode())
plan=root/'configproof-challenge-plan.json';assert sha(plan)=='90aac7ade6e196a81d30c65eac608f989825e9fad6b95007666803094dfc73b2'
first=root/'configproof-challenge-first';post=root/'configproof-challenge-post'
summaries={x:json.loads((d/'summary.json').read_bytes()) for x,d in [('first',first),('post',post)]}
slices=[]
for phase,d in [('first',first),('post',post)]:
    f=d/f'detail-configproof-challenge-{phase}.jsonl'
    shutil.copyfile(f,out/f.name)
    rows=[json.loads(l) for l in f.read_text(encoding='utf8').splitlines()]
    assert len(rows)==summaries[phase]['placements']==670
    counts=collections.defaultdict(collections.Counter)
    for r in rows:
        group=(r['mode'],r['language'],r['kind'],r['expectation'])
        counts[group]['n']+=1
        for k in ('semantic','exact','coordinate','privacy','anchorNegative','overlapNegative'):
            counts[group][k]+=int(bool(r[k]) and not r['error'])
    for (mode,language,kind,expectation),c in sorted(counts.items()):
        slices.append(dict(phase=phase,mode=mode,language=language,kind=kind,expectation=expectation,**c,precision=None,recall=None,f1=None,scope='targeted synthetic controls; non-exhaustive FP denominator'))
for f in (root/'configproof-challenge-recount-post').glob('detail-*.jsonl'):shutil.copyfile(f,out/f.name)
shutil.copyfile(root/'detail-configproof-challenge-post-review-v2.jsonl',out/'detail-configproof-challenge-review.jsonl')
shutil.copyfile(root/'detail-configproof-challenge-first-review.jsonl',out/'detail-configproof-challenge-review-first.jsonl')
shutil.copyfile(root/'detail-configproof-challenge-post-review.jsonl',out/'detail-configproof-challenge-review-initial-post.jsonl')
write(out/'detail-configproof-challenge-slices.jsonl',slices)
receipts={
 'geometry':root/'configproof-challenge-geometry-post.json',
 'lifetime-first-exposed':root/'configproof-challenge-lifetime-first.json',
 'lifetime-post':root/'configproof-challenge-lifetime-post.json',
 'tamper-post-initial-schema':root/'configproof-challenge-recount-tests-post-first-schema.json',
 'tamper-post':root/'configproof-challenge-recount-tests-post.json',
 'cli-post':root/'configproof-challenge-cli-post.json',
}
for name,f in receipts.items():
    j=json.loads(f.read_bytes())
    # all carry sanitized source SHA/coordinate/finite counts; no raw observations or source strings.
    write(out/f'detail-configproof-challenge-{name}.jsonl',[{k:v for k,v in j.items() if k not in ('rows','detail')},*j.get('rows',j.get('detail',[]))])
scripts=pathlib.Path(__file__).parent
suite_files=['configproof-challenge-author.py','configproof-challenge-native.mjs','configproof-challenge-recount.py','configproof-challenge-review.py','configproof-challenge-summarize.py','test-configproof-challenge-recount.py','test-configproof-challenge-geometry.mjs','test-configproof-challenge-lifetime.mjs','test-configproof-challenge-cli.mjs']
manifest={'planSha256':sha(plan),'planCounts':summaries['first']['counts'],'pairUniquePositiveBundles':136,'challengeSynthetic':'authored independent source-only plan; post-exposure assembly; not human evaluation','sourceIncluded':False,'firstAnalyzer':summaries['first']['analyzerSha256'],'postAnalyzer':summaries['post']['analyzerSha256'],'firstRowsSha256':sha(first/'detail-configproof-challenge-first.jsonl'),'postRowsSha256':sha(post/'detail-configproof-challenge-post.jsonl'),'suiteSha256s':{x:sha(scripts/x) for x in suite_files},'firstStats':{k:v for k,v in summaries['first'].items() if k!='tests'},'postStats':{k:v for k,v in summaries['post'].items() if k!='tests'},'receiptSha256s':{k:sha(v) for k,v in receipts.items()},'residuals':'Original oracle preserved. Of 86 frozen-positive exact losses across two modes, 80 lacked a known WebCrypto algorithm name, four used an invalid HMAC hash option, two confused CTR counter length with key length; no valid explicit purpose regression established from those controls. 6 exact transitions recovered (2 requiredClaims positive +4 ambiguous withhold). Valid named algorithm targeted lifetime controls are separate and pass. First independent recount rejected evolved closed categories; recounter vocabulary updated to actual schema without changing oracle. Nested outer whole-overlap false while exact-anchor negative true; no effective/runtime or installed identity claims.'}
write(out/'detail-configproof-challenge-manifest.jsonl',[manifest])
handoff={'manifest':manifest,'nativeTestsFirst':summaries['first']['tests'],'nativeTestsPost':summaries['post']['tests'],'testReceipts':{k:json.loads(v.read_bytes()) for k,v in receipts.items()},'evidenceSha256s':{f.name:sha(f) for f in sorted(out.glob('detail-configproof-challenge-*.jsonl'))}}
a.handoff.write_bytes((json.dumps(handoff,sort_keys=True,separators=(',',':'))+'\n').encode())
print(json.dumps({'files':len(handoff['evidenceSha256s']),'first':summaries['first']['byMode'],'post':summaries['post']['byMode'],'additional':{k:{q:json.loads(v.read_bytes())[q] for q in ('checks','pass','fail')} for k,v in receipts.items()}},sort_keys=True))
