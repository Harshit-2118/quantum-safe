"""Replay frozen V3 split using trusted scanner copies, separate external fixtures.
No target modules are executed. Outputs must be a new directory outside scanner trees.
"""
import argparse, collections, hashlib, json, pathlib, subprocess, sys, time

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write_rows(p, rows):p.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n' for x in rows),encoding='utf-8')
def unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('duplicate JSON property')
        result[k]=v
    return result

def reject_constant(v):raise ValueError('nonfinite JSON')
def decode(data):
    v=json.loads(data,object_pairs_hook=unique_object,parse_constant=reject_constant)
    json.dumps(v,allow_nan=False)
    return v
def read_rows(p):return [decode(x) for x in p.read_text(encoding='utf-8').splitlines() if x.strip()]
def read_json(p):return decode(p.read_bytes())
def run(argv, out):
    started=time.monotonic()
    try:r=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=600)
    except subprocess.TimeoutExpired as error:
        out.write_text(json.dumps({'exit':124,'elapsedMs':round((time.monotonic()-started)*1000,2),'timeout':True,'stdoutSha256':hashlib.sha256(error.stdout or b'').hexdigest(),'stderrSha256':hashlib.sha256(error.stderr or b'').hexdigest()},sort_keys=True)+'\n')
        raise RuntimeError('trusted scanner/evaluator timed out') from error
    receipt={'exit':r.returncode,'elapsedMs':round((time.monotonic()-started)*1000,2),'stdoutSha256':hashlib.sha256(r.stdout).hexdigest(),'stderrSha256':hashlib.sha256(r.stderr).hexdigest()}
    out.write_text(json.dumps(receipt,sort_keys=True)+'\n')
    if r.returncode:raise RuntimeError('trusted scanner/evaluator returned '+str(r.returncode))
    return receipt

def combine(*,manifest, labels, split_map, coverage, split, base, final, destination, mode=None):
    # The two source prediction receipts are produced by the frozen adapter.
    br=read_json(base); fr=read_json(final); manifest_rows=read_json(manifest)
    if br['version']!=1 or fr['version']!=1 or br['split']!=split or fr['split']!=split or br['mode']!=fr['mode'] or br['mode'] not in ('isolated','project') or (mode is not None and br['mode']!=mode) or br['manifestSha256']!=sha(manifest) or fr['manifestSha256']!=sha(manifest) or br['splitSha256']!=sha(split_map) or fr['splitSha256']!=sha(split_map):raise ValueError('mismatched scan receipts')
    bm={x['id']:x for x in br['files']}; fm={x['id']:x for x in fr['files']}
    if not bm or set(bm)!=set(fm) or len(bm)!=len(br['files']) or len(fm)!=len(fr['files']):raise ValueError('coverage membership mismatch')
    source={x['id']:x for x in manifest_rows}; splits=read_json(split_map); split_by={x['id']:x for x in splits}
    if len(source)!=len(manifest_rows) or len(split_by)!=len(splits) or set(source)!=set(split_by) or set(bm)!={k for k,v in split_by.items() if v['split']==split}:raise ValueError('cohort membership does not match sealed split')
    for k,v in split_by.items():
        if v['repo']!=source[k]['repo'] or v['sha256']!=source[k]['sha256']:raise ValueError('split source identity mismatch')
    all_labels=read_rows(labels);coverage_rows=read_rows(coverage);cover={v['file']:v for v in coverage_rows}
    if len(cover)!=len(coverage_rows) or set(cover)!=set(source) or len({r['id'] for r in all_labels})!=len(all_labels) or any(r['file'] not in source for r in all_labels):raise ValueError('missing source review or invalid labels')
    ls=[x for x in all_labels if x['file'] in bm]; lfiles={x['file'] for x in ls}
    file_rows=[]
    for k,b in sorted(bm.items()):
        f=fm[k];m=source[k]; immutable=('id','repo','language','split','path','sha256','length','role')
        lang='python' if m['path'].endswith('.py') else 'typescript' if m['path'].endswith(('.ts','.mts','.cts')) else 'javascript' if m['path'].endswith(('.js','.mjs','.cjs')) else None
        if any(b[q]!=f[q] for q in immutable) or b['sha256']!=m['sha256'] or b['path']!=m['path'] or b['repo']!=m['repo'] or b['split']!=split or b['role']!=m['role'] or b['language']!=lang:raise ValueError('stale pairing')
        for phase_row in (b,f):
            if not isinstance(phase_row.get('parserParsed'),bool) or phase_row['status']=='parsed' and not phase_row['parserParsed'] or phase_row['status'] not in ('parsed','partial','unsupported','unavailable','rejected') or type(phase_row.get('observations')) is not int or phase_row['observations']<0:raise ValueError('inconsistent scanner coverage')
        v={q:b[q] for q in immutable};v.update(base=b['status'],final=f['status'],baseReasons=b['reasons'],finalReasons=f['reasons'],baseParserParsed=b['parserParsed'],finalParserParsed=f['parserParsed'])
        if k not in lfiles:
            reason=cover[k].get('zeroTargetReason') or cover[k].get('zeroEligibleReason')
            if not isinstance(reason,str) or not reason.strip():raise ValueError('unreviewed empty label census')
            v['zeroEligibleReason']=reason
        file_rows.append(v)
    write_rows(destination/'files.jsonl',file_rows);write_rows(destination/'labels.jsonl',ls)
    for phase,r in [('base',br),('final',fr)]:
        ps=[]; byfile=collections.defaultdict(list); seen=set()
        for p in r['predictions']:
            q=dict(p,phase=phase)
            if q['file'] not in bm or q['id'] in seen:raise ValueError('prediction outside membership or duplicate')
            raw=q.get('raw')
            if not isinstance(raw,dict) or raw.get('coordinateSystem')!='one-based-utf16' or any(k not in raw for k in ('ordinal','line','column','anchorLine','anchorColumn')):raise ValueError('missing scanner raw coordinates')
            seen.add(q['id']);byfile[q['file']].append(raw['ordinal']);ps.append(q)
        for f in r['files']:
            if len(byfile[f['id']])!=f['observations'] or any(type(x) is not int for x in byfile[f['id']]) or sorted(byfile[f['id']])!=list(range(1,f['observations']+1)):raise ValueError('incomplete or invalid raw observation sequence')
        write_rows(destination/(phase+'-predictions.jsonl'),ps)
    return {'baseReceiptSha256':sha(base),'finalReceiptSha256':sha(final),'labelsSha256':sha(labels),'coverageSha256':sha(coverage),'files':len(bm),'cohortLabels':len(ls)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',type=pathlib.Path,required=True);p.add_argument('--candidate',type=pathlib.Path,required=True);p.add_argument('--handoff',type=pathlib.Path,required=True);p.add_argument('--split-map',type=pathlib.Path,required=True);p.add_argument('--labels',type=pathlib.Path,required=True);p.add_argument('--coverage',type=pathlib.Path,required=True);p.add_argument('--split',choices=['repair','replication'],required=True);p.add_argument('--mode',choices=['isolated','project'],required=True);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--python',default=sys.executable);p.add_argument('--node',default='node');p.add_argument('--projection',choices=('historical','canonical-v1','compare'),default='historical');a=p.parse_args()
    b,c,h,split,labels,coverage,out=(x.resolve() for x in [a.base,a.candidate,a.handoff,a.split_map,a.labels,a.coverage,a.out]);
    if b==c or any(out==x or out.is_relative_to(x) for x in (b,c,h)):raise ValueError('distinct disposable checkouts and output required')
    m=h/'expansion.json'; read_json(m);read_json(split);read_rows(labels);read_rows(coverage);out.mkdir(parents=True,exist_ok=False); adapter=c/'scripts/benchmark-v3-scan.mjs';score=c/'scripts/benchmark-v3-score.py';result={}
    for phase,tree in [('base',b),('final',c)]:
        argv=[a.node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(tree/'scripts/pq-test-register.mjs').as_uri(),str(adapter),'--checkout',str(tree),'--manifest',str(m),'--fixtures',str(h),'--split-map',str(split),'--split',a.split,'--mode',a.mode,'--output',str(out/(phase+'-scan.json')),'--python',str(pathlib.Path(a.python).resolve())]
        if a.projection=='canonical-v1' or (a.projection=='compare' and phase=='final'):
            argv.extend(['--projection','canonical-v1'])
        result[phase+'Projection']='canonical-v1' if '--projection' in argv else 'historical'
        result[phase]=run(argv,out/(phase+'-scan-receipt.json'))
    result.update(combine(manifest=m,labels=labels,split_map=split,coverage=coverage,split=a.split,base=out/'base-scan.json',final=out/'final-scan.json',destination=out,mode=a.mode))
    for phase in ['base','final']:
        argv=[a.python,'-I','-B',str(score),'score','--manifest',str(out/'files.jsonl'),'--labels',str(out/'labels.jsonl'),'--predictions',str(out/(phase+'-predictions.jsonl')),'--phase',phase,'--source-root',str(h),'--out',str(out/(phase+'-score.json'))]
        result[phase+'Score']=run(argv,out/(phase+'-score-receipt.json'))
    argv=[a.python,'-I','-B',str(score),'compare','--manifest',str(out/'files.jsonl'),'--labels',str(out/'labels.jsonl'),'--base-predictions',str(out/'base-predictions.jsonl'),'--final-predictions',str(out/'final-predictions.jsonl'),'--source-root',str(h),'--out',str(out/'compare.json')]
    result['comparison']=run(argv,out/'comparison-receipt.json');(out/'replay-summary.json').write_text(json.dumps(result,sort_keys=True)+'\n');print((out/'compare.json').read_text())
if __name__=='__main__':main()
