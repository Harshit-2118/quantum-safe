"""Independent source-first challenge replay through actual source-inventory CLI.

The labels never enter product invocations. All sources are synthetic and
inert. Prediction receipts contain no source or absolute filesystem names.
"""
import argparse, collections, hashlib, json, pathlib, subprocess, sys, time, os, shutil
try:
    import resource
except ImportError:
    resource = None
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
PLAN_SHA='71706c41bba1760622ea56e1d6f9467c293a3715d1b27d82d647e325ec819b99'
def dump(o):return json.dumps(o,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def write_rows(path,rows):
    with path.open('x',encoding='utf8') as f:
        for x in rows:f.write(dump(x)+'\n')
def taxonomy(x):return x['provider'],x['family'],x['operation'],x['evidenceTier']
def normalize(x):
    p,f,o,t=taxonomy(x)
    if p=='crypto':p='node:crypto'
    if p=='OpenSSL.SSL' and o in {'tls-policy','certificate','certificate-validation','configuration'}:p='OpenSSL'
    f={'constant-time comparison':'constant-time-compare','constant-time-comparison':'constant-time-compare',
       'HMAC-SHA-256':'HMAC-SHA256','HMAC-SHA-512':'HMAC-SHA512'}.get(f,f)
    if f=='constant-time-compare' and o=='comparison':o='constant-time-compare'
    return p,f,o,t
def point(source,n):
    assert type(n) is int and 0<=n<=len(source)
    prefix,tail=source[:n],source[:n].rsplit('\n',1)[-1]
    return dict(codepoint=n,utf8=len(prefix.encode('utf8')),utf16=len(prefix.encode('utf-16-le'))//2,
                line=prefix.count('\n')+1,column=len(tail.encode('utf-16-le'))//2+1)
def interval(source,a,b):
    assert a<b
    return {'start':point(source,a),'end':point(source,b)}
def exact(f,c):return f['start']==c['start'] and f['end']==c['end']
def overlaps(f,c):return f['start']<c['end'] and c['start']<f['end']
def view(f):
    return {k:f[k] for k in ('id','start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty','provenance','coordinates')}
def read_plan(path):
    raw=path.read_bytes()
    if sha(raw)!=PLAN_SHA:raise RuntimeError('unsealed challenge plan')
    doc=json.loads(raw)
    cases=doc['cases']
    assert doc['pairCount']>=120 and len({x['id'] for x in cases})==len(cases)
    pairs=collections.defaultdict(list)
    for c in cases:
        assert c['sha256']==sha(c['source'].encode())
        assert c['bundleSha256']==sha(json.dumps([c['source'],c.get('extra',{}),bool(c['path'].endswith('.d.ts'))],sort_keys=True,ensure_ascii=False).encode())
        if c['pair']:pairs[c['pair']].append(c)
    assert len(pairs)==doc['pairCount'] and all({c['polarity'] for c in b}=={'positive','negative'} and len(b)==2 for b in pairs.values())
    assert len({c['bundleSha256'] for b in pairs.values() for c in b})==2*doc['pairCount']
    return cases
def partition(cases):
    # Keep each multi-file semantic bundle in one batch; never mix duplicate
    # paths. Conservative 112-file cap leaves room for extra relays.
    groups=[];cur=[];n=0
    for c in cases:
        m=1+len(c.get('extra',{}))
        if n+m>112:groups.append(cur);cur=[];n=0
        cur.append(c);n+=m
    if cur:groups.append(cur)
    return groups
def run_batch(checkout,out,mode,cases,ordinal,precision=True,redact=False,repeat=False):
    d=out/f'batch-{ordinal:02d}'
    if repeat or redact or not precision:
        d=out/f"batch-{ordinal:02d}-{'redacted' if redact else 'v1' if not precision else 'repeat'}"
    d.mkdir(exist_ok=False)
    root=d/'inert-source';root.mkdir()
    sources={};paths=[]
    def admit(path,source):
        pp=P(path);assert not pp.is_absolute() and '..' not in pp.parts and path not in sources
        p=root/pp;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(source.encode())
        sources[path]=source;paths.append(path)
    for c in cases:
        admit(c['path'],c['source'])
        for k,v in c.get('extra',{}).items():admit((P(c['path']).parent/k).as_posix(),v)
    assert 0<len(paths)<=112
    cli=checkout/'scripts/recovery-inventory.mjs'
    args=['node',str(cli),'--root',str(root),'--python',str(P(sys.executable).resolve()),'--mode',mode]
    if precision: args+=['--precision']
    if redact: args+=['--redact']
    for path in paths:args+=['--file',path]
    start=time.monotonic()
    try:
        r=subprocess.run(args,capture_output=True,timeout=540)
        elapsed=(time.monotonic()-start)*1000
    except subprocess.TimeoutExpired as e:
        (d/'native-report.json').write_bytes(e.stdout or b'');(d/'native-stderr.txt').write_bytes(e.stderr or b'')
        return None,dict(batch=ordinal,exit=None,timedOut=True,elapsedMs=round((time.monotonic()-start)*1000,3),files=len(paths),predictionSha256=sha(e.stdout or b''),stderrSha256=sha(e.stderr or b''))
    (d/'native-report.json').write_bytes(r.stdout);(d/'native-stderr.txt').write_bytes(r.stderr)
    receipt=dict(batch=ordinal,exit=r.returncode,timedOut=False,elapsedMs=round(elapsed,3),files=len(paths),predictionSha256=sha(r.stdout),stderrSha256=sha(r.stderr),
        manifestSha256=sha(dump(sorted((p,sha(sources[p].encode())) for p in sources)).encode()))
    # A malformed output or wrong exit is recorded, never replaced with an
    # invented complete inventory. Leave raw first output in local workspace.
    try:
        doc=json.loads(r.stdout);assert r.returncode in (0,2)
        if redact:
            assert doc['scope']=='restricted-source-precision' and doc['version']==2 and doc['files']==len(paths)
            assert sum(doc['statuses'].values())==len(paths)
            assert all(set(g)=={'language','lexicalProvider','canonicalProvider','family','operation','role','origin','count'} for g in doc['groups'])
            forbidden={'path','sha256','id','start','end','coordinates','explanation','source','anchorStart','anchorEnd'}
            assert not forbidden.intersection(doc)
            receipt['redactPass']=True
            return doc,receipt
        assert doc['version']==(2 if precision else 1) and doc['scope']==('local-source-precision' if precision else 'local-source-only')
        by={f['path']:f for f in doc['files']}
        assert len(doc['files'])==len(by)==len(sources) and set(by)==set(sources)
        coordinate_assertions=0;coordinate_errors=[]
        for path,f in by.items():
            assert f['sha256']==sha(sources[path].encode())
            assert len({x['id'] for x in f['facts']})==len(f['facts'])
            for x in f['facts']:
                assert x['evidenceTier']=='source-only'
                assert 0<=x['start']<=x['anchorStart']<x['anchorEnd']<=x['end']<=len(sources[path])
                if precision:
                    try:
                        assert x['coordinates']=={'operation':interval(sources[path],x['start'],x['end']),
                                                 'selector':interval(sources[path],x['anchorStart'],x['anchorEnd'])}
                        assert x['provenance']['runtimeOwnership']=='not-established'
                        coordinate_assertions+=2
                    except AssertionError:coordinate_errors.append({'sourceSha256':f['sha256'],'factId':x['id']})
        receipt.update(coordinateAssertions=coordinate_assertions,coordinateFailures=coordinate_errors,statusCounts=dict(collections.Counter(f['status'] for f in by.values())))
        return by,receipt
    except (AssertionError,KeyError,TypeError,ValueError):
        receipt['reportRejected']=True;return None,receipt
def score(c,by,mode,phase):
    row={k:c[k] for k in ('id','pair','language','scenario','polarity','variant','sha256','bundleSha256','start','end','expected')}
    row.update(mode=mode,phase=phase)
    if by is None or c['path'] not in by:
        return dict(row,status='unavailable',reasons=['native-batch-unavailable'],strict=None,normalized=None,selector=None,available=False,observed=[],factCount=None)
    f=by[c['path']]
    allfacts=f['facts'];relevant=[x for x in allfacts if overlaps(x,c)]
    at_site=[x for x in relevant if exact(x,c)]
    unavailable=f['status'] in ('unavailable','rejected','unsupported') or any(x in f['reasons'] for x in ('python-worker-timeout','python-worker-failed','python-worker-invalid-json','source-worker-contract-rejected','native-typescript-parser-unavailable-or-failed'))
    row.update(status=f['status'],reasons=f['reasons'],factCount=len(allfacts),available=not unavailable,observed=[view(x) for x in relevant])
    strict=normalized=selector=None
    exp=c['expected'];pol=c['polarity']
    if pol=='status':
        expected=exp['isolatedStatus']
        if mode=='project' and expected=='parsed':expected='partial'
        strict=normalized=f['status']==expected and not allfacts and not unavailable
    elif unavailable:pass
    elif pol in {'positive','transform'} and exp.get('projectOnly') and mode=='isolated':
        strict=normalized=not relevant; row['notEligible']='project-only positive in isolated mode'
    elif pol in {'positive','transform'}:
        sx=[x for x in at_site if taxonomy(x)==taxonomy(exp)]
        nx=[x for x in at_site if normalize(x)==normalize(exp)]
        strict=bool(sx);normalized=bool(nx)
        if 'selectorStart' in exp:
            selector=any(x['anchorStart']==exp['selectorStart'] and x['anchorEnd']==exp['selectorEnd'] for x in nx)
        if 'role' in exp:row['role']=any(x['role']==exp['role'] for x in nx)
    elif pol=='negative':
        strict=normalized=not relevant
    elif pol=='unknown':
        strict=normalized=all(x['family'] in exp['allowedFamilies'] and x['evidenceTier']=='source-only' and (not exp.get('provider') or x['provider']==exp['provider']) and x['provenance']['runtimeOwnership']=='not-established' for x in relevant)
        row['genericObserved']=bool(relevant)
    return dict(row,strict=strict,normalized=normalized,selector=selector)
def summarize(rows):
    slices=[]
    for lang in ('python','javascript','typescript'):
        for pol in ('positive','negative','unknown','status','transform'):
            chosen=[x for x in rows if x['language']==lang and x['polarity']==pol]
            eligible=[x for x in chosen if 'notEligible' not in x]
            if not chosen:continue
            slices.append(dict(language=lang,polarity=pol,rows=len(chosen),eligible=len(eligible),available=sum(x['available'] for x in eligible),
                strictPass=sum(x['strict'] is True for x in eligible),normalizedPass=sum(x['normalized'] is True for x in eligible),
                strictFail=[x['id'] for x in eligible if x['strict'] is False],normalizedFail=[x['id'] for x in eligible if x['normalized'] is False],
                unavailable=[x['id'] for x in eligible if not x['available']],selectorPass=sum(x['selector'] is True for x in eligible),
                selectorFail=[x['id'] for x in eligible if x['selector'] is False],selectorUnmeasured=sum(x['selector'] is None for x in eligible),rolePass=sum(x.get('role') is True for x in eligible),roleFail=[x['id'] for x in eligible if x.get('role') is False]))
    return slices
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--checkout',type=P,required=True);p.add_argument('--mode',choices=['isolated','project'],required=True)
    p.add_argument('--phase',required=True);p.add_argument('--output-dir',type=P,required=True)
    p.add_argument('--plan',type=P,default=P(__file__).with_name('jsproof-challenge-plan.json'))
    p.add_argument('--controls',action='store_true',help='compare selected ordinary v1, precision repeat, and restricted output')
    p.add_argument('--budget',action='store_true',help='exercise explicit admission limits and worker budget')
    a=p.parse_args();a.checkout=a.checkout.resolve();a.output_dir=a.output_dir.resolve();a.output_dir.mkdir(exist_ok=False,parents=True)
    cases=read_plan(a.plan)
    rows=[];batches=[]
    for i,subset in enumerate(partition(cases),1):
        by,b=run_batch(a.checkout,a.output_dir,a.mode,subset,i);batches.append(b)
        rows.extend(score(c,by,a.mode,a.phase) for c in subset)
    write_rows(a.output_dir/'rows.jsonl',rows)
    controls=[]
    if a.controls:
        # Minimal actual CLI v1/v2 round-trip and deterministic re-run under
        # same roots (relative paths, source bytes). Redaction is separately
        # validated, never inferred from JSON flags.
        selectors={'JP-001P','JP-032P','JP-050P','JP-064P','JP-101P','JP-124P','JP-125P','JP-S02','JP-S04'}
        subset=[c for c in cases if c['id'] in selectors]
        a0,b0=run_batch(a.checkout,a.output_dir,a.mode,subset,90)
        a1,b1=run_batch(a.checkout,a.output_dir,a.mode,subset,90,repeat=True)
        av,bv=run_batch(a.checkout,a.output_dir,a.mode,subset,90,precision=False)
        ar,br=run_batch(a.checkout,a.output_dir,a.mode,subset,90,redact=True)
        def plain(by):
            return {p:{**f,'facts':[{k:v for k,v in fact.items() if k not in ('coordinates','provenance')} for fact in f['facts']]} for p,f in by.items()}
        repeatpass=a0 is not None and a0==a1 and b0['predictionSha256']==b1['predictionSha256']
        v1pass=a0 is not None and av is not None and plain(a0)==av
        controls.extend([dict(id='JP-C-REPEAT',pass_=repeatpass,receipts=[b0,b1]),dict(id='JP-C-V1V2',pass_=v1pass,receipts=[b0,bv]),
                         dict(id='JP-C-REDACT',pass_=ar is not None and br.get('redactPass') is True,receipts=[br])])
    if a.budget:
        # Synthetic explicit-admission monorepo, no filesystem discovery;
        # deterministic seed and sorted path manifest. Native process checks
        # for 129 files rejected, 128 file cap admitted, AST byte cap status.
        d=a.output_dir/'budget';d.mkdir();root=d/'inert';root.mkdir()
        paths=[]
        for i in range(129):
            path=f'group{i//16:02d}/m{i:03d}.js';p=root/path;p.parent.mkdir(exist_ok=True)
            p.write_text(f'const marker_{i}=({(i*7919+17)%99991});\n')
            paths.append(path)
        p=root/'big.js';p.write_text('const data="'+('a'*524290)+'";')
        cli=a.checkout/'scripts/recovery-inventory.mjs'
        def controlled(case,admitted,expected):
            args=['node',str(cli),'--root',str(root),'--mode',a.mode,'--python',str(P(sys.executable).resolve()),'--precision']
            for f in admitted:args+=['--file',f]
            begin=time.monotonic();r=subprocess.run(args,capture_output=True,timeout=120)
            elapsed=(time.monotonic()-begin)*1000
            try: j=json.loads(r.stdout)
            except ValueError:j=None
            if expected=='rejected-admission':
                ok=r.returncode==2 and j is None and b'Source inventory: input, parser, or report contract rejected.' in r.stderr
            elif expected=='file-cap':
                ok=j is not None and len(j['files'])==128 and all(not f['facts'] and f['status']==('partial' if a.mode=='project' else 'parsed') for f in j['files'])
            else:
                ok=j is not None and len(j['files'])==1 and j['files'][0]['status'] in ('rejected','partial') and not j['files'][0]['facts'] and r.returncode==2
            return dict(id=case,pass_=ok,exit=r.returncode,predictionSha256=sha(r.stdout),stderrSha256=sha(r.stderr),elapsedMs=round(elapsed,3),count=len(admitted),expected=expected)
        controls += [controlled('JP-C-CAP128',paths[:128],'file-cap'),controlled('JP-C-CAP129',paths,'rejected-admission'),controlled('JP-C-BYTE', ['big.js'],'worker-byte-cap')]
    write_rows(a.output_dir/'controls.jsonl',controls)
    summary=dict(phase=a.phase,mode=a.mode,scope='targeted synthetic development assertions, not a complete precision/FP census',
        planSha256=PLAN_SHA,pairs=len({x['pair'] for x in rows if x['pair']}),rows=len(rows),distinctPairBundles=len({x['bundleSha256'] for x in rows if x['pair']}),
        batches=batches,statusCounts=dict(collections.Counter(x['status'] for x in rows)),slices=summarize(rows),controls=[{'id':x['id'],'pass':x['pass_']} for x in controls],
        maxChildRssKiB=(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss if resource and sys.platform.startswith("linux") else None),
        predictionDigest=sha(dump([b['predictionSha256'] for b in batches]).encode()),rowsSha256=sha((a.output_dir/'rows.jsonl').read_bytes()))
    (a.output_dir/'summary.json').write_text(dump(summary)+'\n')
    # Negative/unknown false evidence, status/control failure and coordinate
    # failures affect challenge exit. Positive misses are deliberately
    # retained and reflected in the nonzero strict challenge exit.
    fail=any(x['strict'] is not True or x.get('role') is False for x in rows) or any(not x['pass_'] for x in controls) or any(b.get('coordinateFailures') or b.get('reportRejected') or b.get('timedOut') for b in batches)
    short={k:summary[k] for k in ('phase','mode','rows','pairs','statusCounts','predictionDigest','rowsSha256','controls','maxChildRssKiB')}
    short['slices']=[{k:v for k,v in z.items() if k not in ('strictFail','normalizedFail','selectorFail','roleFail','unavailable')} for z in summary['slices']]
    short['batchExitCodes']=[b['exit'] for b in batches]
    short['assertionExit']=2 if fail else 0
    print(dump(short));return short['assertionExit']
if __name__=='__main__':sys.exit(main())
