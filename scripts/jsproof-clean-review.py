"""Independent offline archive reconstruction and mutation challenge.
Trusted original handoff xxl/compare/recount/trace are invoked as data-only
reviewers. No submitted command or target source is executed here.
"""
import argparse, collections, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path

def require(ok, reason):
    if not ok: raise ValueError(reason)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def canon(row): return json.dumps(row,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
def duplicate_free(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,'duplicate JSON key')
        result[k]=v
    return result
def load(raw):return json.loads(raw,object_pairs_hook=duplicate_free,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
def rows(raw):return [load(line) for line in raw.splitlines() if line.strip()]
def jl(data):return b''.join(canon(row)+b'\n' for row in data)
def digest(m):return sha(canon({k:sha(v) for k,v in m.items()}))
def zip_read(path):
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None,'archive CRC')
        require(len(z.namelist())==len(set(z.namelist())),'duplicate archive name')
        return {n:z.read(n) for n in z.namelist()}
def pack(path,data):
    with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as z:
        for n,b in sorted(data.items()):z.writestr(n,b)
def emit(path,result):
    with path.open('ab') as f:f.write(canon(result)+b'\n')
def invoke(tool,args,cwd):
    st=time.monotonic()
    p=subprocess.run([sys.executable,'-I','-B',str(cwd/'tools'/tool),*map(str,args)],cwd=cwd,capture_output=True,timeout=90)
    return {'exit':p.returncode,'durationMs':round((time.monotonic()-st)*1000,1),'stdoutSha256':sha(p.stdout),'stderrSha256':sha(p.stderr),'stdout':p.stdout,'stderr':p.stderr}
def receipt(r,id):
    return dict(id=id,**{k:v for k,v in r.items() if k not in ('stdout','stderr')})
def manifest(data):return load(data['manifest.json'])
def edit_manifest(data,fn):
    m=manifest(data);fn(m);data['manifest.json']=canon(m)
def rehash(data,member,raw):
    data[member]=raw; edit_manifest(data,lambda m:m['hashes'].__setitem__(member,sha(raw)))
def edit_rows(data,member,fn):
    items=rows(data[member]);fn(items);rehash(data,member,jl(items))
def distinct_case_duplicates(data,path):
    x=manifest(data);target=next(i for i in x['files'] if i['after'] is not None)['path'];member='changes/'+target
    with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as z:
        for n,b in data.items():z.writestr(n,b)
        z.writestr(member.upper(),data[member])
def scopecheck(base,cand,manifest_rows):
    approved_existing={'src/lib/recovery-python.py','src/lib/recovery-javascript.mjs','src/lib/recovery-inventory.mjs','src/lib/recovery-precision.mjs','scripts/recovery-inventory.mjs','docs/source-recovery-v1.md','docs/source-precision-v2.md'}
    changed={r['path'] for r in manifest_rows}
    for n in changed:
        if n in base:require(n in approved_existing,'changed unrelated baseline path: '+n)
        else:require(n in {'src/lib/recovery-authority.mjs','schemas/recovery-authority-v3.schema.json'} or re.fullmatch(r'(scripts|tests/xxl|docs)/(?:[A-Za-z0-9_-]*jsproof[A-Za-z0-9_-]*)(?:\.[a-z]+)+',n,re.I) is not None,'unexpected additive path: '+n)
    derived={n for n in set(base)|set(cand) if base.get(n)!=cand.get(n)}
    require(derived==changed,'changed path count')
    return {'allowed':len(changed),'preexisting':len(changed&base.keys()),'additive':len(changed-base.keys())}
def strict_edge(l,p,endpoint='strict'):
    a,b=('start','end') if endpoint=='strict' else ('anchorStart','anchorEnd')
    return l['file']==p['file'] and p.get(a) is not None and l[a]==p[a] and (p.get('locationKind')=='point' or l[b]==p[b]) and all(l[k]==p[k] for k in ('operation','provider','family','evidenceTier'))
def max_cardinality(labels,preds,endpoint='strict'):
    # Independent residual augmentation, using only exposed source-ledger
    # coordinates and four stated strict attributes, never scanner predicates.
    adj={l:[p for p in preds if strict_edge(labels[l],preds[p],endpoint)] for l in labels}
    matchp={}
    def search(l,seen):
        for p in adj[l]:
            if p in seen:continue
            seen.add(p)
            if p not in matchp or search(matchp[p],seen):
                matchp[p]=l;return True
        return False
    for l in labels:search(l,set())
    return len(matchp)
def check_pairs(handoff,e):
    original=rows((handoff/'history/detail-v3-labels.jsonl').read_bytes())
    returned=rows((e/'detail-v3-labels.jsonl').read_bytes())
    require(original==returned,'changed label content')
    lab={r['id']:r for r in original if r['inclusion']=='eligible'};require(len(lab)==315,'eligible label population')
    manifest={f['id']:f for f in load((handoff/'expansion.json').read_bytes())};require(len(manifest)==31,'source manifest')
    split={r['id']:r for r in load((handoff/'split.json').read_bytes())};require(set(split)==set(manifest),'sealed split membership')
    for fid,f in manifest.items():
        require(split[fid]['sha256']==f['sha256'] and split[fid]['repo']==f['repo'] and split[fid]['split'] in ('repair','replication'),'split provenance')
        p=handoff/f['path'];require(sha(p.read_bytes())==f['sha256'],'source digest')
        require((handoff/f['license']).is_file(),'license evidence')
    pred=rows((e/'detail-v3-predictions.jsonl').read_bytes())
    endpoints=rows((e/'detail-v3.jsonl').read_bytes());out={};found={}
    for phase in ('base','final'):
        raw=[r for r in pred if r['phase']==phase];p={r['id']:r for r in raw if r['inclusion']=='eligible'}
        require(len({r['id'] for r in raw})==len(raw),'duplicate prediction ID')
        require(all(r['file'] in manifest for r in raw),'prediction source membership')
        seenl=set();seenp=set();counts=collections.defaultdict(collections.Counter);matched=set()
        for rr in [r for r in endpoints if r['phase']==phase]:
            l,q,f=rr['label'],rr['prediction'],rr['file'];require(l is not None or q is not None,'empty endpoint')
            require(f in manifest,'unknown file')
            if l is not None:
                require(l in lab and l not in seenl and lab[l]['file']==f,'duplicate/unknown label endpoint');seenl.add(l)
            if q is not None:
                require(q in p and q not in seenp and p[q]['file']==f,'duplicate/unknown prediction endpoint');seenp.add(q)
            if l is not None and q is not None:
                require(strict_edge(lab[l],p[q]),'forged strict match');matched.add(l)
            counts[split[f]['split']]['tp' if l and q else 'fp' if q else 'fn']+=1
        require(seenl==set(lab) and seenp==set(p),'incomplete endpoints')
        require(len(matched)==max_cardinality(lab,p),'nonmaximum strict pairing')
        found[phase]=matched
        out[phase]={'predictions':len(raw),'eligiblePredictions':len(p),'counts':{s:dict(c) for s,c in sorted(counts.items())},'matches':len(matched)}
    out['lost']=sorted(found['base']-found['final']);out['gained']=sorted(found['final']-found['base'])
    original_queue=rows((handoff/'review-queue.jsonl').read_bytes());queue=rows((e/'detail-jsproof-queue.jsonl').read_bytes())
    original_ids={(r['reviewId'],r['id']) for r in original_queue}
    require(len(original_ids)==len(queue)==248 and {(r['reviewId'],r['id']) for r in queue}==original_ids,'review queue population or duplicate assignment')
    require({r['id'] for r in queue}==set(lab)-found['base'],'queue does not match baseline missed identities')
    original_js=rows((handoff/'js-queue.jsonl').read_bytes())
    js_ids={(r['reviewId'],r['id']) for r in original_js}
    require(len(js_ids)==123 and js_ids=={(r['reviewId'],r['id']) for r in queue if r['language']=='javascript'},'JS subset identity')
    feasibility_path=e/'detail-jsproof-feasibility.jsonl'
    feasibility=rows(feasibility_path.read_bytes())
    require(len(feasibility)==123 and {(r['reviewId'],r['id']) for r in feasibility}==js_ids,'feasibility identity coverage')
    for row in feasibility:
        label=lab[row['id']]
        require(row['file']==label['file'] and row['sourceSha256']==manifest[label['file']]['sha256'],'feasibility source')
        require(all(row[k]==label[k] for k in ('start','end','anchorStart','anchorEnd','provider','family','operation')) and row['tier']==label['evidenceTier'],'feasibility frozen tuple')
        require(row['runtime']=='not-established' and row['category'] in ('single-ast','admitted-graph','authenticated-source-metadata-required','runtime-evidence-required','expectation-disputed','unsupported-syntax'),'unsupported feasibility claim')
    seal=rows((e/'detail-jsproof-feasibility-seal.jsonl').read_bytes())
    require(len(seal)==1 and seal[0]['count']==123 and seal[0]['feasibilitySha256']==sha(feasibility_path.read_bytes()) and seal[0]['labelsSha256']==sha((handoff/'history/detail-v3-labels.jsonl').read_bytes()),'feasibility source-first seal')
    require(all(seal[0]['categoryCounts'].get(k,0)==v for k,v in collections.Counter(x['category'] for x in feasibility).items()),'feasibility category counts')
    require(collections.Counter(x['tier'] for x in feasibility)=={'source-only':96,'bound-static':27},'JS tier population')
    old_pairs=rows((handoff/'prior/detail-v3.jsonl').read_bytes())
    prior_final={r['label']:r['prediction'] for r in old_pairs if r['phase']=='final' and r['label'] and r['prediction']}
    base_pairs={r['label']:r['prediction'] for r in endpoints if r['phase']=='base' and r['label'] and r['prediction']}
    require(len(prior_final)==67 and prior_final==base_pairs,'previous passing 67 baseline identities not reproduced')
    require(out['base']['counts']=={'repair':{'tp':16,'fp':90,'fn':154},'replication':{'tp':51,'fp':38,'fn':94}},'baseline split drift')
    for r in queue:
        l=lab[r['id']];require(r['file']==l['file'] and r['sourceSha256']==manifest[l['file']]['sha256'],'queue source identity')
        require(set(r['modes'])=={'isolated','project'},'queue mode coverage')
    sites=rows((e/'detail-jsproof-sites.jsonl').read_bytes())
    require(len(sites)==315 and {r['id'] for r in sites}==set(lab),'trace identity coverage')
    for r in sites:
        l=lab[r['id']];require(r['file']==l['file'] and r['sourceSha256']==manifest[l['file']]['sha256'],'trace source identity')
        require(set(r['modes'])=={'isolated','project'},'trace modes')
        for mode in ('isolated','project'):
            require(set(r['modes'][mode]['stages'])=={'base-old','base-new','final-old','final-new'},'trace factor stages')
        # Primary sealed projection is the base and final endpoint in this
        # sprint. The old scorer is unchanged on both sides.
        phases=r['modes']['project']['stages']
        for phase in ('base','final'):
            k=phase+'-new';require(bool(phases[k].get('matched'))==(r['id'] in found[phase]),'trace primary pairing disagreement')
    out['queueIds']=len(queue);out['jsQueueIds']=len(js_ids);out['feasibilityIds']=len(feasibility);out['siteIds']=len(sites);out['historicalBaselineMatches']=len(prior_final)
    return out
def check_all_groups(handoff,e):
    labels={r['id']:r for r in rows((handoff/'history/detail-v3-labels.jsonl').read_bytes()) if r['inclusion']=='eligible'}
    split={r['id']:r for r in load((handoff/'split.json').read_bytes())}
    predictors=rows((e/'detail-jsproof-projected.jsonl').read_bytes())
    ledger=rows((e/'detail-jsproof-pairs.jsonl').read_bytes())
    factors=rows((e/'detail-jsproof-factorial.jsonl').read_bytes())
    raw=rows((e/'detail-jsproof-raw-product.jsonl').read_bytes())
    grouped=lambda r:(r['phase'],r['mode'],r['split'])
    keys={(p,m,s) for p in ('base','final') for m in ('isolated','project') for s in ('repair','replication')}
    require(set(map(grouped,predictors))==keys and set(map(grouped,ledger))==keys,'factor group membership')
    require(len(raw)==124 and len({(r['phase'],r['mode'],r['file']) for r in raw})==124,'raw group membership')
    require(all(r['file'] in split and r['sha256']==split[r['file']]['sha256'] for r in raw),'raw stale source')
    prior_raw=rows((handoff/'prior/detail-extraction-raw-product.jsonl').read_bytes())
    stable_raw=lambda r:{k:v for k,v in r.items() if k!='phase'}
    historical={(r['mode'],r['file']):stable_raw(r) for r in prior_raw if r['phase']=='final'}
    current={(r['mode'],r['file']):stable_raw(r) for r in raw if r['phase']=='base'}
    require(len(historical)==62 and current==historical,'baseline raw product not exact to supplied Extraction final')
    outcomes=[];facts_by={}
    for r in raw:
        key=(r['phase'],r['mode'],r['file']);by={x['id']:x for x in r['facts']};require(len(by)==len(r['facts']),'duplicate raw native ID')
        facts_by[key]=by
    for phase,mode,cohort in sorted(keys):
        group=(phase,mode,cohort)
        l={k:r for k,r in labels.items() if split[r['file']]['split']==cohort}
        allp=[r for r in predictors if grouped(r)==group]
        p={r['id']:r for r in allp if r['inclusion']=='eligible'}
        require(len({r['id'] for r in allp})==len(allp),'duplicate projected prediction')
        require(all(split[r['file']]['split']==cohort for r in allp),'projected split mismatch')
        rawfacts=sum(len(r['facts']) for r in raw if r['phase']==phase and r['mode']==mode and split[r['file']]['split']==cohort)
        f=[r for r in factors if grouped(r)==group];require(len(f)==1,'factor table duplicate');f=f[0]
        require(f['oldAdapter']==f['newAdapter'] and f['adapterBytesIdentical'] is True and f['rawRows']==rawfacts and f['projectedRows']==len(allp),'factor table not frozen or count mismatch')
        for pred in allp:
            if pred.get('productId'):
                src=facts_by[(phase,mode,pred['file'])];require(pred['productId'] in src,'projected native fact missing')
        for endpoint in ('strict','canonical'):
            group_ledger=[r for r in ledger if grouped(r)==group and r['endpoint']==endpoint]
            usedl=set();usedp=set();tp=fp=fn=0
            for r in group_ledger:
                li,pi=r['label'],r['prediction'];require(li or pi,'empty factor endpoint')
                if li:
                    require(li in l and li not in usedl and l[li]['file']==r['file'],'factor duplicate label');usedl.add(li)
                if pi:
                    require(pi in p and pi not in usedp and p[pi]['file']==r['file'],'factor duplicate prediction');usedp.add(pi)
                if li and pi:require(strict_edge(l[li],p[pi],endpoint),'factor forged pair');tp+=1
                elif pi:fp+=1
                else:fn+=1
            require(usedl==set(l) and usedp==set(p) and max_cardinality(l,p,endpoint)==tp,'factor incomplete or submaximum')
            stats=f['oldAdapter'] if endpoint=='strict' else f['canonical']
            expected={'tp':tp,'fp':fp,'fn':fn,'eligible':tp+fn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}
            require(all(stats[k]==v or isinstance(v,float) and isinstance(stats[k],(int,float)) and abs(v-stats[k])<1e-12 for k,v in expected.items()),'factor metric arithmetic')
            outcomes.append(dict(phase=phase,mode=mode,split=cohort,endpoint=endpoint,**expected))
    return outcomes
def mutations(archive,data,handoff,out):
    target=next(i for i in manifest(data)['files'] if i['after'] is not None)['path']; first='changes/'+target
    def altered_member(d):d[first]+=b'\n'
    def missing_member(d):del d[first]
    def wrong_before(d):edit_manifest(d,lambda m:m.__setitem__('before','0'*64))
    def wrong_after(d):edit_manifest(d,lambda m:m.__setitem__('after','0'*64))
    def changed_rehashed(d):rehash(d,first,d[first]+b'\n')
    def unexpected(d):rehash(d,'extra.txt',b'a')
    def duplicate_task(d):edit_rows(d,'tasks.jsonl',lambda r:r.append(r[0]))
    def missing_task(d):edit_rows(d,'tasks.jsonl',lambda r:r.pop())
    def stale_batch(d):edit_rows(d,'batches.jsonl',lambda r:r[0].__setitem__('tree','0'*64))
    def stale_gate(d):edit_rows(d,'gates.jsonl',lambda r:r[0].__setitem__('tree','0'*64))
    def fake_arithmetic(d):
        def bad(r):
            row=next((a for a in r if 'eligible' in a),None)
            if row is None:r[0].update(tp=1,fp=0,fn=0,eligible=999)
            else:row['eligible']+=1
        edit_rows(d,'metrics.jsonl',bad)
    def bad_delta(d):edit_manifest(d,lambda m:m['files'][0].__setitem__('before','0'*64))
    def path_traversal(d):rehash(d,'changes/../escape.txt',b'x')
    cases=[('byte-change',altered_member),('missing-member',missing_member),('baseline-digest',wrong_before),('candidate-digest',wrong_after),('rehash-changed-byte',changed_rehashed),('unexpected-member',unexpected),('duplicate-task',duplicate_task),('missing-task',missing_task),('stale-batch',stale_batch),('stale-gate',stale_gate),('metric-arithmetic',fake_arithmetic),('wrong-delta-before',bad_delta),('path-traversal',path_traversal)]
    results=[]
    with tempfile.TemporaryDirectory(prefix='archive-negative-',dir=out) as d:
        root=P(d)
        for idx,(name,op) in enumerate(cases):
            changed=data.copy();op(changed);p=root/(str(idx)+'.zip');pack(p,changed)
            r=invoke('xxl.py',['review',p],handoff);require(r['exit']!=0,'mutation accepted '+name)
            results.append(dict(id=name,state='pass',exit=r['exit'],diagnosticSha256=sha(r['stderr'])))
        p=root/'collision.zip';distinct_case_duplicates(data,p);r=invoke('xxl.py',['review',p],handoff)
        require(r['exit']!=0,'case collision accepted');results.append(dict(id='case-collision',state='pass',exit=r['exit'],diagnosticSha256=sha(r['stderr'])))
    return results
def semantic_mutations(handoff,e,out):
    # These are adversarial, deliberately corrupted copies of compact evidence.
    # Structural archive acceptance alone cannot detect forged semantics.
    names=['detail-v3-labels','detail-v3-predictions','detail-v3','detail-jsproof-queue','detail-jsproof-sites','detail-jsproof-projected','detail-jsproof-pairs','detail-jsproof-raw-product','detail-jsproof-factorial','detail-jsproof-feasibility','detail-jsproof-feasibility-seal']
    original={n:(e/(n+'.jsonl')).read_bytes() for n in names};results=[]
    def missing_eligible(r):r.pop(next(i for i,x in enumerate(r) if x['inclusion']=='eligible'))
    def wrong_source(r):r[0]['sourceSha256']='0'*64
    def wrong_native_source(r):r[0]['sha256']='0'*64
    def wrong_metric(r):r[0]['oldAdapter']['tp']+=1;r[0]['newAdapter']['tp']+=1
    cases=[('semantic-duplicate-queue','detail-jsproof-queue',lambda r:r.append(r[0]),check_pairs),
           ('semantic-js-subset-drift','detail-jsproof-queue',lambda r:next(x for x in r if x['language']=='javascript').__setitem__('language','python'),check_pairs),
           ('semantic-forged-feasibility','detail-jsproof-feasibility',lambda r:r[0].__setitem__('runtime','authenticated'),check_pairs),
           ('semantic-lost-label','detail-v3-labels',missing_eligible,check_pairs),
           ('semantic-missing-prediction','detail-v3-predictions',missing_eligible,check_pairs),
           ('semantic-stale-site-sha','detail-jsproof-sites',wrong_source,check_pairs),
           ('semantic-fake-factor-metric','detail-jsproof-factorial',wrong_metric,check_all_groups),
           ('semantic-stale-native-sha','detail-jsproof-raw-product',wrong_native_source,check_all_groups),
           ('semantic-missing-pair','detail-jsproof-pairs',lambda r:r.pop(0),check_all_groups)]
    with tempfile.TemporaryDirectory(prefix='evidence-negative-',dir=out) as folder:
        root=P(folder)
        for n,b in original.items():(root/(n+'.jsonl')).write_bytes(b)
        for name,target,edit,check in cases:
            p=root/(target+'.jsonl');data=rows(original[target]);edit(data);p.write_bytes(jl(data))
            try:check(handoff,root)
            except (ValueError,KeyError,TypeError) as error:
                results.append(dict(id=name,state='pass',reasonSha256=sha(str(error).encode())))
            else:raise ValueError('semantic mutation accepted '+name)
            finally:p.write_bytes(original[target])
    return results
def main():
    a=argparse.ArgumentParser()
    for k in ('handoff','archive','candidate','output'):a.add_argument('--'+k,type=P,required=True)
    a.add_argument('--skip-mutations',action='store_true');a=a.parse_args()
    handoff,archive,expected,out=[getattr(a,k).resolve() for k in ('handoff','archive','candidate','output')]
    require(not out.exists(),'fresh output required');out.mkdir(parents=True)
    receipts=out/'receipt.jsonl';data=zip_read(archive);m=manifest(data)
    require(m['hashes']=={n:sha(x) for n,x in data.items() if n!='manifest.json'},'member hash mismatch')
    base=zip_read(handoff/'source.zip');require(len(base)==981 and digest(base)==m['before'],'baseline mismatch')
    raw=load((handoff/'base.json').read_bytes());require(raw['files']=={n:sha(b) for n,b in base.items()},'supplied baseline membership')
    r=invoke('xxl.py',['review',archive,out/'fresh'],handoff)
    emit(receipts,receipt(r,'original-intake'))
    require(r['exit']==0,'trusted original review failed')
    fresh=out/'fresh';root=fresh/'candidate';candidate={}
    for p in root.rglob('*'):
        if p.is_file():
            require(not p.is_symlink(),'reconstructed symlink forbidden')
            candidate[p.relative_to(root).as_posix()]=p.read_bytes()
    require(digest(candidate)==m['after'],'independent candidate digest')
    for n,b in candidate.items():require((expected/n).is_file() and (expected/n).read_bytes()==b,'candidate actual bytes differ '+n)
    scope=scopecheck(base,candidate,m['files'])
    expected_tree=invoke('xxl.py',['tree',expected],handoff)
    require(expected_tree['exit']==0 and expected_tree['stdout'].strip().decode()==m['after'],'actual final scoped tree differs')
    emit(receipts,dict(id='candidate-bytes',state='pass',archiveSha256=sha(archive.read_bytes()),members=len(data),memberHashes=len(m['hashes']),tree=m['after'],files=len(candidate),scope=scope))
    for tool in ('compare.py','recount.py','trace.py'):
        r=invoke(tool,[fresh],handoff);emit(receipts,receipt(r,tool));require(r['exit']==0,tool+' rejected')
    counts=check_pairs(handoff,fresh/'evidence');emit(receipts,dict(id='independent-strict-cardinality',state='pass',**counts))
    for row in check_all_groups(handoff,fresh/'evidence'):emit(receipts,dict(id='independent-factor-cardinality',state='pass',**row))
    # Reverse exact patch bytes on a fresh independent copy of reconstructed
    # source, verify both file content and absence of additions.
    rollback=out/'rollback';shutil.copytree(root,rollback)
    for row in m['files']:
        n=row['path'];p=rollback/n
        require(row['after']==(sha(p.read_bytes()) if p.is_file() else None),'rollback after hash')
        if row['before'] is None:p.unlink()
        else:
            require(sha(base[n])==row['before'],'rollback before hash');p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(base[n])
    restored={p.relative_to(rollback).as_posix():p.read_bytes() for p in rollback.rglob('*') if p.is_file()}
    require(restored==base,'rollback bytes/membership differ')
    emit(receipts,dict(id='exact-rollback',state='pass',files=len(restored),extras=0,tree=digest(restored)))
    if not a.skip_mutations:
        tamper=mutations(archive,data,handoff,out)
        for row in tamper:emit(receipts,dict(kind='tamper',**row))
        for row in semantic_mutations(handoff,fresh/'evidence',out):emit(receipts,dict(kind='semantic-tamper',**row))
    print(json.dumps(dict(tree=m['after'],archiveSha256=sha(archive.read_bytes()),scope=scope,rollback=len(restored),counts=counts,tamper=0 if a.skip_mutations else len(tamper)),sort_keys=True))
if __name__=='__main__':main()
