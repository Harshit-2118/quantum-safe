"""Offline source-configuration diagnostic; acquisition is label-blind.
Explicit admission only. The evaluator uses two pre-scoring source ledgers and
the original supported configuration reference population. No labels enter CLI.
"""
import argparse, collections, hashlib, json, os, pathlib, subprocess, sys, time
from pathlib import Path
MODES=('isolated','project')
SPLITS=('repair','replication')
HASH=lambda b: hashlib.sha256(b).hexdigest()
def need(q,msg):
    if not q: raise ValueError(msg)
def unique(pairs):
    a={}
    for k,v in pairs:
        need(k not in a,'duplicate json field'); a[k]=v
    return a
def decode(b):
    return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
def read(p): return decode(p.read_bytes())
def rows(p): return [decode(x) for x in p.read_bytes().splitlines() if x.strip()]
def canon(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def write(p,a): p.write_bytes(b''.join(canon(x)+b'\n' for x in a))
def sha(p): return HASH(p.read_bytes())
def idx(rows, key):
    d={}
    for r in rows:
        k=key(r);need(k not in d,'duplicate identity');d[k]=r
    return d
def load_admission(h):
    a=read(h/'expansion.json');s=idx(read(h/'split.json'),lambda x:x['id'])
    need(len(a)==len(s)==31,'admission count')
    result={}
    for x in a:
        i=x['id'];p=Path(x['path']);need(not p.is_absolute() and p.parts[0]=='expansion' and '..' not in p.parts,'invalid admitted path')
        src=(h/p).resolve(strict=True);need(src.is_relative_to(h) and src==h/p and src.is_file(),'wrong root')
        b=src.read_bytes();need(HASH(b)==x['sha256']==s[i]['sha256'] and x['repo']==s[i]['repo'],'source digest mismatch')
        need(s[i]['split'] in SPLITS and i not in result,'invalid split or unique ID')
        lang='javascript' if p.suffix in ('.js','.mjs','.cjs','.jsx') else 'typescript' if p.suffix in ('.ts','.mts','.cts','.tsx') else 'other'
        result[i]={'id':i,'path':x['path'],'sha':x['sha256'],'split':s[i]['split'],'repo':x['repo'],'language':lang,'points':len(b.decode('utf-8'))}
    need(len({x['sha'] for x in result.values()})==31,'duplicate admitted bytes')
    return result
def distinct_output(out,*inputs):
    need(not out.exists() and all(not out.is_relative_to(p) and not p.is_relative_to(out) for p in inputs),'output must be new and disjoint')
def acquire(h,c,out,node,old=False):
    distinct_output(out,h,c); need(Path(node).is_absolute() and Path(node).is_file(),'absolute existing Node required')
    adm=load_admission(h);out.mkdir(parents=True)
    groups=collections.defaultdict(list)
    for x in adm.values():
        if x['language']!='other':groups[x['repo']].append(x)
    report_rows=[];facts=[];receipts=[]
    for mode in MODES:
        for n,(repo,entries) in enumerate(sorted(groups.items())):
            args=[node,str(c/'scripts/recovery-inventory.mjs'),'--root',str(h),'--mode',mode,'--config-proof']
            for e in entries:args+=['--file',e['path']]
            t=time.monotonic()
            p=subprocess.run(args,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,env={**os.environ,'npm_config_offline':'true','GOPROXY':'off','GOSUMDB':'off'})
            rc={'product':'old' if old else 'new','mode':mode,'group':n,'files':[e['id'] for e in entries],'exit':p.returncode,'ms':round((time.monotonic()-t)*1000,2),'stdoutSha256':HASH(p.stdout),'stderrSha256':HASH(p.stderr),'stdoutBytes':len(p.stdout),'stderrBytes':len(p.stderr)}
            need(len(p.stdout)<=16*1024**2 and len(p.stderr)<=10000,'report budget')
            if old:
                need(p.returncode==2 and not p.stdout,'legacy option unexpectedly accepted')
                receipts.append(rc);continue
            need(p.returncode in (0,2) and p.stdout,'native configuration CLI failed')
            d=decode(p.stdout);need(d['scope']=='local-configuration-proof' and d['version']==1 and d['mode']==mode and d['authenticatedAuthority']=='not-established' and d['runtime']=='not-established','untrusted report')
            byhash=idx(d['files'],lambda x:x['sourceSha256'])
            need(set(byhash)=={e['sha'] for e in entries},'wrong report files')
            need(len({e['id'] for e in d['files']})==len(entries),'duplicate config file')
            for e in entries:
                a=byhash[e['sha']];need(a['language']==e['language'],'file language mismatch')
                report_rows.append({'mode':mode,'file':e['id'],'split':e['split'],'sourceSha256':e['sha'],'sourcePoints':e['points'],'status':a['status'],'reasons':a['reasons'],'count':len(a['facts'])})
                for f in a['facts']:
                    need(set(f)=={'id','start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','relation','category','basis','completeness'},'unexpected fact fields')
                    need(all(type(f[k])==int for k in ('start','end','anchorStart','anchorEnd','configStart','configEnd')),'invalid coordinates')
                    need(0<=f['start']<=f['anchorStart']<f['anchorEnd']<=f['end']<=e['points'] and 0<=f['configStart']<f['configEnd']<=e['points'],'invalid span')
                    facts.append({'mode':mode,'file':e['id'],'split':e['split'],'sourceSha256':e['sha'],**f})
            # stdout is already closed/redacted local report. Store exact bytes only locally.
            (out/f'{mode}-{n}.json').write_bytes(p.stdout);receipts.append(rc)
    idx(facts,lambda x:(x['mode'],x['file'],x['id']))
    write(out/'facts.jsonl',sorted(facts,key=lambda x:(x['mode'],x['file'],x['id'])))
    write(out/'files.jsonl',report_rows);write(out/'receipts.jsonl',receipts)
    seal={'old':old,'expansionSha256':sha(h/'expansion.json'),'splitSha256':sha(h/'split.json'),'factsSha256':sha(out/'facts.jsonl'),'filesSha256':sha(out/'files.jsonl'),'receiptsSha256':sha(out/'receipts.jsonl'),'rawFacts':len(facts),'calls':len(receipts)}
    (out/'seal.json').write_bytes(canon(seal)+b'\n')
    print(json.dumps(seal));return seal
def ref_crosswalk(a,b):
    """Independent source-ledger reconciliation, no product inspection."""
    categories={('algorithm-allowlist','algorithm-allowlist'):'jwt-algorithm-allowlist',('curve','algorithm-curve-map'):'curve',('salt-length','salt-length'):'salt-length'}
    relations={('membership-check','membership-check'):'validation',('declaration','declaration'):'declaration',('mutation','conditional-mutation'):'mutation',('default-assignment','conditional-default'):'default-assignment'}
    if (a['category'],b['category']) not in categories: return None,None,'unresolved-helper-or-category'
    if (a['relation'],b['relation']) not in relations: return None,None,'unresolved-relation'
    return categories[a['category'],b['category']],relations[a['relation'],b['relation']],None
def key(x):
    return tuple(x[k] for k in ('file','split','sourceSha256','start','end','anchorStart','anchorEnd','operation','relation','category'))
def project(facts):
    # Projection is strictly label-blind. Only complete source relationships.
    return [dict(x) for x in facts if x['operation']=='configuration' and x['completeness'] in ('explicit','default-syntax')]
def reference_population(h,a_path,b_path):
    adm=load_admission(h)
    a=idx(rows(a_path),lambda x:x['id']);b=idx(rows(b_path),lambda x:x['id']);queue=idx(rows(h/'configuration-queue.jsonl'),lambda x:x['id'])
    orig=idx((x for x in rows(h/'prior/detail-jsbench-site-ledger.jsonl') if x['mode']=='project' and x['reference']['fields']['configuration']['state']=='supported'),lambda x:x['reference']['id'])
    need(set(a)==set(b)==set(queue)==set(orig) and len(a)==26,'reference identity conflict')
    result=[]
    for i,q in sorted(queue.items()):
        aa,bb,old=a[i],b[i],orig[i]
        for x in (aa,bb):
            need(all(x[k]==q[k] for k in ('file','split','sourceSha256','start','end','anchorStart','anchorEnd')),'source reviewer geometry conflict')
        need(q['sourceSha256']==adm[q['file']]['sha'] and q['split']==adm[q['file']]['split'],'queue admission mismatch')
        need(old['original']['operation']=='configuration' and old['original']['evidenceTier']=='source-only' and old['reference']['raw']['span']==[q['start'],q['end']] and old['reference']['raw']['selector']==[q['anchorStart'],q['anchorEnd']],'original reference scope changed')
        category,relation,reason=ref_crosswalk(aa,bb)
        result.append({**q,'operation':'configuration','category':category,'relation':relation,'evaluable':reason is None,'reason':reason,'legacyConfiguration':old['reference']['fields']['configuration']['value'],'tier':'source-only','authority':'not-established','runtime':'not-established'})
    return result
def assign(refs,preds):
    r=collections.defaultdict(list);p=collections.defaultdict(list)
    for x in refs:
        if x['evaluable']:r[key(x)].append(x)
    for x in preds:p[key(x)].append(x)
    pairs=[]
    for k in sorted(r.keys()&p.keys()):
        pairs.extend({'label':x['id'],'prediction':y['id'],'file':x['file']} for x,y in zip(sorted(r[k],key=lambda x:x['id']),sorted(p[k],key=lambda x:x['id'])))
    return pairs
def evaluate(h,old,new,a,b,out):
    distinct_output(out,h,old,new,a.parent,b.parent)
    for p in (old,new):
        ss=read(p/'seal.json')
        need(ss['factsSha256']==sha(p/'facts.jsonl') and ss['filesSha256']==sha(p/'files.jsonl') and ss['receiptsSha256']==sha(p/'receipts.jsonl'),'stale projection seal')
        need(ss['expansionSha256']==sha(h/'expansion.json') and ss['splitSha256']==sha(h/'split.json'),'stale admission')
    oldfacts=rows(old/'facts.jsonl');newfacts=rows(new/'facts.jsonl');need(not oldfacts and read(old/'seal.json')['old'] is True and read(new/'seal.json')['old'] is False,'invalid product phase')
    idx(newfacts,lambda x:(x['mode'],x['file'],x['id']))
    projection=project(newfacts)
    out.mkdir(parents=True)
    write(out/'detail-configproof-projection.jsonl',projection)
    # Only after the label-blind projection is sealed.
    projection_digest=sha(out/'detail-configproof-projection.jsonl')
    refs=reference_population(h,a,b)
    write(out/'detail-configproof-references.jsonl',refs)
    matrix=[];site=[];claims=[];transition=[]
    historic=rows(h/'prior/detail-jsbench-replay-raw.jsonl')
    prior_exact={(x['mode'],x['file'],x['sha256'],f['start'],f['end'],f['anchorStart'],f['anchorEnd'],f['operation']) for x in historic if x['phase']=='final' for f in x['facts']}
    prior_geometry={x[:-1] for x in prior_exact}
    for mode in MODES:
        for split in SPLITS:
            r=[x for x in refs if x['split']==split];raw=[x for x in newfacts if x['split']==split and x['mode']==mode];pp=[x for x in projection if x['split']==split and x['mode']==mode]
            pairs=assign(r,pp);paired=idx(pairs,lambda x:x['label']);used={(x['file'],x['prediction']) for x in pairs}
            all_count=len(r);eval_count=sum(x['evaluable'] for x in r);tp=len(pairs)
            for product,adapter in (('old','old'),('old','new'),('new','old'),('new','new')):
                joint=product==adapter=='new';nn=tp if joint else 0
                matrix.append({'mode':mode,'split':split,'product':product,'projection':adapter,'full':all_count,'evaluable':eval_count,'matched':nn,'conditionalMisses':eval_count-nn,'fullUnmatched':all_count-nn,'availability':eval_count/all_count if all_count else None,'conditionalRecall':nn/eval_count if eval_count else None,'precision':None,'f1':None,'rawFacts':len(raw) if product=='new' else 0,'projected':len(pp) if joint else 0,'unassessedPredictions':len(pp)-nn if joint else 0,'legacyStrictCredit':0})
            for ref in r:
                pair=paired.get(ref['id']);at=[x for x in raw if all(x[k]==ref[k] for k in ('file','sourceSha256','start','end','anchorStart','anchorEnd'))]
                why='matched' if pair else ref['reason'] if not ref['evaluable'] else 'no-native-exact-site' if not at else 'relation-category-or-uncertainty-mismatch'
                site.append({'mode':mode,**ref,'match':pair['prediction'] if pair else None,'residual':why,'nativeAtSite':[x['id'] for x in at],'transition':'joint' if pair else 'unmatched'})
                transition.append({'mode':mode,'split':split,'file':ref['file'],'label':ref['id'],'oldOld':None,'oldNew':None,'newOld':None,'newNew':pair['prediction'] if pair else None,'classification':'joint' if pair else 'unmatched'})
            for f in raw:
                claims.append({'mode':mode,'split':split,'file':f['file'],'prediction':f['id'],'sourceSha256':f['sourceSha256'],'disposition':'paired' if (f['file'],f['id']) in used else 'unassessed' if f in pp else 'withheld','detectorFact':'existing-operation-new-field' if tuple(f[k] for k in ('mode','file','sourceSha256','start','end','anchorStart','anchorEnd','operation')) in prior_exact else 'existing-geometry-new-operation' if tuple(f[k] for k in ('mode','file','sourceSha256','start','end','anchorStart','anchorEnd')) in prior_geometry else 'new-native-source-syntax','authority':'not-established','runtime':'not-established'})
    for name,content in [('matrix',matrix),('sites',site),('claims',claims),('transition',transition),('raw',newfacts),('files',rows(new/'files.jsonl')),('receipts',rows(old/'receipts.jsonl')+rows(new/'receipts.jsonl'))]:
        write(out/f'detail-configproof-{name}.jsonl',content)
    write(out/'detail-configproof-acquisition.jsonl',[read(old/'seal.json'),read(new/'seal.json')])
    manifest={'version':1,'legacyPopulation':26,'legacyJS':123,'legacyAll':315,'sourceA':sha(a),'sourceB':sha(b),'configQueue':sha(h/'configuration-queue.jsonl'),'legacySites':sha(h/'prior/detail-jsbench-site-ledger.jsonl'),'projection':projection_digest,'oldAcquisitionSeal':sha(old/'seal.json'),'newAcquisitionSeal':sha(new/'seal.json'),'referenceCount':len(refs),'files':{p.name:sha(p) for p in sorted(out.glob('detail-*.jsonl'))}}
    write(out/'detail-configproof-manifest.jsonl',[manifest])
    print(json.dumps([x for x in matrix if x['product']==x['projection']=='new']))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('acquire')
    for v in ('handoff','candidate','out'):q.add_argument('--'+v,type=Path,required=True)
    q.add_argument('--node',required=True);q.add_argument('--old',action='store_true')
    q=sub.add_parser('evaluate')
    for v in ('handoff','old','new','a','b','out'):q.add_argument('--'+v,type=Path,required=True)
    a=p.parse_args()
    if a.command=='acquire':acquire(a.handoff.resolve(),a.candidate.resolve(),a.out.resolve(),a.node,a.old)
    else:evaluate(*(getattr(a,v).resolve() for v in ('handoff','old','new','a','b','out')))
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.TimeoutExpired):sys.exit('ConfigProof measurement rejected.')
