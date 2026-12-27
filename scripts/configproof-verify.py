"""Independent, standard-library ConfigProof integrity/accounting verifier.
It does not import the scanner, acquisition tool or matcher, and does not
claim source accuracy. Run original xxl.py review BEFORE any candidate tests.
"""
import argparse, collections, hashlib, json, pathlib, re, sys, zipfile
from pathlib import Path
H=lambda x:hashlib.sha256(x).hexdigest()
SCHEMAS={'schemas/configproof-v1.schema.json':'846009d874821e645395908aee208eb9013727535d7bc9653488b99cff261ec5','schemas/configproof-manifest-v1.schema.json':'0c4005e7fae668e286bbf7fd099f9e867bac86a93cc5fc798ac38846e9cce0e4'}
def fail_if(not_ok,msg):
    if not_ok:raise ValueError(msg)
def unique(pairs):
    result={}
    for k,v in pairs:
        fail_if(k in result,'duplicate field')
        result[k]=v
    return result
def parse(s):return json.loads(s,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
def readrows(b):return [parse(x) for x in b.splitlines() if x.strip()]
def j(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def ordered(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def ident(rows,fn):
    out={}
    for x in rows:
        k=fn(x);fail_if(k in out,'duplicate identity');out[k]=x
    return out
def check_input(h):
    # Only named files from the supplied checksum manifest, not a checkout.
    sums=(h/'SHA256SUMS').read_bytes()
    fail_if(H(sums)!='dab7a58596bf1ea9139d76b537a7cdc4dd3d7ec8469d7ef7f8d7f23acdc3aabf','untrusted input manifest')
    seen=set()
    for line in sums.decode().splitlines():
        expected,n=line.split('  ',1);p=Path(n)
        fail_if(n in seen,'duplicate input manifest path');seen.add(n)
        fail_if(p.is_absolute() or '..' in p.parts or not (h/p).is_file(),'bad input member')
        fail_if(H((h/p).read_bytes())!=expected,'stale handoff digest')
def verify_evidence(h,ev):
    def rows(n):return readrows(ev['detail-configproof-'+n+'.jsonl'])
    m=rows('manifest');fail_if(len(m)!=1,'manifest cardinality');m=m[0]
    fail_if(set(m)!={'version','legacyPopulation','legacyJS','legacyAll','sourceA','sourceB','configQueue','legacySites','projection','oldAcquisitionSeal','newAcquisitionSeal','referenceCount','files'} or type(m.get('version')) is not int or m['version']!=1,'bad evidence version/shape')
    required={'detail-configproof-'+x+'.jsonl' for x in ('matrix','sites','claims','transition','raw','files','receipts','projection','references','acquisition')}
    fail_if(set(m['files'])!=required,'evidence manifest member set changed')
    for n,s in m['files'].items():
        fail_if(n not in ev or not n.startswith('detail-configproof-') or H(ev[n])!=s,'evidence digest mismatch')
    fail_if(m['configQueue']!=H((h/'configuration-queue.jsonl').read_bytes()) or m['legacySites']!=H((h/'prior/detail-jsbench-site-ledger.jsonl').read_bytes()),'stale reference')
    fail_if(m['sourceA']!=H(ev['detail-configproof-source-a-sealed.jsonl']) or m['sourceB']!=H(ev['detail-configproof-skeptic-source.jsonl']),'stale reviewer seal')
    fail_if(m['sourceA']!='7b101257b52903e4f25e7605ad804b20f91097b2a9ff7ecbfd40cf7633bd6487' or m['sourceB']!='91de2644bb081fd389a1bf190617f88305e16fed26a7ae72aacc8c9a94ece168','reviewer seal differs from first look')
    fail_if(m['legacyPopulation']!=26 or m['legacyJS']!=123 or m['legacyAll']!=315,'population promotion')
    a=ident(rows('source-a-sealed'),lambda x:x['id']);b=ident(rows('skeptic-source'),lambda x:x['id'])
    queue=ident(readrows((h/'configuration-queue.jsonl').read_bytes()),lambda x:x['id'])
    ref=ident(rows('references'),lambda x:x['id'])
    fail_if(len(ref)!=26 or set(ref)!=set(queue) or set(ref)!=set(a) or set(ref)!=set(b) or m['referenceCount']!=26,'changed reference set')
    sp=ident(parse((h/'split.json').read_bytes()),lambda x:x['id'])
    admission=ident(parse((h/'expansion.json').read_bytes()),lambda x:x['id'])
    fail_if(len(admission)!=31 or set(admission)!=set(sp),'admission mismatch')
    prior=ident((x for x in readrows((h/'prior/detail-jsbench-site-ledger.jsonl').read_bytes()) if x['mode']=='project' and x['reference']['fields']['configuration']['state']=='supported'),lambda x:x['reference']['id'])
    fail_if(set(prior)!=set(ref),'legacy reference count conflict')
    # Independent relation/category decision, rather than importing projection.
    C={'algorithm-allowlist':('algorithm-allowlist','jwt-algorithm-allowlist'),'curve':('algorithm-curve-map','curve'),'salt-length':('salt-length','salt-length')}
    R={'declaration':('declaration','declaration'),'membership-check':('membership-check','validation'),'mutation':('conditional-mutation','mutation'),'default-assignment':('conditional-default','default-assignment')}
    fields=('file','split','sourceSha256','start','end','anchorStart','anchorEnd')
    for i,r in ref.items():
        q=queue[i];x=a[i];y=b[i]
        fail_if(any(z[k]!=q[k] for z in (r,x,y) for k in fields),'changed reference location')
        cat=C.get(x['category']);rel=R.get(x['relation'])
        c_ok=cat is not None and cat[0]==y['category'];r_ok=rel is not None and rel[0]==y['relation']
        ok=c_ok and r_ok
        expect=(cat[1],rel[1]) if ok else (None,None)
        expected_reason=None if ok else 'unresolved-helper-or-category' if not c_ok else 'unresolved-relation'
        fail_if(r['reason']!=expected_reason or r['language']!=q['language'] or r['legacyConfiguration']!=prior[i]['reference']['fields']['configuration']['value'],'reference field mutation')
        fail_if(set(r)!=set(q)|{'operation','category','relation','evaluable','reason','legacyConfiguration','tier','authority','runtime'},'unexpected reference fields')
        fail_if((r['category'],r['relation'])!=expect or r['evaluable'] is not ok or r['tier']!='source-only' or r['operation']!='configuration' or r['authority']!='not-established' or r['runtime']!='not-established','unsupported reference promotion')
    raw=ident(rows('raw'),lambda x:(x['mode'],x['file'],x['id']))
    projected=ident(rows('projection'),lambda x:(x['mode'],x['file'],x['id']))
    modes=('isolated','project');splits=('repair','replication')
    lengths={}
    for i,x in admission.items():
        p=h/x['path'];data=p.read_bytes();fail_if(H(data)!=x['sha256'] or x['sha256']!=sp[i]['sha256'],'admission source changed')
        lengths[i]=len(data.decode('utf-8'))
    order=('start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','relation','category','basis','completeness')
    operations=set('configuration digest mac kdf signing verification key-generation key-import key-export key-wrap key-unwrap encryption decryption key-management randomness comparison signature cipher encapsulate decapsulate token-decoding certificate certificate-validation'.split())
    relations=set('argument object-field validation declaration forwarded mutation default-assignment'.split())
    categories=set('algorithm-selector key-length key-usage hash-selector iterations salt-length iv nonce tag-length padding curve extractability key-format jwt-algorithm-allowlist jwt-validation-option key-validation normalization-selector other-option counter counter-length salt output-length encoding'.split())
    bases=set('public-module-request package-module-request internal-module-request local-source-validation'.split())
    kinds=set('normalize-algorithm validate-key validate-key-usage validate-key-length validate-algorithm key-type-check prepare-key jwt-sign jwt-verify jws-sign jws-verify jose-sign jose-verify digest-configuration mac-configuration signature-configuration cipher-configuration signature-call key-generation key-import key-export key-wrap key-unwrap webcrypto-digest webcrypto-sign webcrypto-verify webcrypto-encrypt webcrypto-decrypt webcrypto-generate-key webcrypto-import-key webcrypto-export-key webcrypto-derive-bits webcrypto-derive-key webcrypto-wrap-key webcrypto-unwrap-key pbkdf2 hkdf scrypt key-format operation-argument policy-declaration policy-default-assignment policy-membership-check policy-mutation policy-helper-request'.split())
    for k,x in raw.items():
        i=x['file'];p=admission[i]
        fail_if(set(x)!=set(order)|{'id','mode','file','split','sourceSha256'} or x['mode'] not in modes or x['split']!=sp[i]['split'] or x['sourceSha256']!=p['sha256'],'raw scope conflict')
        fail_if(any(type(x[f])!=int for f in order[:6]),'noninteger span')
        fail_if(not 0<=x['start']<=x['anchorStart']<x['anchorEnd']<=x['end']<=lengths[i] or not 0<=x['configStart']<x['configEnd']<=lengths[i],'raw coordinate conflict')
        fail_if(x['relation']!='forwarded' and not x['start']<=x['configStart']<x['configEnd']<=x['end'],'configuration outside operation')
        fail_if(x['operation'] not in operations or x['operationKind'] not in kinds or x['relation'] not in relations or x['category'] not in categories or x['basis'] not in bases or x['completeness'] not in ('explicit','default-syntax','uncertain'),'unknown fact enums')
        policy_rel={'policy-declaration':'declaration','policy-default-assignment':'default-assignment','policy-membership-check':'validation','policy-mutation':'mutation','policy-helper-request':'argument'}
        is_policy=x['operationKind'] in policy_rel
        fail_if(is_policy!=(x['basis']=='local-source-validation') or is_policy and (x['operation']!='configuration' or x['relation']!=policy_rel[x['operationKind']] or x['operationKind']=='policy-helper-request' and x['completeness']!='uncertain'),'incoherent policy fact')
        fileid='cfgfile-'+H(ordered([p['path'],p['sha256']]))[:40]
        fid='cfg1-'+H(ordered([fileid]+[x[f] for f in order]))[:40]
        fail_if(fid!=x['id'],'forged native fact identity')
        ok=x['operation']=='configuration' and x['completeness'] in ('explicit','default-syntax')
        fail_if((k in projected)!=ok or ok and projected[k]!=x,'projection mutation')
    fail_if(not set(projected)<=set(raw),'fabricated projection')
    fail_if(H(ev['detail-configproof-projection.jsonl'])!=m['projection'],'projection digest mismatch')
    # Bind acquisition evidence to exact rows and explicit mode/file groups.
    ac=ident(rows('acquisition'),lambda x:x['old']);fail_if(set(ac)!={True,False},'acquisition phases')
    empty_hash=H(b'')
    for old,seal in ac.items():
        sealdigest=H(j(seal)+b'\n')
        fail_if(m['oldAcquisitionSeal' if old else 'newAcquisitionSeal']!=sealdigest,'acquisition seal mismatch')
        fail_if(seal['expansionSha256']!=H((h/'expansion.json').read_bytes()) or seal['splitSha256']!=H((h/'split.json').read_bytes()),'acquisition scope mutation')
        fail_if(seal['factsSha256']!=(empty_hash if old else H(ev['detail-configproof-raw.jsonl'])) or seal['filesSha256']!=(empty_hash if old else H(ev['detail-configproof-files.jsonl'])) or seal['rawFacts']!=(0 if old else len(raw)),'acquisition fact loss')
    receipts=rows('receipts');files=ident(rows('files'),lambda x:(x['mode'],x['file']))
    groups=collections.defaultdict(list)
    for i,x in admission.items():
        if Path(x['path']).suffix in ('.js','.mjs','.cjs','.jsx','.ts','.mts','.cts','.tsx'):groups[x['repo']].append(i)
    js_ids={i for group in groups.values() for i in group}
    fail_if(set(files)!={(mode,i) for mode in modes for i in js_ids},'file coverage missing')
    reasons=set('unsupported-language source-cap invalid-unicode declaration-only syntax-error node-cap fact-cap parser-or-analysis-limit privileged-binding-unverified provider-mutation provider-escape provider-mutation-cap provider-escape-cap selector-analysis-cap binding-resolution-cap dynamic-scope ambiguous-option object-budget unresolved-module project-bounded unsupported-option-shape option-escape option-write alias-budget invalid-project-input unbound-method'.split())
    factcounts=collections.Counter((x['mode'],x['file']) for x in raw.values())
    for (mode,i),f in files.items():
        fail_if(type(f['count']) is not int or type(f['sourcePoints']) is not int,'integer file counts required')
        fail_if(set(f)!={'count','file','mode','reasons','sourcePoints','sourceSha256','split','status'} or len(f['reasons'])!=len(set(f['reasons'])) or not set(f['reasons'])<=reasons,'unexpected file fields/reasons')
        fail_if(f['count']!=factcounts[(mode,i)] or f['split']!=sp[i]['split'] or f['sourceSha256']!=admission[i]['sha256'] or f['sourcePoints']!=lengths[i] or f['status'] not in ('parsed','partial','rejected','unavailable','unsupported') or f['status'] in ('rejected','unavailable','unsupported') and f['count']!=0,'file coverage mismatch')
    for product in ('old','new'):
        r=[x for x in receipts if x['product']==product]
        unique_receipts=ident(r,lambda x:(x['mode'],x['group']))
        fail_if(len(r)!=ac[product=='old']['calls'] or len(r)!=len(modes)*len(groups) or H(b''.join(j(x)+b'\n' for x in r))!=ac[product=='old']['receiptsSha256'],'receipt seal mismatch')
        for mode in modes:
            for n,(_,g) in enumerate(sorted(groups.items())):
                x=unique_receipts[(mode,n)]
                fail_if(set(x)!={'product','mode','group','files','exit','ms','stdoutSha256','stderrSha256','stdoutBytes','stderrBytes'} or type(x['ms']) not in (float,int) or x['ms']<0,'unexpected receipt fields')
                fail_if(x['files']!=g or not all(re.fullmatch('[0-9a-f]{64}',x[k]) for k in ('stdoutSha256','stderrSha256')),'receipt wrong scope')
                fail_if(product=='old' and (x['exit']!=2 or x['stdoutBytes']!=0 or x['stdoutSha256']!=empty_hash) or product=='new' and (x['exit'] not in (0,2) or x['stdoutBytes']<=0),'wrong native exit')
    history=readrows((h/'prior/detail-jsbench-replay-raw.jsonl').read_bytes())
    prior_exact={(x['mode'],x['file'],x['sha256'],f['start'],f['end'],f['anchorStart'],f['anchorEnd'],f['operation']) for x in history if x['phase']=='final' for f in x['facts']}
    prior_geometry={x[:-1] for x in prior_exact}
    # Capacity by exact-key group; verify every claimed assignment separately.
    geometry=fields+('operation','relation','category')
    getkey=lambda x:tuple(x[f] for f in geometry)
    site=ident(rows('sites'),lambda x:(x['mode'],x['id']))
    claims=ident(rows('claims'),lambda x:(x['mode'],x['file'],x['prediction']))
    transitions=ident(rows('transition'),lambda x:(x['mode'],x['label']))
    matrix=ident(rows('matrix'),lambda x:(x['mode'],x['split'],x['product'],x['projection']))
    fail_if(len(site)!=52 or len(transitions)!=52 or len(matrix)!=16 or set(claims)!=set(raw),'ledger coverage mismatch')
    counts=[]
    for mode in modes:
        for split in splits:
            rn={i:x for i,x in ref.items() if x['split']==split};pn={k:x for k,x in projected.items() if x['mode']==mode and x['split']==split}
            raw_n={k:x for k,x in raw.items() if x['mode']==mode and x['split']==split}
            rr=collections.Counter(getkey(x) for x in rn.values() if x['evaluable']);pp=collections.Counter(getkey(x) for x in pn.values())
            capacity=sum((rr&pp).values());used=set()
            for i,x in rn.items():
                s=site[(mode,i)];t=transitions[(mode,i)]
                fail_if(set(s)!=set(x)|{'mode','match','residual','nativeAtSite','transition'} or set(t)!={'mode','split','file','label','oldOld','oldNew','newOld','newNew','classification'},'unexpected site or transition fields')
                fail_if(any(s[k]!=v for k,v in x.items()) or t['file']!=x['file'] or t['split']!=split,'site/transition changed')
                match=s['match']
                fail_if(t['oldOld'] is not None or t['oldNew'] is not None or t['newOld'] is not None or t['newNew']!=match,'false four-way attribution')
                if match is not None:
                    k=(mode,x['file'],match)
                    fail_if(not x['evaluable'] or k not in pn or k in used or getkey(x)!=getkey(pn[k]),'forged or reused assignment')
                    used.add(k)
                fail_if(t['classification']!=('joint' if match else 'unmatched'),'bad transition')
                at={y['id'] for y in raw_n.values() if all(y[q]==x[q] for q in fields)}
                residual='matched' if match else x['reason'] if not x['evaluable'] else 'no-native-exact-site' if not at else 'relation-category-or-uncertainty-mismatch'
                fail_if(len(s['nativeAtSite'])!=len(set(s['nativeAtSite'])) or set(s['nativeAtSite'])!=at or s['residual']!=residual or s['transition']!=('joint' if match else 'unmatched'),'lost exact evidence')
            fail_if(len(used)!=capacity,'incomplete one-use matching')
            for k,x in raw_n.items():
                c=claims[k];d='paired' if k in used else 'unassessed' if k in pn else 'withheld'
                was=tuple(x[k] for k in ('mode','file','sourceSha256','start','end','anchorStart','anchorEnd','operation')) in prior_exact
                geom=tuple(x[k] for k in ('mode','file','sourceSha256','start','end','anchorStart','anchorEnd')) in prior_geometry
                fail_if(set(c)!={'mode','split','file','prediction','sourceSha256','disposition','detectorFact','authority','runtime'} or c['detectorFact']!=('existing-operation-new-field' if was else 'existing-geometry-new-operation' if geom else 'new-native-source-syntax'),'fact attribution tamper')
                fail_if(c['disposition']!=d or c['sourceSha256']!=x['sourceSha256'] or c['split']!=split or c['authority']!='not-established' or c['runtime']!='not-established','claim tamper')
            total=len(rn);evaluable=sum(x['evaluable'] for x in rn.values())
            for pr in ('old','new'):
                for ad in ('old','new'):
                    p=matrix[(mode,split,pr,ad)];joint=pr==ad=='new';tp=capacity if joint else 0
                    expected={'full':total,'evaluable':evaluable,'matched':tp,'conditionalMisses':evaluable-tp,'fullUnmatched':total-tp,'availability':evaluable/total if total else None,'conditionalRecall':tp/evaluable if evaluable else None,'precision':None,'f1':None,'rawFacts':len(raw_n) if pr=='new' else 0,'projected':len(pn) if joint else 0,'unassessedPredictions':len(pn)-tp if joint else 0,'legacyStrictCredit':0}
                    fail_if(any(type(p[k]) is not int for k in ('full','evaluable','matched','conditionalMisses','fullUnmatched','rawFacts','projected','unassessedPredictions','legacyStrictCredit')),'integer matrix counts required')
                    fail_if(set(p)!=set(expected)|{'mode','split','product','projection'},'unexpected matrix fields')
                    fail_if(any(p[k]!=v for k,v in expected.items()),'counter or rate mismatch')
            counts.append({'mode':mode,'split':split,'full':total,'evaluable':evaluable,'matched':capacity,'raw':len(raw_n),'projected':len(pn)})
    return {'raw':len(raw),'projected':len(projected),'claims':len(claims),'sites':len(site),'matrix':counts}
def archive(h,path):
    check_input(h)
    with zipfile.ZipFile(path) as z:
        ns=z.namelist();fail_if(len(ns)!=len(set(ns)) or len({n.casefold() for n in ns})!=len(ns),'duplicate archive member')
        fail_if(any(Path(n).is_absolute() or '..' in Path(n).parts or '\\' in n for n in ns),'unsafe archive')
        data={n:z.read(n) for n in ns}
    m=parse(data.pop('manifest.json'))
    fail_if({n:H(b) for n,b in data.items()}!=m['hashes'],'archive member digest mismatch')
    basedoc=parse((h/'base.json').read_bytes());base=basedoc['files'];after=dict(base)
    fail_if(m['base']!=basedoc['commit'],'wrong archive base')
    deletes=[];seen=set()
    for r in m['files']:
        p=r['path'];fail_if(p in seen or base.get(p)!=r['before'],'wrong baseline hash')
        seen.add(p)
        if r['after'] is None:after.pop(p);deletes.append(p)
        else:
            fail_if(H(data['changes/'+p])!=r['after'],'changed patch digest')
            after[p]=r['after']
    fail_if(deletes or H(j(base))!=m['before'] or H(j(after))!=m['after'],'tree digest mismatch')
    fail_if({k[8:] for k in data if k.startswith('changes/')}!={p for p in seen if p in after},'unlisted change bytes')
    for name,keys in [('detail-v3-labels.jsonl',('id',)),('detail-v3.jsonl',('phase','file','label','prediction')),('detail-v2.jsonl',('phase','mode','label','prediction'))]:
        org=readrows((h/'prior'/name).read_bytes());new=readrows(data[name])
        if name=='detail-v3-labels.jsonl':fail_if(ident(org,lambda x:x['id'])!=ident(new,lambda x:x['id']),'historical label edit')
        else:
            k=lambda x:tuple(x.get(y) for y in keys)
            fail_if(collections.Counter(map(k,org))!=collections.Counter(map(k,new)),'legacy pair identity edit')
    for p,digest in SCHEMAS.items():fail_if(after.get(p)!=digest or H(data.get('changes/'+p,b''))!=digest,'changed schema')
    result=verify_evidence(h,data);return {'tree':m['after'],'base':m['before'],'members':len(ns),'changed':len(seen),'baseFiles':len(base),**result}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--handoff',type=Path,required=True);g=p.add_mutually_exclusive_group(required=True);g.add_argument('--archive',type=Path);g.add_argument('--evidence',type=Path);a=p.parse_args()
    h=a.handoff.resolve()
    if a.archive:res=archive(h,a.archive)
    else:
        check_input(h);res=verify_evidence(h,{p.name:p.read_bytes() for p in a.evidence.glob('detail-*.jsonl')})
    print(json.dumps(res,sort_keys=True))
if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,OSError,zipfile.BadZipFile):sys.exit('ConfigProof independent integrity check rejected.')
