"""Additive JSBench v1 diagnostic adapter over an unchanged frozen-score receipt.
Run only after independent source-first seals. Never imports/executes scanned code.
The contract and adapter policy define lexical translations, not legacy relabeling.
"""
from __future__ import annotations
from collections import Counter,defaultdict
from pathlib import Path
import argparse, copy, hashlib, json, re, runpy, sys, time
HERE=Path(__file__).resolve().parent
C=runpy.run_path(str(HERE/'jsbench_contract.py'))
# Exact handoff and first-look seals, pinned before scoring.
PINNED_INPUT='ca728a1e974775d2c5abfb086b85ddff5f5d0c59c7ed586a95c7b4498b1d7869'
PINNED_SOURCE='ac2870e7a87a82962083d17f0c1bb6509aba8ff7b8cda3fb11c73baaf5185bdb'
PINNED_SKEPTIC='45aa01a37f0ac7ba2da373ae7c9a226c3ec486d9da0f6c4c1fb63567cdee803e'
PINNED_PRIOR_PROOF='09054df51c703218f114d9660cbc9faf0259b6508bb5515d729012dc568098cb'
SAFE_PUBLIC_APIS={'createHmac','update','digest','timingSafeEqual','createHash','createPrivateKey','createPublicKey','createSecretKey'}
FIELDS=C['FIELDS']; MODES=('project','isolated'); SPLITS=('repair','replication')
# Independent, closed vocabulary from docs/jsbench-adapter.md. Not keyed by file,
# reference ID, source labels, filenames, or prediction membership.
LEXICAL={
 'createHmac':(('mac-create','HMAC','initialization'),('construct','HMAC','constructor'),('mac','HMAC','mac-configuration'),'public-lexical'),
 'update':(('mac-update','HMAC','update'),('update','HMAC','update'),('mac','HMAC','update'),'public-const-receiver'),
 'digest':(('mac-digest','HMAC','finalization'),('digest','HMAC','finalize'),('mac','HMAC','mac'),'public-const-receiver'),
 'timingSafeEqual':(('constant-time-compare','generic-compare','comparison'),('compare','constant-time comparison','verification-check'),('comparison','constant-time comparison','comparison'),'public-lexical'),
}
CONFIG={
 'algorithm-allowlist':({'algorithm-policy','algorithm-allowlist-check'},'algorithm-policy-syntax'),
 'algorithm-selection':({'algorithm-policy'},'algorithm-policy-syntax'),
 'algorithm-list-mutation':({'algorithm-policy'},'algorithm-policy-syntax'),
 'membership-test':({'algorithm-policy','algorithm-allowlist-check'},'algorithm-policy-syntax'),
 'curve-allowlist':({'algorithm-policy'},'algorithm-policy-syntax'),
 'predicate-bind':({'algorithm-policy'},'algorithm-policy-syntax'),
 'algorithm-default':({'algorithm-default-expression'},'algorithm-default-syntax'),
 'key-validation':({'key-type-check','key-constraint-check','validate-key-format'},'key-validation-syntax'),
 'signature-length-check':({'key-constraint-check'},'key-constraint-syntax'),
 'curve-check':({'key-constraint-check'},'key-constraint-syntax'),
 'digest-check':({'key-constraint-check'},'key-constraint-syntax'),
 'salt-length-policy':({'key-constraint-check','salt-length-default-assignment'},'key-constraint-syntax'),
 'key-size-policy':({'key-constraint-check'},'key-constraint-syntax'),
 'modulus-size-check':({'key-constraint-check'},'key-constraint-syntax'),
}

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def file_sha(p):return sha(p.read_bytes())
def read(p):return C['load_json'](p.read_bytes())
def rows(p):
    need(p.is_file() and not p.is_symlink() and p.stat().st_size<=32*1024**2,'missing or oversized receipt')
    with p.open('rb') as f:return [C['load_json'](l) for l in f if l.strip()]
def idx(rs,key=lambda r:r['id']):
    result={}
    for r in rs:
        k=key(r);need(k not in result,'duplicate receipt identity');result[k]=r
    return result
def write(out,name,rs):
    p=out/(name+'.jsonl')
    with p.open('xb') as f:
        for r in rs:f.write(canon(r)+b'\n')
    return p
def field(value=None, *, state='unavailable',basis='none',reason='not-established'):
    return {'state':'supported' if value is not None else state,'basis':basis if value is not None else 'none','value':value,'reason':reason}
def blank(reason='not-established',state='unavailable'):
    return {k:field(state=state,reason=reason) for k in FIELDS}
def spans(r):return (r['start'],r['end'],r['anchorStart'],r['anchorEnd'])
def tuples(r):return (r['operation'],r['family'],r['role'])
def raw_span(r):
    a,b,c,d=spans(r);return {'unit':'cp','span':[a,b],'selector':[c,d]}
def admitted(handoff):
    exp=idx(read(handoff/'expansion.json'));splits=idx(read(handoff/'split.json'));need(set(exp)==set(splits) and len(exp)==31,'admitted manifest mismatch')
    out={}
    for i,r in exp.items():
        p=Path(r['path']);need(not p.is_absolute() and p.parts and p.parts[0]=='expansion' and '..' not in p.parts and p.as_posix()==r['path'],'unadmitted path')
        q=handoff/p;need(q.is_file() and not q.is_symlink() and all(not (handoff/x).is_symlink() for x in p.parents),'linked admitted source')
        data=q.read_bytes();need(sha(data)==r['sha256']==splits[i]['sha256'],'source integrity mismatch')
        out[i]={'id':i,'path':r['path'],'sourceSha256':r['sha256'],'split':splits[i]['split'],'source':data}
    return out

def ref_view(label,a,b,f):
    # Original labels supply coordinate identity only; semantic fields derive
    # from two separately sealed source reviews. Contradictions are not voted away.
    if a is None and b is None:return blank('outside-JS-source-review','unsupported'),None
    need(a is not None and b is not None,'missing independent source review')
    for r in (a,b):
        need(r['id']==label['id'] and r['file']==label['file']==f['id'] and r['split']==f['split'] and r['sourceSha256']==f['sourceSha256'] and spans(r)==spans(label),'mismatched reviewer source identity')
    need(a['selectorTokenSha256']==b['selectorHash']==sha(f['source'].decode('utf8','strict')[label['anchorStart']:label['anchorEnd']].encode('utf8')),'review selector hash disagreement')
    intent=a['sourceIntent'];skeptic=b['annotation']; fields=blank('source-insufficient')
    # Default explicit withheld states; no package attribution from supplied repo path.
    for k in ('operation','family','role'):fields[k]=field(state='unsupported',reason=a['primaryObstacle'])
    for k in ('provider','authority'):fields[k]=field(reason='installed-or-privileged-origin-unavailable')
    fields['caller']=field(reason='supplied-copy-association-not-authenticated-caller')
    fields['reachability']=field(reason='target-not-executed')
    at=None
    for api,(src,other,native,qualification) in LEXICAL.items():
        if tuples(a)==src and (skeptic['operation'],skeptic['family'],skeptic['role'])==other and a['exactCallSelector'] and b['exactCall'] and a['providerAuthority']==qualification and a['requestedModule']=='node:crypto' and (b.get('lexicalRequest') or {}).get('request')=='node:crypto':
            need(at is None,'multiple reference lexical tuples')
            at=api
            for key,v in zip(('operation','family','role'),src):fields[key]=field(v,basis='source',reason='two-source-first-reviewers-exact-lexical-API')
            fields['provider']=field('node:crypto',basis='source',reason='public-module-request-not-installed-provenance')
            fields['authority']=field(qualification,basis='source',reason='static-lexical-qualification-not-authentication')
    if at is None and (a.get('operation') is not None or a.get('providerAuthority') in ('public-lexical','public-const-receiver')):
        for key in ('operation','family','role','provider','authority'):fields[key]=field(state='disputed',reason='independent-review-conjunction-not-met')
    # Concordant visible configuration syntax, not effective runtime values.
    if a.get('configurationContext') and intent['kind'] in CONFIG and skeptic['operation'] in CONFIG[intent['kind']][0] and a['identifierBoundary'] and b['exactNode']:
        fields['configuration']=field(CONFIG[intent['kind']][1],basis='source',reason='both-reviewers-visible-configuration-syntax-not-effective-value')
    else:fields['configuration']=field(reason='no-independent-exact-configuration-proof')
    return fields,at

def proof_fields(fact,proof,admitted_file,all_facts):
    """No reference side input. Fail closed on contradictory proof claims."""
    out=blank('no-independent-prediction-proof');out['reachability']=field(reason='target-not-executed')
    for key,v in zip(('operation','family','role'),tuples(fact)):
        out[key]=field(v,basis='native',reason='unchanged-native-hypothesis') if v not in ('unknown',None) else field(state='abstained',reason='native-generic-or-unknown')
    if proof is None:return out,None
    need(proof['sourceSha256']==admitted_file['sourceSha256'] and proof['path']==admitted_file['path'] and proof['split']==admitted_file['split'] and proof['file']==admitted_file['id'] and proof['nativeId']==fact['id'],'stale proof identity')
    pp=proof['proof'];need(set(pp)=={'qualification','requestedModule','definition','receiverDefinition','runtimeAuthority','lexicalBindingSha256','reason','origin','api','constructorApi'},'unexpected proof field');need(all(proof['fact'][k]==fact[k] for k in ('start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier')),'proof and native fact conflict')
    need(pp['runtimeAuthority']=='not-established' and fact['evidenceTier']=='source-only','authority or tier upgrade')
    qual=pp['qualification']; need(qual in ('public-lexical','public-const-receiver','unresolved'),'unknown qualification')
    if qual=='unresolved':
        need(pp['requestedModule'] is None and pp['definition'] is None and pp['receiverDefinition'] is None and pp['api'] is None and pp['constructorApi'] is None,'unresolved proof asserted origin')
        return out,None
    need(fact['provider']==pp['requestedModule']=='node:crypto','public provider proof mismatch')
    definition=pp['definition'];text=admitted_file['source'].decode('utf8','strict')
    need(type(definition) is dict and set(definition)=={'start','end'} and 0<=definition['start']<definition['end']<=fact['start'],'invalid public definition interval')
    literal=text[definition['start']:definition['end']]; origin=pp['origin']; ident=r'[A-Za-z_$][\w$]*'; module=r'[\"\'](?:node:)?crypto[\"\']'; patterns={'esm-namespace':rf'import\s+\*\s+as\s+{ident}\s+from\s+{module}\s*;?', 'esm-named':rf'import\s*\{{[^{{}};]+\}}\s*from\s+{module}\s*;?', 'commonjs-named':rf'\{{[^{{}};]+\}}\s*=\s*require\(\s*{module}\s*\)'}
    need(origin in patterns and re.fullmatch(patterns[origin],literal.strip()) is not None,'direct literal lexical declaration not present')
    need(pp.get('api') in SAFE_PUBLIC_APIS and isinstance(pp.get('lexicalBindingSha256'),str) and re.fullmatch(r'[a-f0-9]{64}',pp['lexicalBindingSha256']),'unknown public API or invalid lexical-binding digest')
    rd=pp['receiverDefinition'];api=pp.get('api')
    if qual=='public-const-receiver':
        need(isinstance(rd,dict) and set(rd)=={'start','end'} and definition['end']<=rd['start']<rd['end']<=fact['start'],'invalid receiver definition')
        ctors=[x for x in all_facts if x['start']==rd['start'] and x['end']==rd['end'] and x['provider']=='node:crypto'];need(len(ctors)==1,'receiver constructor absence or ambiguity')
        ctor=ctors[0];need(pp.get('constructorApi')=='createHmac' and tuples(ctor)==LEXICAL['createHmac'][2] and text[ctor['anchorStart']:ctor['anchorEnd']]=='createHmac','receiver constructor semantics not established')
    else:need(rd is None and pp['constructorApi'] is None,'public lexical proof includes receiver')
    need(text[fact['anchorStart']:fact['anchorEnd']]==api,'public proof selector not exact literal API; alias outside adapter scope')
    out['provider']=field('node:crypto',basis='source',reason='native-public-module-request-proof')
    out['authority']=field(qual,basis='source',reason='native-static-qualification-not-authentication')
    if api in LEXICAL:
        source,_,native,expected_qual=LEXICAL[api]
        # The selector token MUST be the exact public API proof, not nearby text.
        if qual==expected_qual and tuples(fact)==native and (qual!='public-const-receiver' or pp.get('constructorApi')=='createHmac'):
            for key,v in zip(('operation','family','role'),source):out[key]=field(v,basis='source',reason='closed-lexical-API-table-with-native-proof')
            return out,api
    return out,None

def make_row(id,f,r,fields):return {'id':id,'path':f['path'],'split':f['split'],'sourceSha256':f['sourceSha256'],'raw':raw_span(r),'fields':fields}
def coverage(doc):
    val=doc['status'];need(val in C['COVERAGES'],'unrecognized actual coverage');return val

def run(handoff,score,authority,review,out,phase):
    h=handoff.resolve(strict=True);score=score.resolve(strict=True);authority=authority.resolve(strict=True);review=review.resolve(strict=True);out=out.resolve()
    need(phase in ('base','final'),'invalid phase');need(not out.exists() and all(not out.is_relative_to(x) for x in (h,score,authority,review,HERE.parent)),'fresh external output required')
    start=time.monotonic();need(file_sha(h/'SHA256SUMS')==PINNED_INPUT,'wrong immutable handoff checksum list'); handoff_tool=runpy.run_path(str(h/'tools/xxl.py'));handoff_tool['verify']();fmap=admitted(h);labels=rows(h/'history/detail-v3-labels.jsonl');li=idx(labels);eligible={i:r for i,r in li.items() if r['inclusion']=='eligible'};need(len(labels)==479 and len(eligible)==315,'original label partition mismatch')
    need(file_sha(review/'detail-jsbench-source-seal.jsonl')==PINNED_SOURCE and file_sha(review/'detail-jsbench-skeptic-first-seal.jsonl')==PINNED_SKEPTIC,'source-first seal pin mismatch')
    source_seal,=rows(review/'detail-jsbench-source-seal.jsonl');skeptic_seal,=rows(review/'detail-jsbench-skeptic-first-seal.jsonl')
    need(set(source_seal['inputDigests'])=={'expansion.json','split.json','js-queue.jsonl'} and set(source_seal['members'])=={'detail-jsbench-source-admission.jsonl','detail-jsbench-source-census.jsonl','detail-jsbench-source-files.jsonl','detail-jsbench-source-sites.jsonl'},'incomplete source-first seal')
    for name,digest in source_seal['inputDigests'].items():need(name in ('expansion.json','split.json','js-queue.jsonl') and file_sha(h/name)==digest,'stale source-first seal input')
    for name,digest in source_seal['members'].items():need(re.fullmatch(r'detail-jsbench-source-[a-z-]+\.jsonl',name) and file_sha(review/name)==digest,'stale source-first seal member')
    for name,k in (('expansion.json','expansionSha256'),('split.json','splitSha256'),('js-queue.jsonl','queueSha256')):need(file_sha(h/name)==skeptic_seal[k],'stale skeptic seal input')
    for name,key in (('detail-jsbench-skeptic-first-sites.jsonl','siteHash'),('detail-jsbench-skeptic-first-census.jsonl','censusHash'),('detail-jsbench-skeptic-first-files.jsonl','reportHash')):need(file_sha(review/name)==skeptic_seal[key],'stale skeptic source-first member')
    jsq=idx(rows(h/'js-queue.jsonl'));a=idx(rows(review/'detail-jsbench-source-sites.jsonl'));b=idx(rows(review/'detail-jsbench-skeptic-first-sites.jsonl'))
    need(set(jsq)==set(a)==set(b) and set(jsq)<=set(eligible) and len(jsq)==123,'source-review partition mismatch')
    for i,q in jsq.items():
        need(q['sourceSha256']==fmap[q['file']]['sourceSha256'] and q['split']==fmap[q['file']]['split'] and spans(q)==spans(eligible[i]),'neutral coordinate mismatch')
    raw=idx([r for r in rows(score/'raw.jsonl') if r['phase']==phase],lambda r:(r['mode'],r['file']))
    allproj=[r for r in rows(score/'projected.jsonl') if r['phase']==phase]
    pairs=[r for r in rows(score/'pairs.jsonl') if r['phase']==phase and r['endpoint']=='strict']
    proof_rows=rows(authority/'proofs.jsonl');need(all(r['phase']==phase for r in proof_rows),'authority proof phase mismatch');proofs=idx(proof_rows,lambda r:(r['mode'],r['file'],r['nativeId']))
    fdocs=idx([r for r in rows(score/'files.jsonl') if r['phase']==phase],lambda r:(r['mode'],r['id']))
    need(set(raw)==set(fdocs)=={(m,k) for m in MODES for k in fmap},'mode/file admission mismatch')
    # Bind the newly executed proof to immutable historical proof semantics as an additional contrary check.
    history=h/'prior/detail-jsproof-authority-native-proof.jsonl';need(file_sha(history)==PINNED_PRIOR_PROOF,'historical proof receipt pin mismatch')
    sig=lambda r: tuple(r[k] for k in ('start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier'))
    oldp=idx(rows(history),lambda r:(r['mode'],r['file'],sig(r['fact'])));need(len(oldp)==len(proofs),'historic proof count drift')
    for row in proofs.values():
        prior=oldp[(row['mode'],row['file'],sig(row['fact']))]; bp=prior['bindingProof']; pp=row['proof']; receiver=bp.get('receiver'); lexical=bp.get('lexicalBinding')
        expected={'qualification':bp['qualification'],'requestedModule':bp['canonicalModuleSpecifier'],'definition':bp['definition'],'receiverDefinition':receiver and receiver['definition'],'runtimeAuthority':bp['authenticatedAuthority'],'lexicalBindingSha256':sha(lexical.encode()) if lexical else None,'reason':bp['invalidationReason'],'origin':bp['origin'],'api':bp['api'],'constructorApi':receiver and receiver['constructorApi']}
        need(expected==pp and prior['sourceSha256']==row['sourceSha256'],'current authority differs from sealed prior proof')
    needed_proofs={(m,k,v['id']) for (m,k),r in raw.items() for v in r['facts']};need(set(proofs)==needed_proofs,'proof set != raw source fact set')
    refs_by_mode={};preds_by_mode={};siteledger=[];predledger=[];reports=[];contractinputs=[];canonicalreports=[]
    for mode in MODES:
      files=[dict(path=f['path'],split=f['split'],sourceSha256=f['sourceSha256'],source=f['source'],coverage=coverage(fdocs[mode,i])) for i,f in sorted(fmap.items())]
      refs=[];preds=[]
      for i,l in sorted(eligible.items()):
        f=fmap[l['file']];rf,api=ref_view(l,a.get(i),b.get(i),f)
        if coverage(fdocs[mode,l['file']]) not in ('parsed','partial'):rf=blank('parser-coverage-unavailable')
        r=make_row(i,f,l,rf);refs.append(r)
        siteledger.append({'mode':mode,'file':f['id'],'languageScope':'javascript' if i in jsq else 'other','original':{k:l[k] for k in ('id','file','start','end','anchorStart','anchorEnd','operation','family','role','provider','inclusion','evidenceTier')},'reference':r,'lexicalAPI':api,'sourceReview':a[i]['primaryObstacle'] if i in a else None,'skepticCategory':b[i]['annotation']['category'] if i in b else None,'approval':'pending-human-review'})
      ps=idx([x for x in allproj if x['mode']==mode]);legacy_pairs=[r for r in pairs if r['mode']==mode]; paired=idx([r for r in legacy_pairs if r['prediction'] is not None],lambda r:r['prediction'])
      rawids={}
      for (m,f),rec in raw.items():
        if m==mode:
          for native_id,v in idx(rec['facts']).items():rawids[f,native_id]=v
      seenraw=set()
      need(len(ps)==420 and len(paired)==241,'strict prediction denominator drift')
      for pid,p in sorted(ps.items()):
        f=fmap[p['file']];native=p.get('productId');entry={'mode':mode,'file':f['id'],'split':f['split'],'sourceSha256':f['sourceSha256'],'id':pid,'legacyInclusion':p['inclusion'],'legacyTier':p['evidenceTier'],'legacyMatch':paired.get(pid,{}).get('label'),'legacyDisposition':('matched' if paired.get(pid,{}).get('label') else 'unmatched') if pid in paired else 'excluded','projected':{k:p.get(k) for k in ('start','end','anchorStart','anchorEnd','provider','operation','family','role','locationKind','productId')},'diagnostic':None,'lexicalAPI':None}
        if native is not None:
          k=(f['id'],native);need(k in rawids and k not in seenraw,'missing or duplicate projected raw identity');seenraw.add(k);nf=rawids[k]
          need(spans(nf)==spans(p) and nf['evidenceTier']==p['evidenceTier'],'raw/projected coordinate or tier drift')
          pr=proofs[mode,f['id'],native];fields,api=proof_fields(nf,pr,f,raw[mode,f['id']]['facts'])
          r=make_row(pid,f,nf,fields);preds.append(r);entry.update(diagnostic=r,lexicalAPI=api,native={k:nf[k] for k in ('id','start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier')},proof=pr['proof'],disposition='exact-native-span')
        else:entry['disposition']='legacy-point-no-exact-span'
        predledger.append(entry)
      for key in sorted(set(rawids)-seenraw):
        i,native=key;f=fmap[i];nf=rawids[key];pr=proofs[mode,i,native]
        predledger.append({'mode':mode,'file':i,'split':f['split'],'sourceSha256':f['sourceSha256'],'id':native,'legacyInclusion':None,'legacyTier':nf['evidenceTier'],'legacyDisposition':'suppressed-companion','legacyMatch':None,'projected':None,'diagnostic':None,'lexicalAPI':None,'native':{k:nf[k] for k in ('id','start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier')},'proof':pr['proof'],'disposition':'raw-suppressed-not-double-counted'})
      need(len(seenraw)==236 and len(rawids)==242 and len(preds)==236,'native observation partition drift')
      refs_by_mode[mode]=refs;preds_by_mode[mode]=preds
      contractinputs.append({'version':1,'mode':mode,'files':[{k:v for k,v in f.items() if k!='source'} for f in files],'references':refs,'predictions':preds,'legacyStrict':{'tp':77,'fp':164,'fn':238}})
      for split in (*SPLITS,'combined'):
        sub=lambda r: split=='combined' or r['split']==split
        rset=[r for r in refs if sub(r)];pset=[p for p in preds if sub(p)];fset=[f for f in files if sub(f)];lp=[r for r in legacy_pairs if sub(r)]
        legacy={'tp':sum(r['label'] is not None and r['prediction'] is not None for r in lp),'fp':sum(r['label'] is None for r in lp),'fn':sum(r['prediction'] is None for r in lp)}
        known={'repair':{'tp':26,'fp':125,'fn':144},'replication':{'tp':51,'fp':39,'fn':94},'combined':{'tp':77,'fp':164,'fn':238}};need(legacy==known[split],'legacy strict score drift')
        rep=C['report'](rset,pset,fset,legacy,mode)
        if split=='combined':canonicalreports.append(copy.deepcopy(rep))
        rep={k:v for k,v in rep.items() if k not in ('references','predictions')};jsfull=sum(r['id'] in jsq for r in rset)
        rep.update(split=split,phase=phase,jsFull=jsfull,otherFull=len(rset)-jsfull,legacyProjectedCount=sum(sub(p) for p in ps.values()),legacyUnmatched=legacy['fp'],diagnosticRawCount=len(pset),legacyPointCount=sum(sub(p) and not p.get('productId') for p in ps.values()),rawSuppressedCount=sum(sub({'split':fmap[k[0]]['split']}) for k in set(rawids)-seenraw),detectorGain=0)
        for ep in rep['endpoints']:
            ep['jsFull']=jsfull;ep['jsAvailability']=ep['evaluable']/jsfull if jsfull else None
            need(ep['evaluable']<=jsfull,'out-of-scope reference support')
        reports.append(rep)
    out.mkdir(mode=0o700,parents=True)
    paths=[write(out,'detail-jsbench-contract-inputs',contractinputs),write(out,'detail-jsbench-site-ledger',siteledger),write(out,'detail-jsbench-prediction-ledger',predledger),write(out,'detail-jsbench-endpoints',reports),write(out,'detail-jsbench-contract-reports',canonicalreports)]
    summary=[]
    for r in reports:
       summary.append({'mode':r['mode'],'split':r['split'],'legacyStrict':r['legacyStrict'],'jsFull':r['jsFull'],'otherFull':r['otherFull'],'endpoints':[{k:e[k] for k in ('name','full','evaluable','jsFull','tp','fp','fn','availability','jsAvailability','abstentions','unsupported','disputed','unavailable','precision','recall','f1','undefined')} for e in r['endpoints']], 'detectorGain':0})
    paths.append(write(out,'detail-jsbench-summary',summary))
    digests={p.name:file_sha(p) for p in paths};origins={'originalLabels':file_sha(h/'history/detail-v3-labels.jsonl'),'sourceReview':file_sha(review/'detail-jsbench-source-sites.jsonl'),'skepticReview':file_sha(review/'detail-jsbench-skeptic-first-sites.jsonl'),'raw':file_sha(score/'raw.jsonl'),'projected':file_sha(score/'projected.jsonl'),'legacyPairs':file_sha(score/'pairs.jsonl'),'authority':file_sha(authority/'proofs.jsonl'),'contract':file_sha(HERE/'jsbench_contract.py'),'adapter':file_sha(Path(__file__)),'preregistration':file_sha(HERE.parent/'docs/jsbench-contract.md'),'integrationPolicy':file_sha(HERE.parent/'docs/jsbench-adapter.md'),'contractAmendment':file_sha(HERE.parent/'docs/jsbench-contract-amendment.md'),'adapterHardening':file_sha(HERE.parent/'docs/jsbench-adapter-hardening.md'),'contractA2':file_sha(HERE.parent/'docs/jsbench-contract-amendment-a2.md')}
    write(out,'detail-jsbench-digest-index',[{'version':1,'phase':phase,'digests':digests,'inputs':origins,'authoritativeFor':'offline-receipt-integrity-not-installed-provenance'}]);print(json.dumps({'phase':phase,'reports':len(reports),'originalReferenceCount':len(eligible),'jsReferenceCount':len(jsq),'siteRows':len(siteledger),'predictionRows':len(predledger),'ms':round((time.monotonic()-start)*1000,1)},separators=(',',':')))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('handoff','score','authority','review','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--phase',choices=('base','final'),required=True);a=p.parse_args();run(a.handoff,a.score,a.authority,a.review,a.out,a.phase)
if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,OSError) as e:sys.exit('STOP '+str(e)[:160])
