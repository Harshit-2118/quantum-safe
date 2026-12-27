"""Offline baseline / native replay / immutable legacy score receipts for JSBench.
Only supplied explicit development inputs are admitted. The existing scorer and
scanner are invoked from the verified pristine baseline; no target imports or
execution. Authority evidence is diagnostic, never promotion. Output must be a
fresh sibling directory. The baseline command replays V3 and V2 exactly once;
assemble compares independently sealed baseline and final scans.
"""
import argparse, collections as C, hashlib, json, os, pathlib, re, runpy, shutil, subprocess, sys, time
P=pathlib.Path
MODE=('project','isolated'); SPLIT=('repair','replication')
SAME=('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin')
COUNTS={'repair':(26,125,144),'replication':(51,39,94)}
PROTECTED=frozenset('benchmark-v3-scan.mjs benchmark-recovery-scan.mjs benchmark-precision-project.mjs benchmark-v3-score.py benchmark-recovery-evaluate.py benchmark-recovery-v2.py test-realaccuracy-replay.py precision-product-replay.mjs'.split())
IMMUTABLE={
 'expansion.json':'871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f',
 'split.json':'158f713fc5b8c7e6325ced27ac5c66ad2e2967be5200b8b7f347432ec9f450bf',
 'history/detail-v3-labels.jsonl':'b11493dea9f1670d093e762498b038de33bd8d51f82e795df6b71c27d5fbcc8b',
 'history/detail-v3-label-coverage.jsonl':'21a696e6feddded8677a72f65bdceeafd3db862ffba52accd31f357a8b015828',
 'prior/detail-jsproof-pairs.jsonl':'0f49cfe57af4f5f0d9905596a511c5db0e53dcf667e5b5f91f011a18e60d42b1',
 'prior/detail-jsproof-projected.jsonl':'0ea7c59d5abca325b364c382c53b43ccd5e311ad8a0b9313fb8b24750fbe45f8',
 'prior/detail-jsproof-raw-gain-diagnostics.jsonl':'9f1980f7babb76104a0fc05694a58d8fd2e524cd006b1fdc9e83d077a98e26b0',
 'prior/detail-jsproof-raw-product.jsonl':'378e466e1e6084166cbb8e57bd711dd9e11a57641a9df53b20b4ce4b5616a400',
 'js-queue.jsonl':'fc253137380129d688561ea51653e033f67e07b199250d29b5bd3a8fdca86834'}
FILE_KEYS=('id','repo','language','split','path','sha256','length','role')
FIELDS=('operation','provider','family','evidenceTier')
PUBLIC_APIS=frozenset('createHash hash createHmac createSign createVerify timingSafeEqual randomBytes randomInt randomFill randomFillSync randomUUID pbkdf2 pbkdf2Sync scrypt scryptSync hkdf hkdfSync sign verify createCipheriv createDecipheriv generateKey generateKeySync generateKeyPair generateKeyPairSync createPublicKey createPrivateKey createSecretKey encapsulate decapsulate update digest final'.split())
PUBLIC_CONSTRUCTORS=frozenset('createHash createHmac createSign createVerify createCipheriv createDecipheriv'.split())
def need(condition, message):
    if not condition:raise ValueError(message)
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(p): return sha(p.read_bytes())
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'duplicate JSON key');d[k]=v
    return d
def bad(x): raise ValueError('nonfinite JSON')
def decode(data): return json.loads(data,object_pairs_hook=unique,parse_constant=bad)
def read(p): return decode(p.read_bytes())
def rows(p): return [decode(l) for l in p.read_bytes().splitlines() if l.strip()]
def jl(p,r):
    with p.open('x',encoding='utf8',newline='\n') as f:
        for x in r:f.write(canon(x)+'\n')
def idx(rs,key='id'):
    d={r[key]:r for r in rs};need(len(d)==len(rs),'duplicate identity');return d
def safe_file(root,relative):
    need(isinstance(relative,str) and '\\' not in relative and ':' not in relative,'unsafe path');p=P(relative)
    need(not p.is_absolute() and p.as_posix()==relative and all(x not in ('','.','..') for x in p.parts),'unsafe path')
    cur=root
    for part in p.parts:
        cur=cur/part;need(not cur.is_symlink(),'symlink rejected')
    need(cur.is_file() and cur.resolve()==cur,'nonregular or escaped input');return cur
def disjoint(out,*roots):
    need(not any(out==r or out.is_relative_to(r) or r.is_relative_to(out) for r in roots),'output must be separate sibling directory')
def verify_baseline(h,b,t=None):
    base=read(h/'base.json')['files'];need(len(base)==1025,'unexpected baseline file count')
    for p,d in base.items():
        need(digest(safe_file(b,p))==d,'baseline source mismatch')
        if t is not None:need(digest(safe_file(t,p))==d,'existing production or historical bytes changed')
    tree=sha(json.dumps(base,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
    need(tree=='f15f42adc50873ec9a948c49392a2baa09d1e41e6dc6ea94150ec4e0d8c2750c','unexpected baseline tree')
    files=idx(read(h/'expansion.json'));sp=idx(read(h/'split.json'))
    need(files.keys()==sp.keys() and len(files)==31,'scope mismatch')
    hashes={};paths=set();licenses={};groups={};result=[]
    for f in files.values():
        fid=f['id']; rel=P(f['path']); lic=P(f['license']); s=sp[fid]
        need(rel.parts[0]=='expansion' and lic.parts[:2]==rel.parts[:2] and rel.parts[1] not in ('','.','..') and lic.name=='LICENSE','invalid admitted family')
        need(s['sha256']==f['sha256'] and s['repo']==f['repo'] and s['split'] in SPLIT,'split or hash mismatch')
        need(f['path'].casefold() not in paths and f['sha256'] not in hashes,'overlap or duplicate source');paths.add(f['path'].casefold());hashes[f['sha256']]=s['split']
        raw=safe_file(h,f['path']).read_bytes();need(sha(raw)==f['sha256'],'stale source')
        need(hashlib.sha1(('blob '+str(len(raw))+'\0').encode()+raw).hexdigest()==f['blob'],'Git object identity mismatch')
        licenseBytes=safe_file(h,f['license']).read_bytes();need(bool(licenseBytes.strip()),'empty license');licenses[f['license']]=sha(licenseBytes)
        source=raw.decode('utf8',errors='strict');need(source.encode('utf8')==raw,'UTF8 mismatch')
        groups.setdefault(f['repo'],set()).add(s['split'])
        result.append(dict(id=fid,repo=f['repo'],path=f['path'],split=s['split'],sourceSha256=f['sha256'],blob=f['blob'],licenseSha256=licenses[f['license']],codepoints=len(source),sourceBytes=len(raw),role=f['role'],authenticatedProvenance='not-established'))
    need(len(groups)==6 and len(licenses)==6 and all(len(v)==1 for v in groups.values()),'group split leakage')
    return files,sp,result,base

def run(cmd,timeout=600,accepted=(0,)):
    t=time.monotonic();proc=subprocess.run(cmd,capture_output=True,timeout=timeout)
    elapsed=round((time.monotonic()-t)*1000,3)
    receipt=dict(exit=proc.returncode,elapsedMs=elapsed,stdoutSha256=sha(proc.stdout),stderrSha256=sha(proc.stderr))
    if proc.returncode not in accepted:
        # Bounded opaque diagnostics, no machine paths or source bytes.
        print(canon(dict(receipt,reason='native-command-failed')),file=sys.stderr)
        raise RuntimeError('native command failed')
    return proc.stdout,receipt

def authority(h,b,t,replays,phase,python,node):
    """One real ordinary --authority CLI per admitted group-mode; nested v2
    compared to independently emitted raw report. No label access or upgrading.
    """
    verify_replay(h,b,replays,phase)
    files=idx(read(h/'expansion.json')); split=idx(read(h/'split.json')); groups=C.defaultdict(list)
    for f in files.values():groups[P(f['path']).parts[1]].append(f)
    rr=[]; runs=[];counts=C.Counter()
    for mode in MODE:
        native=idx(rows(replays/f'raw-{phase}-{mode}.jsonl'),'file')
        need(native.keys()==files.keys(),'missing raw file set')
        for g,fr in sorted(groups.items()):
            fs=sorted(fr,key=lambda x:x['id']);root=h/'expansion'/g
            cmd=[node,str(t/'scripts/recovery-inventory.mjs'),'--root',str(root),'--mode',mode,'--python',python,'--authority']
            for f in fs:cmd+=['--file','/'.join(P(f['path']).parts[2:])]
            data,receipt=run(cmd,180,(0,2)); doc=decode(data)
            need(doc['version']==3 and doc['authenticatedAuthority']=='not-established','authority contract drift')
            prec=idx(doc['precision']['files']); proofs=idx(doc['files'])
            need(len(prec)==len(proofs)==len(fs),'authority admission drift')
            groupfacts=0;quals=C.Counter()
            for n,f in enumerate(fs,1):
                fid=f['id']; key='file-'+str(n);r=prec[key];p=proofs[key];nativeRows=native[fid]['facts']
                nr={tuple(x[k] for k in SAME):x for x in nativeRows}; need(len(nr)==len(nativeRows),'ambiguous native identity')
                facts=idx(r['facts']); proof=idx(p['facts'])
                need(facts.keys()==proof.keys() and len(facts)==len(nr) and r['sha256']==p['sourceSha256']==native[fid]['sha256']==f['sha256'] and p['enrollment']=='not-supplied','v3/precision provenance drift')
                source=safe_file(h,f['path']).read_bytes().decode('utf8');
                for k,x in facts.items():
                    sig=tuple(x[d] for d in SAME);need(sig in nr,'v3 nested precision differs from independently sealed raw')
                    raw=nr[sig]; bp=proof[k]['proof']; qual=bp['qualification'];need(bp['authenticatedAuthority']=='not-established' and x['evidenceTier']==raw['evidenceTier']=='source-only','unsupported authority upgrade')
                    need(qual in ('public-lexical','public-const-receiver','unresolved'),'unknown proof qualification')
                    d=bp['definition'];receiver=bp['receiver']
                    if qual=='unresolved':need(d is None and receiver is None and bp['canonicalModuleSpecifier'] is None and bp['api'] is None,'unresolved proof claims origin')
                    else:
                        need(x['provider']==bp['canonicalModuleSpecifier']=='node:crypto' and bp['api'] in PUBLIC_APIS and 0<=d['start']<d['end']<=len(source),'unproven module, API or interval')
                        snip=source[d['start']:d['end']];need(re.search(r"['\"](?:node:)?crypto['\"]",snip) and bp['lexicalBinding'] in snip,'lexical request not visible')
                        if receiver:
                            rd=receiver['definition'];need(receiver['constructorApi'] in PUBLIC_CONSTRUCTORS and 0<=rd['start']<rd['end']<=x['start'] and any(y['start']==rd['start'] and y['end']==rd['end'] and y['provider']=='node:crypto' for y in facts.values()),'constructor receipt absent')
                        else:need(qual=='public-lexical','receiver proof missing')
                    # Source identifier text never copied into benchmark evidence.
                    redacted={'qualification':qual,'requestedModule':bp['canonicalModuleSpecifier'],'api':bp['api'],'constructorApi':receiver and receiver['constructorApi'],'definition':d,'receiverDefinition':receiver and receiver['definition'],'runtimeAuthority':'not-established','lexicalBindingSha256':sha(bp['lexicalBinding'].encode()) if bp['lexicalBinding'] else None,'reason':bp['invalidationReason'],'origin':bp['origin']}
                    rr.append(dict(phase=phase,mode=mode,file=fid,split=split[fid]['split'],sourceSha256=f['sha256'],path=f['path'],nativeId=raw['id'],cliId=x['id'],fact={k:x[k] for k in SAME},proof=redacted));quals[qual]+=1;counts[mode,qual]+=1;groupfacts+=1
            runs.append(dict(phase=phase,mode=mode,group=g,files=len(fs),facts=groupfacts,qualified=dict(quals),nestedRawParity=True,**receipt))
    need(sum(counts.values())==484,'raw authority count differs')
    return rr,runs

def verify_replay(h,b,folder,phase):
    s=read(folder/'seal.json');need(s['phase']==phase and s['manifestSha256']==digest(h/'expansion.json') and s['splitSha256']==digest(h/'split.json'),'stale replay root seal')
    need(set(s['protected'])==PROTECTED,'missing or unexpected protected script')
    for f,d in s['protected'].items(): need(digest(safe_file(b,'scripts/'+f))==d,'protected replay script changed')
    expected={f'{p}{phase}-{split}-{mode}{suffix}' for mode in MODE for split in SPLIT for p in ('','legacy-','recovery-') for suffix in ('.json','.run.json')}
    expected|={f'raw-{phase}-{mode}{suffix}' for mode in MODE for suffix in ('.jsonl','.run.json')}
    need(set(s['outputs'])==expected,'incomplete or unexpected replay outputs')
    for f,d in s['outputs'].items():need(digest(safe_file(folder,f))==d,'stale or missing replay receipt')
    return s

def score_replay(h,b,folder,phase):
    # This is the unchanged legacy scorer; revised endpoints stay separate.
    files,sp,scope,_=verify_baseline(h,b)
    seal=verify_replay(h,b,folder,phase)
    for name,d in IMMUTABLE.items():need(digest(safe_file(h,name))==d,'immutable supplied reference or prior receipt changed')
    scorer=runpy.run_path(str(b/'scripts/benchmark-v3-score.py'))
    labels=rows(h/'history/detail-v3-labels.jsonl');li=idx(labels);eligible={k for k,v in li.items() if v['inclusion']=='eligible'}
    need(len(li)==479 and len(eligible)==315,'reference denominator drift')
    priorPairs=rows(h/'prior/detail-jsproof-pairs.jsonl');priorRaw=rows(h/'prior/detail-jsproof-raw-product.jsonl');priorProjected=rows(h/'prior/detail-jsproof-projected.jsonl')
    cov=idx(rows(h/'history/detail-v3-label-coverage.jsonl'),'file');
    sums=[];allraw=[];allpred=[];pairs=[];allfiles=[];allSlices=[];seals=[];supp=[];ts=[];newjs=[];unmatched=[];tests={}
    for mode in MODE:
        raw=rows(folder/f'raw-{phase}-{mode}.jsonl');rawby=idx(raw,'file');need(rawby.keys()==files.keys(),'raw file coverage drift')
        need(raw==[{k:v for k,v in r.items() if k!='phase'} for r in priorRaw if r['phase']=='final' and r['mode']==mode],'prior raw semantics drift')
        tests[f'raw-{mode}-exact-prior-final']='pass'
        for r in raw:
            f=files[r['file']];need(r['sha256']==f['sha256'] and r['mode']==mode,'raw scope drift')
            idx(r['facts']);allraw.append(dict(phase=phase,split=sp[r['file']]['split'],path=f['path'],**r))
            if r['language']=='typescript':ts.append(dict(phase=phase,mode=mode,file=r['file'],role=f['role'],status=r['status'],facts=len(r['facts'])))
        gains=[r for r in rows(h/'prior/detail-jsproof-raw-gain-diagnostics.jsonl') if r['mode']==mode and r['language']=='javascript']
        need(len(gains)==34,'historical new JS count drift')
        for g in gains:
            n=idx(rawby[g['file']]['facts'])[g['nativeFact']['id']];need(all(n[k]==v for k,v in g['nativeFact'].items() if k in n),'historical JS gain not present exactly')
            newjs.append(dict(phase=phase,mode=mode,file=g['file'],split=g['split'],sourceSha256=g['sourceSha256'],nativeId=n['id'],fact={k:n[k] for k in SAME},priorStrictDisposition=g['strictDisposition'],legacyStrictCredit=False))
        tests[f'raw-{mode}-34-js-additions']='pass'
        for split in SPLIT:
            p=folder/f'{phase}-{split}-{mode}.json';doc=read(p);fs=idx(doc['files']);expected={k for k,v in sp.items() if v['split']==split};need(fs.keys()==expected,'split membership drift')
            need(doc['manifestSha256']==seal['manifestSha256'] and doc['splitSha256']==seal['splitSha256'] and doc['recoveryReceiptSha256']==digest(folder/f'recovery-{phase}-{split}-{mode}.json'),'mixed replay chain')
            recovery=read(folder/f'recovery-{phase}-{split}-{mode}.json');need(recovery['legacyReceiptSha256']==digest(folder/f'legacy-{phase}-{split}-{mode}.json'),'mixed legacy replay chain')
            ps=doc['predictions']; pi=idx(ps)
            old=[{k:v for k,v in r.items() if k not in ('phase','mode','split')} for r in priorProjected if r['phase']=='final' and r['mode']==mode and r['split']==split]
            need(old==ps,'prior projected semantics drift');tests[f'projected-{mode}-{split}-exact']='pass'
            nativeSeen=C.defaultdict(set)
            for p0 in ps:
                if p0.get('productId'):
                    rr=idx(rawby[p0['file']]['facts'])[p0['productId']];need(all(rr[k]==p0[k] for k in ('start','end','anchorStart','anchorEnd','evidenceTier')),'projector loses raw identity');nativeSeen[p0['file']].add(rr['id'])
            for d in doc['suppressed']:
                nf=idx(rawby[d['file']]['facts']); need(d['id'] in nf and d['id'] not in nativeSeen[d['file']] and pi[d['duplicateOf']]['evidenceTier']=='bound-static','invalid suppression');nativeSeen[d['file']].add(d['id']);supp.append(dict(phase=phase,mode=mode,split=split,**d))
            for f in fs:need(nativeSeen[f]==set(idx(rawby[f]['facts'])),'missing raw or suppressed identity')
            ls=[l for l in labels if l['file'] in fs];mrows=[dict(f,base=f['status'],final=f['status'],**({'zeroEligibleReason':cov[f['id']].get('zeroTargetReason') or cov[f['id']].get('zeroEligibleReason')} if not any(l['file']==f['id'] for l in ls) else {})) for f in fs.values()]
            # Frozen scorer verifies actual source bytes and coordinate points.
            z=scorer['score'](mrows,ls,[dict(p,phase=phase) for p in ps],phase,str(h));
            actual=tuple(z['strict'][k] for k in ('tp','fp','fn'));need(actual==COUNTS[split],'strict score drift')
            for endpoint in ('strict','canonical'):
                actualRows=z['rows'][endpoint];historic=[{k:v for k,v in x.items() if k not in ('mode','split','endpoint','phase')} for x in priorPairs if (x['phase'],x['mode'],x['split'],x['endpoint'])==('final',mode,split,endpoint)]
                need([{k:v for k,v in x.items() if k!='phase'} for x in actualRows]==historic,'prior pair IDs drift')
                # Independent graph capacity arithmetic, no scorer matching calls.
                a,e=('start','end') if endpoint=='strict' else ('anchorStart','anchorEnd'); key=lambda r:(r['file'],r[a],*(r[k] for k in FIELDS))
                lcap=C.Counter((key(r),r[e]) for r in ls if r['inclusion']=='eligible'); pspan=C.Counter((key(r),r[e]) for r in ps if r['inclusion']=='eligible' and r[a] is not None and r.get('locationKind')!='point'); ppnt=C.Counter(key(r) for r in ps if r['inclusion']=='eligible' and r[a] is not None and r.get('locationKind')=='point')
                exact=lcap&pspan; remaining=C.Counter()
                for (k,x),count in (lcap-exact).items():remaining[k]+=count
                independent=sum(exact.values())+sum((remaining&ppnt).values()); need(independent==z[endpoint]['tp'],'independent cardinality mismatch')
                pairs.extend(dict(mode=mode,split=split,endpoint=endpoint,**r) for r in actualRows)
                tests[f'independent-{endpoint}-{mode}-{split}']='pass'
            tests[f'legacy-{mode}-{split}-exact']='pass'
            for r in z['rows']['strict']:
                if r['label'] is None:
                    pred=pi[r['prediction']];unmatched.append(dict(phase=phase,mode=mode,split=split,file=r['file'],prediction=r['prediction'],nativeId=pred.get('productId'),operation=pred['operation'],provider=pred['provider'],family=pred['family'],role=pred['role'],evidenceTier=pred['evidenceTier'],sourceSha256=files[r['file']]['sha256'],rawSpan=[pred['start'],pred['end']],selectorSpan=[pred['anchorStart'],pred['anchorEnd']],legacyUnmatched=True,semanticFalsePositive='not-proven-by-unmatched-status'))
            allpred.extend(dict(phase=phase,mode=mode,split=split,**p) for p in ps)
            allfiles.extend(dict(phase=phase,mode=mode,**f) for f in fs.values())
            allSlices.extend(dict(phase=phase,mode=mode,split=split,dimension=dim,value=v,**st) for dim,gs in z['slices'].items() for v,st in gs.items())
            sums.append(dict(phase=phase,mode=mode,split=split,strict=z['strict'],canonical=z['canonical'],coverage=z['coverage'],recommendations=z['recommendations'],predictionSha256=digest(p),scoreSha256=sha(canon(z).encode()),rawFiles=len(fs),rawFacts=sum(len(rawby[k]['facts']) for k in fs),projected=len(ps),suppressed=len(doc['suppressed'])))
            seals.append(dict(phase=phase,mode=mode,split=split,predictionSha256=digest(p),labelsSha256=digest(h/'history/detail-v3-labels.jsonl'),sourceManifestSha256=seal['manifestSha256'],splitSha256=seal['splitSha256'],strictScoreSha256=sha(canon(z).encode()),projectorSha256=seal['protected']['benchmark-precision-project.mjs'],scorerSha256=seal['protected']['benchmark-v3-score.py']))
        subset=[r for r in pairs if (r['mode'],r['endpoint'])==(mode,'strict')];need({r['label'] for r in subset if r['label']}==eligible,'eligible identity missing');need(sum(bool(r['label'] and r['prediction']) for r in subset)==77 and sum(not r['label'] for r in subset)==164,'strict combined mismatch')
        tests[f'preserve-315-and-77-{mode}']='pass'
    need(len(unmatched)==328 and len(allraw)==62,'cross-mode coverage mismatch')
    neededjs={x['id'] for x in rows(h/'js-queue.jsonl')};need(len(neededjs)==123 and neededjs<=eligible and len(eligible-neededjs)==192,'JS partition drift')
    need(all(not r['prediction'] for r in pairs if r['endpoint']=='strict' and r['label'] in neededjs),'unexpected historical strict JS match')
    tests['all-123-js-and-192-other-eligible']='pass'
    tests['all-164-unmatched-each-mode']='pass'
    tests['typescript-declarations-explicit']='pass' if all(r['role']=='declaration' for r in ts) and len(ts)==4 else 'disputed'
    cost=[dict(phase=phase,receipt=p.name,**read(p)) for p in sorted(folder.glob('*.run.json'))]
    return dict(scope=scope,labels=labels,summary=sums,raw=allraw,projected=allpred,pairs=pairs,files=allfiles,slices=allSlices,seals=seals,suppression=supp,typescript=ts,newjs=newjs,unmatched=unmatched,cost=cost,tests=tests)

def export(h,b,baseline,final,out):
    b0=score_replay(h,b,baseline,'base'); f0=score_replay(h,b,final,'final');
    def strip(rs):return [{k:v for k,v in r.items() if k!='phase'} for r in rs]
    for field in ('raw','projected','pairs','files','suppression','typescript','newjs','unmatched'):need(strip(b0[field])==strip(f0[field]),'baseline-final semantic mismatch: '+field)
    out.mkdir(exist_ok=True,parents=True)
    jl(out/'detail-v3.jsonl',[{k:v for k,v in r.items() if k not in ('mode','split','endpoint')} for d in (b0,f0) for r in d['pairs'] if r['mode']=='project' and r['endpoint']=='strict'])
    bi=idx([r for r in b0['files'] if r['mode']=='project']);fi=idx([r for r in f0['files'] if r['mode']=='project'])
    jl(out/'detail-v3-files.jsonl',[dict(**{k:x[k] for k in FILE_KEYS},base=x['status'],final=fi[i]['status'],baseReasons=x['reasons'],finalReasons=fi[i]['reasons'],baseParserParsed=x['parserParsed'],finalParserParsed=fi[i]['parserParsed']) for i,x in sorted(bi.items())])
    jl(out/'detail-v3-predictions.jsonl',[{k:v for k,v in r.items() if k not in ('mode','split')} for d in (b0,f0) for r in d['projected'] if r['mode']=='project'])
    for name in ('labels','agreement','transforms'):
        with (out/f'detail-v3-{name}.jsonl').open('xb') as f:f.write((h/f'history/detail-v3-{name}.jsonl').read_bytes())
    for name in ('slices','seals'):jl(out/f'detail-v3-{name}.jsonl',b0[name]+f0[name])
    for name in ('summary','raw','projected','pairs','files','suppression','typescript','newjs','unmatched','cost'):jl(out/f'detail-jsbench-replay-{name}.jsonl',b0[name]+f0[name])
    jl(out/'detail-jsbench-replay-scope.jsonl',b0['scope'])
    return {**{'base-'+k:v for k,v in b0['tests'].items()},**{'final-'+k:v for k,v in f0['tests'].items()},'baseline-final-all-native-identities-exact':'pass','baseline-final-all-projected-pairs-exact':'pass'}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('command',choices=['verify','scan','score','authority','assemble'])
    for n in ('handoff','baseline','tree','out','replay','base-replay','final-replay'):p.add_argument('--'+n,type=P)
    p.add_argument('--phase',choices=('base','final'),default='base');p.add_argument('--python',default=sys.executable);p.add_argument('--node',default=shutil.which('node'));p.add_argument('--skip-v2',action='store_true')
    a=p.parse_args();h=a.handoff.resolve(strict=True);b=a.baseline.resolve(strict=True);t=(a.tree or a.baseline).resolve(strict=True);o=a.out.resolve()
    disjoint(o,h,b,t); need(P(a.python).is_absolute() and P(a.node).is_absolute() and P(a.node).name.lower() in ('node','node.exe'),'absolute native interpreters required')
    os.environ.update(GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',npm_config_offline='true',NEXT_TELEMETRY_DISABLED='1',PATH=str(P(a.node).parent)+os.pathsep+os.environ.get('PATH',''))
    verify_baseline(h,b,t)
    if a.command=='verify':
        o.mkdir();_,_,scope,_=verify_baseline(h,b,t);jl(o/'scope.jsonl',scope);print(canon(dict(files=len(scope),groups=len({r['repo'] for r in scope}),split=dict(C.Counter(r['split'] for r in scope)),authentication='not-established')));return 0
    if a.command=='scan':
        o.mkdir(); v3=o/f'v3-{a.phase}'
        _,v3r=run([a.python,'-I','-B',str(b/'scripts/jsproof-replay.py'),'--handoff',str(h),'--base',str(b),'--tree',str(t),'--phase',a.phase,'--out',str(v3),'--python',a.python],1200)
        r={'v3':v3r}
        if not a.skip_v2:
            _,v2r=run([a.python,'-I','-B',str(t/'scripts/test-realaccuracy-replay.py'),'--reference',str(h/'reference'),'--candidate',str(t),'--output',str(o/f'v2-{a.phase}'),'--scan-only'],1200);r['v2']=v2r
        jl(o/'commands.jsonl',[r]);print(canon(r));return 0
    if a.command=='score':
        # Diagnostic baseline only; preregister revised endpoints separately.
        o.mkdir();d=score_replay(h,b,a.replay.resolve(strict=True),a.phase)
        for name in ('summary','raw','projected','pairs','files','scope','newjs','unmatched','cost','seals','typescript','suppression'):jl(o/f'{name}.jsonl',d[name])
        print(canon(dict(tests=d['tests'],summary=d['summary'])));return 0
    if a.command=='authority':
        o.mkdir();rr,runr=authority(h,b,t,a.replay.resolve(strict=True),a.phase,a.python,a.node);jl(o/'proofs.jsonl',rr);jl(o/'runs.jsonl',runr);print(canon(dict(rows=len(rr),qualifications=[dict(mode=m,qualification=q,count=n) for (m,q),n in sorted(C.Counter((r['mode'],r['proof']['qualification']) for r in rr).items())],runs=len(runr))));return 0
    if a.command=='assemble':
        tests=export(h,b,a.base_replay.resolve(strict=True),a.final_replay.resolve(strict=True),o);print(canon(tests));return 0
if __name__=='__main__':
    sys.exit(main())
