"""Independent source census, adjudication and strict-site transitions for exposed development data.
No scanner decisions are altered. Raw source remains local; output contains opaque IDs and source offsets.
"""
import argparse,ast,collections,hashlib,json,pathlib,subprocess,sys,runpy
P=pathlib.Path
R=runpy.run_path(str(P(__file__).with_name('recovery-trace.py')))
read=R['read'];dump=R['dump'];MATCH=R['MATCH'];related=R['related'];cardinality=R['cardinality']
def source_authority(root,out):
    files=json.loads((root/'expansion.json').read_text()); js=[]; result=[]
    for f in files:
        b=(root/f['path']).read_bytes();assert hashlib.sha256(b).hexdigest()==f['sha256'];s=b.decode()
        if not f['path'].endswith('.py'):
            js.append({'id':f['id'],'name':P(f['path']).name,'source':s});continue
        lines=s.splitlines(keepends=True);starts=[0]
        for line in lines:starts.append(starts[-1]+len(line))
        def offset(line,col):return starts[line-1]+len(lines[line-1].encode()[:col].decode())
        def span(n):return [offset(n.lineno,n.col_offset),offset(n.end_lineno,n.end_col_offset)]
        t=ast.parse(s);imports=collections.defaultdict(list)
        for n in t.body:
            if isinstance(n,ast.Import):
                for a in n.names:imports[a.asname or a.name.split('.')[0]].append((a.name,span(n)))
            elif isinstance(n,ast.ImportFrom) and not n.level and n.module:
                for a in n.names:imports[a.asname or a.name].append((n.module,span(n)))
        allowed={'hashlib','hmac','secrets','django.utils.crypto','django.core','os','OpenSSL','mitmproxy.net','urllib3.poolmanager','ssl'}
        def origin(n):
            while isinstance(n,ast.Attribute):n=n.value
            if isinstance(n,ast.Name):
                v=imports.get(n.id,[])
                if len(v)==1 and v[0][0] in allowed:return dict(module=v[0][0],span=v[0][1],kind='top-level-import-candidate')
            return None
        nodes=[]
        for n in ast.walk(t):
            if isinstance(n,ast.Call):nodes.append(dict(span=span(n),selector=span(n.func),kind='Call',origin=origin(n.func)))
            elif isinstance(n,ast.keyword):nodes.append(dict(span=span(n),selector=span(n),kind='keyword',origin=None))
        result.append(dict(id=f['id'],diagnostics=0,nodes=nodes))
    proc=subprocess.run(['node',str(P(__file__).with_name('precision-audit-syntax.mjs'))],input=json.dumps(js),text=True,capture_output=True,check=True,timeout=150)
    result+=json.loads(proc.stdout);assert len(result)==31 and not any(r['diagnostics'] for r in result);dump(out,sorted(result,key=lambda x:x['id']))
    print(json.dumps(dict(files=len(result),nodes=sum(len(r['nodes']) for r in result),sha256=hashlib.sha256(out.read_bytes()).hexdigest())))
def adjudicate(root,census,authority,out):
    q=read(root/'review-queue.jsonl');p={r['id']:r for r in read(root/'prior/detail-v3-predictions.jsonl') if r['phase']=='final'}
    labs={r['id']:r for r in read(root/'history/detail-v3-labels.jsonl')};files={r['id']:r for r in json.loads((root/'expansion.json').read_text())};nodes={r['id']:r['nodes'] for r in read(census)};aut={r['id']:r['nodes'] for r in read(authority)}
    assert len(q)==149 and {x['reviewId'] for x in q}=={f'M{i:03}' for i in range(1,150)}
    results=[]
    for x in q:
        i=int(x['reviewId'][1:]);y=p[x['prediction']];file=files[y['file']]
        assert x['file']==y['file'] and y['inclusion']=='eligible'
        hits=[r for r in aut[y['file']] if r['span']==[y['start'],y['end']]]
        if not hits:hits=sorted([r for r in aut[y['file']] if r['span'][0]<=y['start']<r['span'][1]],key=lambda r:r['span'][1]-r['span'][0])[:1]
        syntax=sorted({j[2] for j in nodes[y['file']] if j[:2]==[y['start'],y['end']]})
        near=[labs[k] for k in x['nearbyLabelIds']]
        # Human-equivalent internal adjudication after source-first census; never used in product or evaluator.
        if i in (1,11):decision='exact-public-algorithm-display-alias';why='Direct hashlib API spelling identifies scrypt/PBKDF2; legacy scanner display adds API suffix. Keep legacy raw unchanged; diagnostic only unless canonical contract separately fixed.'
        elif i==2:decision='lifecycle-coordinate-mismatch';why='Nested constructor/finalizer span shares start with receiver-chain; selector-only bound point cannot claim same strict operation.'
        elif i in (3,4,5,6,7,9,10):decision='comparison-family-vocabulary';why='Direct imported Django constant-time helper, family spellings differ; operation and provider agree. Canonical terminology legitimate; raw retained.'
        elif i==8:decision='caller-vs-lexical-provider';why='Direct salted_hmac import is Django utils crypto; label provider describes caller token module. Do not replace lexical origin with caller.'
        elif i in (12,13,14,19,20,21,23):decision='source-vs-bound-tier';why='Explicit native syntax is genuine, but label requires bound-static; lexical syntax alone must not promote tier. Comparison spelling also differs where applicable.'
        elif i in (15,16,17,18,22,88,89,90,91,93,95,96):decision='unknown-family-or-configuration';why='Explicit digest/sign/key API syntax, not a proven selected algorithm/key kind or successful verification; unknown reference status retained.'
        elif i in (24,26,43):decision='excluded-preparatory-api';why='Imported key preparation is source-level preparatory helper, not actual key use; excluded reference must not erase valid syntax.'
        elif i in (30,33,36,39):decision='caller-provider-and-generic-family';why='Imported webcrypto utility helper is lexical owner, caller MAC module context is distinct; generic key/JWK utility does not prove selected crypto family.'
        elif 46<=i<=87 and x['reason']=='attribute-difference':decision='internal-module-dispatch-provider';why='Literal internal crypto module request supplies exact static callee specifier, not authenticated builtin authority. Caller WebCrypto module and lexical request are distinct; generic family or public-key derivation differences remain as recorded, no alias.'
        elif i in (99,100,104,108,121) or 122<=i<=147 and i!=127:decision='package-vs-submodule';why='Explicit from OpenSSL import SSL, or receiver from SSL.Context/Connection and direct methods. Package root OpenSSL distinct from lexical OpenSSL.SSL; no runtime setting assertion.'
        elif 97<=i<=120 and x['reason']=='no-exact-start-or-anchor':decision='keyword-configuration-outside-reference-anchor';why='Explicit imported mitmproxy.net.tls constructor keyword syntax; no exact eligible label at keyword start/selector. Do not substitute whole caller span.'
        elif i in (127,148,149):decision='environment-trust-lookup-outside-reference';why='Exact environment configuration read, not applied trust or runtime setting. No exact reference start.'
        elif i in (92,94):decision='key-type-check-outside-reference';why='Actual imported KeyObject instanceof guard; not proof of key import or use. No exact eligible reference start.'
        else:decision='validation-or-preparation-outside-reference';why='Exact imported internal helper call for configuration, validation or preparatory key syntax; no exact eligible reference anchor. Retain source observation; no runtime cryptography claim.'
        results.append(dict(reviewId=x['reviewId'],file=y['file'],split=x['split'],language='python' if file['path'].endswith('.py') else 'javascript',prediction=y['id'],nativeFact=x['nativeFact'],oldReason=x['reason'],decision=decision,proof=why,oldProvider=y['provider'],oldFamily=y['family'],oldTier=y['evidenceTier'],oldOperation=y['operation'],start=y['start'],end=y['end'],anchorStart=y.get('anchorStart'),anchorEnd=y.get('anchorEnd'),locationKind=y.get('locationKind'),sourceSha256=file['sha256'],nativeNodeKinds=syntax,sourceAuthorityCandidates=hits,nearbyLabelIds=x['nearbyLabelIds'],attributeDifferences=x['eligibleAttributeDifferences'],semanticFalsePositive='not-established-by-strict-mismatch',reviewer='independent-internal-source-audit',confidence='source-syntax-and-provenance-not-runtime',reviewerAgreement='single-internal-adjudicator; no human agreement claimed'))
    dump(out,results);print(json.dumps(dict(rows=len(results),classes=collections.Counter(x['oldReason'] for x in results),decisions=collections.Counter(x['decision'] for x in results))))

def sites(root,source_review,measure,out):
    labels=read(root/'history/detail-v3-labels.jsonl');eligible={r['id']:r for r in labels if r['inclusion']=='eligible'}
    assert len(eligible)==315
    syntax={r['id']:r for r in read(source_review)}
    split={r['id']:r['split'] for r in json.loads((root/'split.json').read_text())}
    files={r['id']:r for r in json.loads((root/'expansion.json').read_text())}
    scans={};scores={};pairmaps={};counts=[]
    for phase in ('base','final'):
        for adapter in ('old','new'):
            for mode in ('project','isolated'):
                for cohort in ('repair','replication'):
                    k=(phase,adapter,mode,cohort)
                    q=f'{phase}-{adapter}-{cohort}-{mode}.json'
                    d=json.loads((measure/q).read_text());z=json.loads((measure/('score-'+q)).read_text())
                    p=d['predictions'];labs=[r for r in labels if split[r['file']]==cohort]; pi={x['id']:x for x in p}
                    assert len(pi)==len(p)
                    assert all(split[f['id']]==cohort and f['sha256']==files[f['id']]['sha256'] for f in d['files'])
                    c=cardinality(labs,p);assert all(c[n]==z['strict'][n] for n in ('tp','fp','fn')),(k,c,z['strict'])
                    rows=z['rows']['strict'];used=set();assigned={}
                    for r in rows:
                        lid,pid=r['label'],r['prediction']
                        if lid:
                            assert lid in eligible and lid not in assigned and eligible[lid]['file']==r['file']
                            assigned[lid]=pid
                        if pid:
                            assert pid in pi and pid not in used and pi[pid]['file']==r['file'] and pi[pid]['inclusion']=='eligible'
                            used.add(pid)
                        if lid and pid:
                            l=eligible[lid];pred=pi[pid]
                            assert all(l[x]==pred[x] for x in MATCH)
                            assert l['start']==pred['start'] and (pred.get('locationKind')=='point' or l['end']==pred['end'])
                    assert set(assigned)=={l['id'] for l in labs if l['inclusion']=='eligible'}
                    assert used=={x['id'] for x in p if x['inclusion']=='eligible'}
                    scans[k]=p;pairmaps[k]=assigned;scores[k]=z
                    counts.append(dict(phase=phase,adapter=adapter,mode=mode,split=cohort,**c))
    rows=[]
    for id,l in eligible.items():
        cohort=split[l['file']];entry=dict(id=id,file=l['file'],split=cohort,language='python' if files[l['file']]['path'].endswith('.py') else 'javascript',tier=l['evidenceTier'],operation=l['operation'],family=l['family'],sourceSha256=files[l['file']]['sha256'],start=l['start'],end=l['end'],anchorStart=l['anchorStart'],anchorEnd=l['anchorEnd'],syntax=syntax[id]['syntax'],modes={})
        for mode in ('project','isolated'):
            stages={}
            for phase in ('base','final'):
                for adapter in ('old','new'):
                    k=(phase,adapter,mode,cohort);pid=pairmaps[k][id];p=scans[k]
                    stage,hits,why=R['explain'](l,syntax[id],pid,p)
                    matches=[dict(id=x['id'],start=x['start'],end=x['end'],anchorStart=x.get('anchorStart'),anchorEnd=x.get('anchorEnd'),tier=x['evidenceTier'],family=x['family'],provider=x['provider'],operation=x['operation'],inclusion=x['inclusion'],nativeFact=x.get('productId'),differences=[a for a in MATCH if l[a]!=x[a]]) for x in hits]
                    stages[phase+'-'+adapter]=dict(stage=stage,matched=pid,related=matches,reason=why)
            bo=bool(stages['base-old']['matched']);bn=bool(stages['base-new']['matched']);fo=bool(stages['final-old']['matched']);fn=bool(stages['final-new']['matched'])
            change='retained' if bo and fn else 'lost' if bo else 'unchanged-miss' if not fn else 'both-independent' if bn and fo else 'projection-only' if bn else 'extractor-only' if fo else 'joint'
            entry['modes'][mode]=dict(change=change,stages=stages)
        rows.append(entry)
    dump(out,rows)
    for mode in ('project','isolated'):
        print(json.dumps(dict(mode=mode,transitions=collections.Counter(r['modes'][mode]['change'] for r in rows),splits={s:collections.Counter(r['modes'][mode]['change'] for r in rows if r['split']==s) for s in ('repair','replication')})))
    print(json.dumps(dict(independentCardinality=counts)))


def product_proof(root,base,candidate,sites_path,measure,out):
    sites_rows=read(sites_path);files={r['id']:r for r in json.loads((root/'expansion.json').read_text())}
    # One representative new strict site from each available split/language/change class.
    chosen={}
    for r in sites_rows:
        stage=r['modes']['project']
        if stage['change'] not in ('retained','lost','unchanged-miss'):
            chosen.setdefault((r['split'],r['language'],stage['change']),r)
    reports={};rows=[]
    for key,r in chosen.items():
        file=files[r['file']];path=P(file['path']);group=root.joinpath(*path.parts[:2]);rel='/'.join(path.parts[2:])
        d=json.loads((measure/f"final-new-{r['split']}-project.json").read_text())
        pi={x['id']:x for x in d['predictions']}
        pred=pi[r['modes']['project']['stages']['final-new']['matched']]
        def report(tree):
            k=(str(tree),file['id'])
            if k not in reports:
                command=['node',str(tree/'scripts/recovery-inventory.mjs'),'--root',str(group),'--file',rel,'--python',sys.executable]
                proc=subprocess.run(command,capture_output=True,timeout=60)
                data=json.loads(proc.stdout);assert len(data['files'])==1 and data['files'][0]['sha256']==file['sha256']
                reports[k]=(proc.returncode,hashlib.sha256(proc.stdout).hexdigest(),data['files'][0]['facts'])
            return reports[k]
        b=report(base);c=report(candidate);loc=lambda x: x.get('start')==pred['start'] and x.get('end')==pred['end']
        select=lambda fs:[{k:x.get(k) for k in ('id','start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty','lexicalProvider','canonicalProvider')} for x in fs if loc(x)]
        bs=select(b[2]);cs=select(c[2]);pid=pred.get('productId');exact=[x for x in cs if x['id']==pid]
        # Raw product evidence is independently replayed, not manufactured from labels.
        semantic=[x for x in cs if x.get('anchorStart')==pred.get('anchorStart') and x.get('anchorEnd')==pred.get('anchorEnd')]
        # Direct CLI uses root namespace whereas benchmark batch uses group namespace.
        # Native IDs need not be equal across namespaces; span/selector and raw fields are independently retained.
        candidate_fact=exact[0] if exact else semantic[0] if len(semantic)==1 else None
        raw_changed=bool(candidate_fact and not any(all(x.get(k)==candidate_fact.get(k) for k in ('start','end','provider','family','operation','role','evidenceTier')) for x in bs))
        rows.append(dict(id=r['id'],split=r['split'],language=r['language'],change=r['modes']['project']['change'],file=r['file'],sourceSha256=file['sha256'],prediction=pred['id'],productId=pid,baseCLIExit=b[0],finalCLIExit=c[0],baseCLISha256=b[1],finalCLISha256=c[1],baseFacts=bs,finalFacts=cs,productIdExact=bool(exact),exactSpanSelectorCount=len(semantic),rawProductChanged=raw_changed,interpretation='A source-only fact may already exist at baseline; canonical/projection gain is not new detector evidence.' if not raw_changed else 'New or changed raw product observation at exact span; distinguish semantic correction from new extraction.'))
    dump(out,rows);print(json.dumps(dict(representatives=len(rows),exactProductIds=sum(x['productIdExact'] for x in rows),rawChanged=sum(x['rawProductChanged'] for x in rows))))

def main():
    a=argparse.ArgumentParser();sub=a.add_subparsers(dest='cmd',required=True)
    c=sub.add_parser('authority');c.add_argument('root',type=P);c.add_argument('out',type=P)
    d=sub.add_parser('queue');d.add_argument('root',type=P);d.add_argument('census',type=P);d.add_argument('authority',type=P);d.add_argument('out',type=P)
    t=sub.add_parser('sites');t.add_argument('root',type=P);t.add_argument('source_review',type=P);t.add_argument('measure',type=P);t.add_argument('out',type=P)
    z=sub.add_parser('product');z.add_argument('root',type=P);z.add_argument('base',type=P);z.add_argument('candidate',type=P);z.add_argument('sites',type=P);z.add_argument('measure',type=P);z.add_argument('out',type=P)
    p=a.parse_args()
    if p.cmd=='authority':source_authority(p.root,p.out)
    elif p.cmd=='queue':adjudicate(p.root,p.census,p.authority,p.out)
    elif p.cmd=='sites':sites(p.root,p.source_review,p.measure,p.out)
    else:product_proof(p.root,p.base,p.candidate,p.sites,p.measure,p.out)
if __name__=='__main__':main()
