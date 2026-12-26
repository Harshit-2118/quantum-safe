"""Source-first syntax census and post-seal trace of approved development files.

No target execution; syntax is not provider authority.
"""
import argparse,ast,collections,hashlib,json,pathlib,subprocess,sys
P=pathlib.Path
def read(p):
    return [json.loads(l) for l in p.read_text(encoding='utf-8').splitlines() if l.strip()]
def dump(p,rows):
    p.write_text(''.join(json.dumps(r,sort_keys=True,ensure_ascii=True)+'\n' for r in rows),encoding='utf-8')
def census(root,out):
    files=json.loads((root/'expansion.json').read_text())
    entries=[];js=[]
    for f in files:
        path=root/f['path']
        assert path.resolve().is_relative_to(root.resolve())
        assert not any(p.is_symlink() for p in [path,*path.parents] if p.is_relative_to(root))
        data=path.read_bytes()
        assert hashlib.sha256(data).hexdigest()==f['sha256']
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==f['blob']
        assert (root/f['license']).is_file()
        s=data.decode('utf8')
        if path.suffix=='.py':
            lines=s.splitlines(keepends=True);starts=[0]
            for l in lines:starts.append(starts[-1]+len(l))
            def offset(line,col):
                return starts[line-1]+len(lines[line-1].encode()[:col].decode())
            tree=ast.parse(s)
            nodes=[[offset(n.lineno,n.col_offset),offset(n.end_lineno,n.end_col_offset),type(n).__name__] for n in ast.walk(tree) if getattr(n,'lineno',None) and getattr(n,'end_lineno',None)]
            entries.append({'id':f['id'],'diagnostics':0,'nodes':nodes})
        else:js.append({'id':f['id'],'source':s,'name':path.name})
    if js:
        r=subprocess.run(['node',str(P(__file__).with_name('recovery-trace-syntax.mjs'))],input=json.dumps(js),text=True,capture_output=True,check=True,timeout=60)
        entries.extend(json.loads(r.stdout))
    assert len(entries)==31 and not any(x['diagnostics'] for x in entries)
    dump(out,sorted(entries,key=lambda x:x['id']))
    print(json.dumps({'files':len(entries),'syntaxNodes':sum(len(x['nodes']) for x in entries),'sha256':hashlib.sha256(out.read_bytes()).hexdigest()}))
def source_review(root,census_path,out):
    nodes={r['id']:r['nodes'] for r in read(census_path)}
    labels=read(root/'history/detail-v3-labels.jsonl')
    files={r['id']:r for r in json.loads((root/'expansion.json').read_text())}
    spans=[]
    for label in labels:
        f=files[label['file']]
        s=(root/f['path']).read_bytes().decode()
        a,b,c,d=(label[k] for k in ('start','end','anchorStart','anchorEnd'))
        assert 0<=a<b<=len(s) and 0<=c<d<=len(s)
        assert label['provenance']['sha256']==f['sha256']
        ns=nodes[f['id']]
        exact=sorted({n[2] for n in ns if n[:2]==[a,b]})
        containing=min((n for n in ns if n[0]<=a and b<=n[1]),key=lambda n:(n[1]-n[0],n[2]),default=None)
        anchor=sorted({n[2] for n in ns if n[:2]==[c,d]})
        spans.append({'id':label['id'],'file':f['id'],'inclusion':label['inclusion'],
          'operation':label['operation'],'tier':label['evidenceTier'],'start':a,'end':b,'anchorStart':c,'anchorEnd':d,
          'syntax': 'exact' if exact else 'contained' if containing else 'unlocated',
          'exactNodeKinds':exact,'containingNode':containing,'exactAnchorKinds':anchor,
          'sourceRole':f['role'],'authority':'not established by syntax census'})
    assert len(spans)==479 and len({r['id'] for r in spans})==479
    dump(out,spans)
    print(json.dumps({'labels':len(spans),'syntax':dict(collections.Counter(r['syntax'] for r in spans)),
        'byInclusion':dict(collections.Counter(r['inclusion'] for r in spans))}))
# Separate scorer cross-check: exact attributes partition each file/start into
# independent groups. Match full spans first, then point predictions against
# remaining labels. Unlike the production augmenting-path solver this uses
# capacity arithmetic only; it does not assign identities.
MATCH=('operation','provider','family','evidenceTier')
def cardinality(labels,preds):
    def key(r):return (r['file'],r['start'],*(r[k] for k in MATCH))
    eligible=[r for r in labels if r['inclusion']=='eligible']
    pred=[r for r in preds if r['inclusion']=='eligible']
    lab=collections.Counter((key(r),r['end']) for r in eligible if all(isinstance(r[k],str) and r[k].strip().lower() not in {'','unknown','unavailable','not-applicable','n/a','ambiguous','disputed','excluded','unsupported','none','dynamic'} for k in MATCH))
    span=collections.Counter((key(r),r['end']) for r in pred if r.get('locationKind','span')!='point')
    point=collections.Counter(key(r) for r in pred if r.get('locationKind','span')=='point')
    matched=lab&span
    remaining=lab-matched
    capacities=collections.Counter()
    for (k,_),n in remaining.items():capacities[k]+=n
    tp=sum(matched.values())+sum((point&capacities).values())
    return {'tp':tp,'fp':len(pred)-tp,'fn':len(eligible)-tp}
def related(l,p):
    if l['file']!=p['file']:return False
    # An exact operation start or canonical selector is a candidate relation,
    # not proof of semantic correspondence. Keep overlapping constructs apart.
    return l['start']==p['start'] or l['anchorStart']==p.get('anchorStart') or l['anchorStart']==p['start'] or l['start']==p.get('anchorStart')
def explain(l,source,matched,preds):
    hits=[p for p in preds if related(l,p)]
    strong=[p for p in hits if p['inclusion']=='eligible']
    def candidates(p):
        return {'id':p['id'],'tier':p['evidenceTier'],'family':p['family'],'provider':p['provider'],'operation':p['operation'],'start':p['start'],'anchorStart':p.get('anchorStart'),'end':p.get('end'),'differences':[k for k in MATCH if p[k]!=l[k]]}
    if matched:return 'matched',hits,'Strict paired identity and taxonomy'
    if source['syntax']=='unlocated':return 'syntax-unlocated',hits,'Source span not located by independent AST'
    if strong:
        exact=[p for p in strong if p['start']==l['start'] and (p.get('locationKind','span')=='point' or p['end']==l['end'])]
        if exact:
            return 'adaptation-or-taxonomy-mismatch',hits,'Eligible structured observation at exact operation point/span; compare taxonomy differences, one-use constraints; nearby relation alone is not a correspondence'
        return 'strict-location-or-lifecycle-mismatch',hits,'Eligible observation is selector-related, but strict point/span differs; lifecycle relation not proven'
    if l['evidenceTier']=='source-only':
        return 'source-evidence-not-emitted',hits,'Native syntax located; no eligible structured observation at operation start or selector. Earlier binding/receiver/dispatch cause not proven'
    return 'bound-observation-not-emitted',hits,'Native syntax located; no eligible structured observation at operation start or selector. Earlier binding/receiver/dispatch cause not proven'
def postseal(root,source_path,measure,evidence):
    labels=read(root/'history/detail-v3-labels.jsonl')
    files={r['id']:r for r in read(source_path)}
    split={r['id']:r['split'] for r in json.loads((root/'split.json').read_text())}
    pairs={(r['phase'],r['label']):r['prediction'] for r in read(evidence/'detail-v3.jsonl') if r['label']}
    scans={}
    for phase in ('base','final'):
        for adapter in ('old','new'):
            for mode in ('project','isolated'):
                docs=[json.loads((measure/f'{phase}-{adapter}-{s}-{mode}.json').read_text()) for s in ('repair','replication')]
                scans[phase,adapter,mode]=[p for d in docs for p in d['predictions']]
    # The primary strict ledger is old baseline vs new candidate.
    primary={'base':scans['base','old','project'],'final':scans['final','new','project']}
    # Infer this pairing only after checking exact packed prediction identity.
    packed=read(evidence/'detail-v3-predictions.jsonl')
    for phase in primary:
        packedkeys={r['id'] for r in packed if r['phase']==phase}
        assert packedkeys=={r['id'] for r in primary[phase]}, ('prediction-set mismatch',phase)
    trace=[];risks=[];factor=[]
    native={r['file']:r for r in read(evidence/'detail-native-stages.jsonl') if r['mode']=='project'}
    primaryfiles={}
    for phase,adapter in [('base','old'),('final','new')]:
        primaryfiles[phase]={f['id']:f for cohort in ('repair','replication') for f in json.loads((measure/f'{phase}-{adapter}-{cohort}-project.json').read_text())['files']}
    for k,ps in scans.items():
        for s in ('repair','replication'):
            counts=cardinality([l for l in labels if split[l['file']]==s],[p for p in ps if split[p['file']]==s])
            score=json.loads((measure/f'score-{k[0]}-{k[1]}-{s}-{k[2]}.json').read_text())['strict']
            assert all(counts[x]==score[x] for x in counts),(k,s,counts,score)
            factor.append({'scanner':k[0],'adapter':k[1],'inputMode':k[2],'split':s,**counts})
    dump(evidence/'detail-independent-cardinality.jsonl',factor)
    for l in labels:
        i=l['id'];source=files[i]
        if l['inclusion']!='eligible':
            matches={phase:[p for p in ps if related(l,p) and p['inclusion']=='eligible'] for phase,ps in primary.items()}
            def row(p):return {'id':p['id'],'tier':p['evidenceTier'],'family':p['family'],'provider':p['provider'],'operation':p['operation'],'status':p.get('recommendation',{}).get('status','unknown'),'runtimeEvidence':p.get('recommendation',{}).get('runtimeEvidence','unknown'),'start':p['start'],'end':p['end'],'anchorStart':p.get('anchorStart'),'role':p.get('role','unknown'),'mapping':p.get('mapping','unknown')}
            risks.append({'id':i,'file':l['file'],'inclusion':l['inclusion'],'syntax':source['syntax'],'baseRelated':[row(p) for p in matches['base']],'finalRelated':[row(p) for p in matches['final']],
               'review':'exact-start/selector relation is not proof of same operation; inspect potential promotion' if any(matches.values()) else 'no eligible start/selector-related observation'})
            continue
        one={}
        for phase,ps in primary.items():
            loss,hits,why=explain(l,source,pairs[phase,i],ps)
            one[phase]={'loss':loss,'reason':why,'related':[{'id':p['id'],'tier':p['evidenceTier'],'inclusion':p['inclusion'],'family':p['family'],'provider':p['provider'],'operation':p['operation'],'start':p['start'],'anchorStart':p.get('anchorStart'),'end':p.get('end'),'differences':[k for k in MATCH if p[k]!=l[k]]} for p in hits]}
        base,final=one['base']['loss'],one['final']['loss']
        gain='unchanged' if base==final else 'regression' if base=='matched' else 'unresolved'
        if final=='matched' and base!='matched':
            # New matches that have no baseline source output and a new source
            # detector mapping are genuinely joint (detector+new transport).
            pp=next(p for p in primary['final'] if p['id']==pairs['final',i])
            gain='joint' if pp.get('mapping')=='recovery-product-v1' else 'adapter'
        trace.append({'id':i,'file':l['file'],'firstLoss':base,'finalLoss':final,'reason':one['base']['reason']+'; '+one['final']['reason'],
          'test':'source-first AST census; strict ledger and ID/coordinate relation; independent cardinality cross-check',
          'gain':gain,'operation':l['operation'],'tier':l['evidenceTier'],'sourceSyntax':source['syntax'],'baseRelated':one['base']['related'],'finalRelated':one['final']['related'],
          'baseFileContext':{'status':primaryfiles['base'][l['file']]['status'],'nativeParser':native[l['file']]['status'],'budgetReached':native[l['file']]['limitReached'],'graphIssueCounts':native[l['file']]['projectIssueCounts']},
          'finalFileContext':{'status':primaryfiles['final'][l['file']]['status'],'reasons':primaryfiles['final'][l['file']].get('reasons',[])}})
    assert len(trace)==315 and len(risks)==164
    for phase,ps in primary.items():
        counts=cardinality(labels,ps)
        ledger=[r for r in read(evidence/'detail-v3.jsonl') if r['phase']==phase]
        expected={'tp':sum(bool(r['label']) and bool(r['prediction']) for r in ledger),'fp':sum(not r['label'] for r in ledger),'fn':sum(not r['prediction'] for r in ledger)}
        assert counts==expected,(phase,counts,expected)
    dump(evidence/'detail-trace.jsonl',trace);dump(evidence/'detail-risk.jsonl',risks)
    print(json.dumps({'trace':len(trace),'risk':len(risks),'firstLoss':dict(collections.Counter(r['firstLoss'] for r in trace)),'finalLoss':dict(collections.Counter(r['finalLoss'] for r in trace)),'gain':dict(collections.Counter(r['gain'] for r in trace)),'riskWithRelated':sum(bool(r['finalRelated']) for r in risks),'factorialRows':len(factor)}))
def reconcile_native(measure,native_project,native_isolated,out):
    receipts=[]
    for mode,native in [('project',native_project),('isolated',native_isolated)]:
        rows=read(native)
        docs=[json.loads((measure/f'base-old-{split}-{mode}.json').read_text()) for split in ('repair','replication')]
        preds=collections.defaultdict(list)
        for d in docs:
            for p in d['predictions']:preds[p['file']].append(p)
        assert len(rows)==31
        for r in rows:
            ps=preds[r['file']]
            assert r['inventory']==len(ps),r['file']
            assert r['structuredNative']==sum(p['inclusion']=='eligible' for p in ps),r['file']
            assert r['textNative']==sum(p['inclusion']=='excluded' for p in ps),r['file']
            assert sorted((p['raw']['line'],p['raw']['column']) for p in ps if p['inclusion']=='eligible')==sorted((p['line'],p['column']) for p in r['boundPoints'])
            receipts.append({**r,'adapterObservations':len(ps),'adapterEligible':r['structuredNative'],'adapterExcluded':r['textNative'],'nativeToAdapterCountLoss':0,'nativeSourceOnly':0})
    dump(out,receipts)
    print(json.dumps({'filesModeRows':len(receipts),'bound':sum(r['structuredNative'] for r in receipts),'inventory':sum(r['inventory'] for r in receipts),'sourceOnly':0,'nativeAdapterLoss':0}))
def real_gain(root,native_path,py_report,js_report,out):
    files={f['id']:f for f in json.loads((root/'expansion.json').read_text())}
    native={r['file']:r for r in read(native_path) if r['mode']=='project'}
    checks=[
      ('R01',1822,1872,1822,1839,'django.utils.crypto',py_report,'CSPRNG','randomness','V3-R01-0001'),
      ('R12',540,580,547,562,'node:crypto',js_report,'constant-time comparison','comparison','V3-R12-0127')]
    evidence=[]
    for file,a,b,c,d,provider,report,family,operation,label in checks:
        source=(root/files[file]['path']).read_bytes().decode()
        assert hashlib.sha256(source.encode()).hexdigest()==files[file]['sha256']
        if file=='R01':
            tree=ast.parse(source)
            assert any(isinstance(n,ast.ImportFrom) and n.module==provider and any(a.name=='get_random_string' and a.asname is None for a in n.names) for n in ast.walk(tree))
            assert isinstance(ast.parse(source[a:b],mode='eval').body,ast.Call)
            assert source[c:d]=='get_random_string'
        else:
            assert source[c:d]=='timingSafeEqual'
            assert "import * as crypto from 'node:crypto';" in source
            assert source[a:b].startswith('crypto.timingSafeEqual(')
        doc=json.loads(report.read_text())
        assert doc['scope']=='local-source-only' and len(doc['files'])==1
        result=doc['files'][0];assert result['sha256']==files[file]['sha256']
        choices=[r for r in result['facts'] if (r['start'],r['end'],r['anchorStart'],r['anchorEnd'],r['provider'],r['family'],r['operation'],r['evidenceTier'])==(a,b,c,d,provider,family,operation,'source-only')]
        assert len(choices)==1,(file,choices)
        # Native producer coordinates one-based UTF-16, exact source bytes.
        def point(i):
            prefix=source[:i];return prefix.count('\n')+1,len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1
        bound=[(r['line'],r['column']) for r in native[file]['boundPoints']]
        assert point(a) not in bound and point(c) not in bound
        evidence.append({'file':file,'label':label,'start':a,'end':b,'anchorStart':c,'anchorEnd':d,'provider':provider,'family':family,'operation':operation,'tier':'source-only',
             'nativeBaseAtOperationOrSelector':False,'productFinalFactId':choices[0]['id'],'productStatus':result['status'],
             'reportDigest':hashlib.sha256(report.read_bytes()).hexdigest(),'strict':'match' if file=='R01' else 'taxonomy and tier mismatch',
             'sourceAuthority':'explicit lexical import; no runtime or effective protection established'})
    dump(out,evidence)
    print(json.dumps({'independentExactSourceProductGain':len(evidence),'python':1,'javascript':1}))
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    c=sub.add_parser('census');c.add_argument('root',type=P);c.add_argument('output',type=P)
    r=sub.add_parser('source-review');r.add_argument('root',type=P);r.add_argument('census',type=P);r.add_argument('output',type=P)
    g=sub.add_parser('real-gain');g.add_argument('root',type=P);g.add_argument('native',type=P);g.add_argument('python_report',type=P);g.add_argument('js_report',type=P);g.add_argument('output',type=P)
    n=sub.add_parser('reconcile-native');n.add_argument('measure',type=P);n.add_argument('native_project',type=P);n.add_argument('native_isolated',type=P);n.add_argument('output',type=P)
    t=sub.add_parser('postseal');t.add_argument('root',type=P);t.add_argument('source_review',type=P);t.add_argument('measure',type=P);t.add_argument('evidence',type=P)
    a=p.parse_args()
    if a.cmd=='census':census(a.root,a.output)
    elif a.cmd=='source-review':source_review(a.root,a.census,a.output)
    elif a.cmd=='real-gain':real_gain(a.root,a.native,a.python_report,a.js_report,a.output)
    elif a.cmd=='reconcile-native':reconcile_native(a.measure,a.native_project,a.native_isolated,a.output)
    elif a.cmd=='postseal':postseal(a.root,a.source_review,a.measure,a.evidence)
if __name__=='__main__': main()
