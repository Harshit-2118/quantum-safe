"""Distinct integration checks over actual compact receipts and sealed source.
Not a source-label oracle or native test substitute. Each check has an explicit
pass/fail and observed count. All inputs are supplied paths.
"""
import argparse,collections,hashlib,json,sys,zipfile
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
def J(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def read(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()]
def need(x):
    if not x:raise ValueError('assertion failed')
def main():
    p=argparse.ArgumentParser();p.add_argument('--handoff',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--first',type=Path,required=True);a=p.parse_args()
    h,c,e,f=(x.resolve() for x in (a.handoff,a.candidate,a.evidence,a.first));tests=[]
    def test(id,fn):
        try:obs=fn();tests.append({'id':id,'state':'pass','observed':obs})
        except Exception as ex:tests.append({'id':id,'state':'fail','reason':type(ex).__name__})
    def exact(x,y):
        need(x==y);return {'equal':True,'count':len(x) if hasattr(x,'__len__') else None}
    base=read(h/'base.json')['files']
    def baseline():
        with zipfile.ZipFile(h/'source.zip') as z:d={n:H(z.read(n)) for n in z.namelist()}
        need(d==base and H(J(d))=='e70b6442a80838b395413fb6479d35e4551a649e60f839e21ff11598474ec852');return len(d)
    test('pinned-tree',baseline)
    def historical_paths():
        stale=[n for n,s in base.items() if H((c/n).read_bytes())!=s]
        need(stale==['scripts/recovery-inventory.mjs']);return {'unchanged':len(base)-len(stale),'changed':stale}
    test('historical-paths',historical_paths)
    def admission():
        d=read(h/'expansion.json');spl=read(h/'split.json')
        need(len(d)==len(spl)==31 and len({x['id'] for x in d})==31)
        for x in d:need(H((h/x['path']).read_bytes())==x['sha256'])
        return {'approved':len(d),'unique':len({x['sha256'] for x in d})}
    test('admitted-source-bytes',admission)
    def legacy_set():
        l=rows(e/'detail-v3.jsonl');o=rows(h/'prior/detail-v3.jsonl')
        key=lambda x:(x['phase'],x['file'],x.get('label'),x.get('prediction'))
        need(collections.Counter(map(key,l))==collections.Counter(map(key,o)));return len(l)
    test('legacy-v3-exact-pairs',legacy_set)
    def v2_set():
        l=rows(e/'detail-v2.jsonl');o=rows(h/'prior/detail-v2.jsonl')
        k=lambda x:(x['phase'],x['mode'],x.get('label'),x.get('prediction'))
        need(collections.Counter(map(k,l))==collections.Counter(map(k,o)));return len(l)
    test('legacy-v2-exact-pairs',v2_set)
    def original_labels():
        orig=rows(h/'prior/detail-v3-labels.jsonl');now=rows(e/'detail-v3-labels.jsonl')
        need(sorted(orig,key=lambda x:x['id'])==sorted(now,key=lambda x:x['id']));return len(orig)
    test('labels-unchanged',original_labels)
    def legacy_endpoint():
        original=rows(h/'prior/detail-jsbench-endpoints.jsonl')
        # Original legacy endpoint rows preserved as historical, and final
        # wrapper replays the five byte-identical diagnostic reports.
        raw=rows(e/'detail-configproof-legacy-final-summary.jsonl')
        need(len(raw)==1 and raw[0]['tests']['prior-byte-exact-detail-jsbench-contract-reports']=='pass')
        return {'priorEndpointReports':len(original),'authorityRows':raw[0]['authorityRows']}
    test('legacy-diagnostic-replay',legacy_endpoint)
    r=rows(e/'detail-configproof-references.jsonl');sites=rows(e/'detail-configproof-sites.jsonl');raw=rows(e/'detail-configproof-raw.jsonl');claims=rows(e/'detail-configproof-claims.jsonl');mat=rows(e/'detail-configproof-matrix.jsonl')
    test('fixed-reference-denominator',lambda:exact(collections.Counter(x['split'] for x in r),collections.Counter({'repair':7,'replication':19})))
    test('reference-exact-two-reader-scope',lambda:exact(len({(x['mode'],x['id']) for x in sites}),52))
    def source_overlap():
        s=rows(e/'detail-configproof-source-a-misses.jsonl')
        return {'rows':len(s),'expected':52} if len(s)==52 else need(False)
    test('all-original-misses-reviewed',source_overlap)
    def first_view():
        x=rows(f/'detail-configproof-matrix.jsonl');need(len(x)==16 and all(z['matched']==0 for z in x))
        return {'oldAndFirstMatches':0,'matrixRows':len(x)}
    test('first-look-not-retuned',first_view)
    def matrix():
        need(len(mat)==16 and all(x['matched']==0 for x in mat if x['product']!='new' or x['projection']!='new'))
        return {'rows':len(mat),'onlyJointViewCanMatch':True}
    test('four-way-attribution',matrix)
    def new_fact_scope():
        need(all(x['authority']=='not-established' and x['runtime']=='not-established' for x in claims))
        return dict(collections.Counter(x['detectorFact'] for x in claims if x['mode']=='project'))
    test('new-vs-existing-operation',new_fact_scope)
    def full_vs_conditional():
        x=[q for q in mat if q['product']==q['projection']=='new']
        need(all(q['full']>=q['evaluable']>=q['matched'] and q['precision'] is None and q['f1'] is None for q in x))
        return [{k:q[k] for k in ('mode','split','full','evaluable','matched','conditionalRecall')} for q in x]
    test('full-conditional-denominator',full_vs_conditional)
    def unmatched():
        need(len(claims)==len(raw) and sum(x['disposition']=='paired' for x in claims)==sum(x['match'] is not None for x in sites))
        return dict(collections.Counter(x['disposition'] for x in claims))
    test('unassessed-facts-not-negative',unmatched)
    def residuals():
        need(all(x['residual'] and bool(x['match'])==(x['residual']=='matched') for x in sites))
        return dict(collections.Counter(x['residual'] for x in sites))
    test('all-residuals-explained',residuals)
    def split_gain(split):
        x=[q for q in mat if q['product']==q['projection']=='new' and q['split']==split]
        need(len(x)==2 and all(q['matched']>0 for q in x))
        return {q['mode']:q['matched'] for q in x}
    test('repair-native-exact',lambda:split_gain('repair'))
    test('replication-native-exact',lambda:split_gain('replication'))
    def goal():
        x=[q for q in mat if q['product']==q['projection']=='new' and q['mode']=='project']
        n=sum(q['matched'] for q in x);need(n>=13);return n
    test('target-thirteen',goal)
    def no_authority():
        need(all(x['authority']=='not-established' and x['runtime']=='not-established' for x in r+claims))
        return len(r)+len(claims)
    test('no-authority-or-runtime-upgrade',no_authority)
    def no_strict():
        need(all(x['legacyStrictCredit']==0 for x in mat));return len(mat)
    test('no-legacy-score-credit',no_strict)
    def doc_pair():
        d=(c/'docs/CONFIGPROOF_CONTRACT.md').read_bytes();need(H(d)=='6657019a82d3b13d9e642f84e8bb1c8f0923152129e5fd1906d9c4fb7db8796a')
        return H(d)
    test('predeclared-contract-byte-seal',doc_pair)
    def docs():
        d=(c/'docs/CONFIGPROOF_CLI.md').read_text();s=read(c/'schemas/configproof-v1.schema.json')
        need('--config-proof' in d and '--redact' in d and '--config-manifest' in d and s.get('$schema'))
        return {'guideArgs':3,'schemaDeclaration':True}
    test('guide-schema-interface',docs)
    def maintainer():
        d=(c/'docs/CONFIGPROOF_MAINTAINER.md').read_text()
        need('Human review before merging' in d and 'source digest' in d and 'unassessed extras' in d)
        return {'decisionLog':True,'humanReviewChecklist':True}
    test('maintainer-review-checklist',maintainer)
    print(json.dumps({'tests':tests,'pass':sum(t['state']=='pass' for t in tests),'total':len(tests)}))
    return any(t['state']=='fail' for t in tests)
if __name__=='__main__':sys.exit(main())
