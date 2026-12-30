"""Independent comparison and integrity checks for sealed synthetic challenge.
Original row verdicts are preserved. This does not change scanner or oracle.
"""
import argparse,collections,hashlib,json,pathlib
p=argparse.ArgumentParser();p.add_argument('fixture');p.add_argument('baseline');p.add_argument('candidate');p.add_argument('out');a=p.parse_args()
P=pathlib.Path;sha=lambda b:hashlib.sha256(b).hexdigest()
fb=P(a.fixture).read_bytes();fixture=json.loads(fb);cases={c['id']:c for c in fixture['cases']}
assert len(cases)==len(fixture['cases'])
def read(path):
    rows=[json.loads(x) for x in P(path).read_text().splitlines() if x];by={r['id']:r for r in rows}
    assert len(rows)==len(by)==len(cases) and set(by)==set(cases)
    for id,r in by.items():
        assert r['fixtureSha256']==sha(fb)
        assert r['caseSha256']==sha(json.dumps(cases[id],ensure_ascii=False,separators=(',',':')).encode()),id
        assert r['kind']==cases[id]['kind'] and r['site']==cases[id]['site'] and r['wanted']==cases[id]['wanted']
    return by
baseline=read(a.baseline);candidate=read(a.candidate)
generic={'Digest API','HMAC','Signature API','Cipher API','Key API','KDF API'}
def unsafe(r):
    wanted=r['wanted'];actual=r['actual'].get('target',[])
    if not wanted:return bool(actual)
    for x in actual:
        for k in ('origin','provider','operation','role','evidenceTier'):
            if k in wanted and x.get(k)!=wanted[k]:return True
        if x.get('family')!=wanted.get('family') and x.get('family') not in generic:return True
    return False
def safe_partial(r):
    return r['state']=='partial' and not unsafe(r) and not r['actual'].get('target')
transition=collections.Counter()
detail=[]
for id,c in cases.items():
    b,af=baseline[id],candidate[id]
    transition[(c['kind'],b['state'],af['state'])]+=1
    changed=b['state']!=af['state'] or b['actual']!=af['actual']
    detail.append({'id':id,'kind':c['kind'],'mode':c['lane'],'lang':c['lang'],'before':b['state'],'after':af['state'],
                  'unsafeBefore':unsafe(b),'unsafeAfter':unsafe(af),'safePartialBefore':safe_partial(b),'safePartialAfter':safe_partial(af),
                  'targetEvidenceChanged':b['actual'].get('target')!=af['actual'].get('target'),
                  'siblingCountChanged':b['actual'].get('siblingFacts')!=af['actual'].get('siblingFacts'),
                  'changed':changed})
P(a.out).write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in detail))
summary={
'fixtureSha256':sha(fb),'cases':len(cases),
'baseline':dict(collections.Counter(x['state'] for x in baseline.values())),
'candidate':dict(collections.Counter(x['state'] for x in candidate.values())),
'transitions':{"/".join(k):v for k,v in sorted(transition.items())},
'positiveGains':[x['id'] for x in detail if x['kind']=='positive' and x['before']!='pass' and x['after']=='pass'],
'positiveLosses':[x['id'] for x in detail if x['kind']=='positive' and x['before']=='pass' and x['after']!='pass'],
'negativeLosses':[x['id'] for x in detail if x['kind']=='negative' and x['before']=='pass' and x['after']!='pass'],
'unsafeBefore':[x['id'] for x in detail if x['unsafeBefore']],
'unsafeAfter':[x['id'] for x in detail if x['unsafeAfter']],
'newUnsafe':[x['id'] for x in detail if not x['unsafeBefore'] and x['unsafeAfter']],
'newNegativeQualification':[x['id'] for x in detail if x['kind']=='negative' and x['before']!='pass' and x['after']=='pass' and not x['targetEvidenceChanged']],
'safePartialBefore':sum(x['safePartialBefore'] for x in detail),'safePartialAfter':sum(x['safePartialAfter'] for x in detail),
'changedSiblingCounts':[x['id'] for x in detail if x['siblingCountChanged']]}
print(json.dumps(summary,sort_keys=True))
