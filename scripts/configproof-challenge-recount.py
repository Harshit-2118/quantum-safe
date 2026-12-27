#!/usr/bin/env python3
"""Independent stdlib recount of the sealed internal synthetic challenge.
This checks actual receipt accounting, never imports the analyzer or executes fixtures.
"""
import argparse,hashlib,json,pathlib,collections,sys
SEAL='90aac7ade6e196a81d30c65eac608f989825e9fad6b95007666803094dfc73b2'
def sha(x):return hashlib.sha256(x).hexdigest()
def jsonl(p):return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l]
def load_plan(p):
    assert sha(p.read_bytes())==SEAL
    plan=json.loads(p.read_bytes())
    assert len(plan['pairs'])>=130 and len(plan['ambiguous'])>=40
    features=set(); fingerprints=set(); expected={}
    def receipt(case,id,kind,fixture):
        assert sha(fixture['source'].encode())==fixture['sourceSha256']
        for mode,suffix in [('isolated','I'),('project','P')]:
            assert id+'-'+suffix not in expected
            expected[id+'-'+suffix]=(case,fixture,kind,mode)
    def fingerprint(f):return json.dumps([f['source'],f['dependencies']],sort_keys=True,ensure_ascii=False)
    for c in plan['pairs']:
        k=(c['family'],c['feature']);assert k not in features;features.add(k)
        p=(fingerprint(c['positive']),fingerprint(c['negative']));assert p not in fingerprints;fingerprints.add(p)
        for kind,s in [('positive','P'),('negative','N')]:receipt(c,c['id']+s,kind,c[kind])
    for c in plan['ambiguous']:receipt(c,c['id'],'ambiguous',c['case'])
    return plan,expected
def key(f):return tuple(f[k] for k in ('start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','relation','category','basis','completeness'))
def inspect(expected,rows,path):
    rmap={}; counts=collections.Counter(); classes=collections.Counter()
    allowed=set('start end anchorStart anchorEnd configStart configEnd operation operationKind relation category basis completeness'.split())
    for row in rows:
        id=row['id'];assert id in expected and id not in rmap
        case,fixture,kind,mode=expected[id];target=fixture['spans']
        visible=kind=='positive' and not (fixture['dependencies'] and case['family']=='authority' and mode=='isolated')
        assert row['kind']==kind and row['mode']==mode and row['family']==case['family'] and row['feature']==case['feature']
        assert row['sourceSha256']==fixture['sourceSha256']
        assert row['dependencySha256s']==[[k,sha(v.encode())] for k,v in sorted(fixture['dependencies'].items())]
        assert all(row['target'].get(k)==v for k,v in target.items())
        expected_cfg=target.get('key') or target.get('cfg')
        if case['relation']=='object-field' and not target.get('key') and 'val' in target:
            # Sealed computed-key fixtures use one short [k]: expression.
            # Recover the exact key independently from marker-adjacent source bytes.
            before=fixture['source'][:target['val'][0]]
            if before.endswith('[k]: '):expected_cfg=[len(before)-5,len(before)-2]
        assert row['target']['config']==expected_cfg
        assert row['target']['category']==case['category'] and row['target']['relation']==case['relation']
        assert row['expectation']==('visible' if visible else 'withhold')
        facts=row['observation']['facts'];assert len(facts)==len({key(f) for f in facts})
        n=len(fixture['source'])
        for f in facts:
            assert set(f)==allowed
            for lo,hi in [(f['start'],f['end']),(f['anchorStart'],f['anchorEnd']),(f['configStart'],f['configEnd'])]:
                assert type(lo)==type(hi)==int and 0<=lo<hi<=n
            assert f['start']<=f['anchorStart']<f['anchorEnd']<=f['end']
            assert f['operation'] in 'configuration digest mac kdf signing verification key-generation key-import key-export key-wrap key-unwrap encryption decryption key-management randomness comparison signature cipher encapsulate decapsulate token-decoding certificate certificate-validation'.split()
            assert f['operationKind'] in 'normalize-algorithm validate-key validate-key-usage validate-key-length validate-algorithm key-type-check prepare-key jwt-sign jwt-verify jws-sign jws-verify jose-sign jose-verify digest-configuration mac-configuration signature-configuration cipher-configuration signature-call key-generation key-import key-export key-wrap key-unwrap webcrypto-digest webcrypto-sign webcrypto-verify webcrypto-encrypt webcrypto-decrypt webcrypto-generate-key webcrypto-import-key webcrypto-export-key webcrypto-derive-bits webcrypto-derive-key webcrypto-wrap-key webcrypto-unwrap-key pbkdf2 hkdf scrypt key-format operation-argument'.split()
            assert f['relation'] in 'argument object-field validation declaration forwarded mutation default-assignment'.split()
            assert f['category'] in 'algorithm-selector key-length key-usage hash-selector iterations salt-length iv nonce tag-length padding curve extractability key-format jwt-algorithm-allowlist jwt-validation-option key-validation normalization-selector other-option counter counter-length salt output-length encoding'.split()
            assert f['basis'] in ['public-module-request','package-module-request','internal-module-request','local-source-validation']
            assert f['completeness'] in ['explicit','default-syntax','uncertain']
        anchors=[f for f in facts if [f['anchorStart'],f['anchorEnd']]==target['sel']]
        overlap=[f for f in facts if f['start']<target['call'][1] and target['call'][0]<f['end']]
        semantic=[f for f in anchors if [f['start'],f['end']]==target['call'] and f['category']==case['category'] and f['relation']==case['relation']]
        matching=[f for f in semantic if f['completeness']=='explicit']
        exact=[f for f in matching if [f['configStart'],f['configEnd']]==row['target']['config']]
        assert row['observation']['anchored']==len(anchors) and row['observation']['overlapping']==len(overlap)
        assert row['observation']['matching']==len(matching) and row['observation']['exact']==len(exact)
        measured_semantic=(len(matching)==1) if visible else not matching
        measured_exact=(len(exact)==1) if visible else not matching
        assert row['semantic']==measured_semantic and row['exact']==measured_exact
        anchor_negative=None if visible else not matching
        overlap_negative=None if visible else not any(f['category']==case['category'] and f['relation']==case['relation'] and f['completeness']=='explicit' for f in overlap)
        assert row['anchorNegative']==anchor_negative and row['overlapNegative']==overlap_negative
        lane='positive' if visible else 'ambiguous' if kind=='ambiguous' else 'negative'
        counts[(mode,lane,'n')]+=1
        for k in ['semantic','exact','coordinate','privacy','anchorNegative','overlapNegative','broadAuthorityNegative']:
            counts[(mode,lane,k)]+=int(bool(row[k]) and not row['error'])
        interpretation='unavailable' if row['error'] else 'exact-explicit' if visible and measured_exact else 'explicit-geometric-mismatch' if visible and measured_semantic else 'visible-uncertain' if visible and semantic else 'different-taxonomy-or-field' if visible and anchors else 'unsupported' if visible else 'withheld' if measured_exact else 'visible-against-expectation'
        classes[(mode,lane,interpretation)]+=1
        rmap[id]=(row,interpretation)
    assert set(rmap)==set(expected)
    assert len(rows)==len(expected)
    return rmap, [dict(mode=k[0],lane=k[1],metric=k[2],count=v) for k,v in sorted(counts.items())], [dict(mode=k[0],lane=k[1],interpretation=k[2],count=v) for k,v in sorted(classes.items())]
def dump(p,rows):p.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows),encoding='utf8')
def main():
    p=argparse.ArgumentParser();p.add_argument('plan',type=pathlib.Path);p.add_argument('first',type=pathlib.Path);p.add_argument('post',type=pathlib.Path);p.add_argument('out',type=pathlib.Path);a=p.parse_args()
    plan,expected=load_plan(a.plan)
    first,first_counts,first_class=inspect(expected,jsonl(a.first),a.first)
    post,post_counts,post_class=inspect(expected,jsonl(a.post),a.post)
    delta=[]
    for id in sorted(expected):
        f,fi=first[id];n,ni=post[id]
        fk={key(k) for k in f['observation']['facts']};nk={key(k) for k in n['observation']['facts']}
        delta.append({'id':id,'mode':n['mode'],'family':n['family'],'feature':n['feature'],'expectation':n['expectation'],'sourceSha256':n['sourceSha256'],'first':fi,'post':ni,'firstExact':f['exact'],'postExact':n['exact'],'retainedFacts':len(fk&nk),'newFacts':len(nk-fk),'lostFacts':len(fk-nk),'firstStatus':f['status'],'postStatus':n['status']})
    a.out.mkdir()
    dump(a.out/'detail-configproof-challenge-delta.jsonl',delta)
    dump(a.out/'detail-configproof-challenge-recount.jsonl',[{'planSha256':SEAL,'firstSha256':sha(a.first.read_bytes()),'postSha256':sha(a.post.read_bytes()),'expectedModeRows':len(expected),'firstModeRows':len(first),'postModeRows':len(post),'counts':plan['counts'],'firstCounts':first_counts,'postCounts':post_counts,'firstInterpretation':first_class,'postInterpretation':post_class,'firstExact':sum(x['firstExact'] for x in delta),'postExact':sum(x['postExact'] for x in delta),'newExact':sum(x['postExact'] and not x['firstExact'] for x in delta),'lostExact':sum(x['firstExact'] and not x['postExact'] for x in delta)}])
    print(json.dumps({'rows':len(delta),'newExact':sum(x['postExact'] and not x['firstExact'] for x in delta),'lostExact':sum(x['firstExact'] and not x['postExact'] for x in delta),'recount':'pass'}))
if __name__=='__main__':main()
