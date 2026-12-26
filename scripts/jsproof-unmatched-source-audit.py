"""Individually bind all baseline unmatched predictions to admitted syntax.
Source-only lexical candidates are not runtime authority or semantic FP truth.
"""
import argparse,collections,hashlib,json,pathlib
P=pathlib.Path
def read(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('handoff','predictions','census','authority','out'):a.add_argument('--'+k,type=P,required=True)
    z=a.parse_args();h=z.handoff
    files={x['id']:x for x in json.loads((h/'expansion.json').read_text())}
    nodes={x['id']:x['nodes'] for x in read(z.census)}
    aut={x['id']:x['nodes'] for x in read(z.authority)}
    predictions=read(z.predictions);assert len(predictions)==len({x['id'] for x in predictions})==128
    rows=[]
    for p in predictions:
        fid=p['file'];f=files[fid];b=(h/f['path']).read_bytes()
        assert sha(h/f['path'])==p['sourceSha256']==f['sha256'];s=b.decode('utf8')
        st,en=p['start'],p['end'];assert 0<=st<=en<=len(s)
        exact=sorted({n[2] for n in nodes[fid] if n[:2]==[st,en]})
        containing=sorted([n for n in nodes[fid] if n[0]<=st and (en<=n[1] if st!=en else st<n[1])],key=lambda n:(n[1]-n[0],n[0],n[2]))
        raw=p['rawFact'];nearest=[x for x in aut[fid] if x.get('origin') and x['span'][0]<=st and en<=x['span'][1]]
        nearest=sorted(nearest,key=lambda x:(x['span'][1]-x['span'][0],x['span']))[:1]
        candidates=[x for x in p['sourceAuthorityCandidates'] if x.get('origin')]
        origin=candidates or nearest
        if raw:
            assert exact and raw['id']==p['productId'] and all(raw[k]==p[k] for k in ('start','end','anchorStart','anchorEnd','evidenceTier'))
            if p['provider'].startswith('internal/crypto/'):
                verdict='literal-internal-request-or-receiver'
                proof='Raw fact at exact call/new/operation syntax. Internal source request or local receiver identity is not authenticated builtin/caller ownership.'
                adverse='Identical request can be served by unrelated loader. No provider prefix or caller alias.'
            elif 'keyword' in exact:
                verdict='explicit-context-option-syntax'
                proof='Exact keyword syntax; enclosing context construction offers provider/role candidate. Not actual trusted setting or handshake.'
                adverse='Keyword name alone does not identify provider; require exact imported target. Related full operation and individual option differ in span.'
            elif candidates:
                verdict='exact-source-with-lexical-import-candidate'
                proof='Exact AST operation and independent lexical import/request or initializer candidate; source-only evidence is supported at this syntax, not execution.'
                adverse='Shadow, mutation, escaped provider or same-name local module invalidates stronger authority.'
            elif nearest:
                verdict='exact-source-with-enclosing-lexical-candidate'
                proof='Exact source syntax nested within independent import-backed operation; nearest enclosing import is contextual, not automatically the same call.'
                adverse='Nested selector or different receiver cannot inherit enclosing provider indiscriminately.'
            else:
                verdict='exact-source-receiver-or-local-binding-needs-review'
                proof='Exact native operation AST interval; source-local receiver or previously proved field lineage requires independent semantic review. No lexical import at operation anchor.'
                adverse='A local function or field may remain dynamically rebound despite similar name.'
        else:
            assert p['nativeKind']=='legacy-structured-observation' and containing
            verdict='legacy-structured-point'
            proof='Legacy bound-static prediction point located inside original AST; no new raw recovery fact. Display family/lifecycle/position comparison may disagree with reference.'
            adverse='A point inside another call is not exact same-operation full span; do not count new extraction from display alias.'
        rows.append(dict(id=p['id'],file=fid,split=p['split'],sourceSha256=f['sha256'],span=[st,en],exactNodeKinds=exact,
            containingNode=containing[0] if containing else None,independentLexicalCandidates=origin,nativeKind=p['nativeKind'],
            provider=p['provider'],family=p['family'],operation=p['operation'],tier=p['evidenceTier'],strictCategory=p['category'],
            reviewDisposition=verdict,sourceProof=proof,adverse=adverse,
            relatedLabels=[x['id'] for x in p['relatedReferenceLabels']],unchangedSemanticFalsePositiveStatus='not-established'))
    assert sum(r['nativeKind']=='source-only-native-fact' for r in rows)==123
    z.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows),encoding='utf8')
    print(json.dumps(dict(rows=len(rows),exactNativeSyntax=123,legacyStructuredPoints=5,independentLexicalCandidates=sum(bool(r['independentLexicalCandidates']) for r in rows),dispositions=collections.Counter(r['reviewDisposition'] for r in rows),sha256=sha(z.out))))
if __name__=='__main__':main()
