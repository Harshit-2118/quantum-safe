"""Source-only feasibility classification of the supplied exposed JS queue.

Reads only admitted source manifest, reference labels and source-only syntax
census/authority outputs. Never reads scanner predictions or prior stage fields.
Categories describe the earliest missing proof of the strict label tuple,
not the chance of improving a score. Reviewed groups are triage, not product
logic. Runtime execution remains unknown for every row.
"""
from __future__ import annotations
import argparse,collections,hashlib,json,pathlib
P=pathlib.Path
def read(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def out(p,rows):p.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in rows),encoding='utf8')
def authority(row,nodes):
    exact=[x for x in nodes if x['span']==[row['start'],row['end']]]
    return exact or sorted([x for x in nodes if x['span'][0]<=row['start']<x['span'][1]],key=lambda x:(x['span'][1]-x['span'][0],x['span']))[:1]
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ('handoff','census','source-review','authority','out'):a.add_argument('--'+n,type=P,required=True)
    z=a.parse_args();h=z.handoff;z.out.mkdir(exist_ok=True,parents=True)
    files={x['id']:x for x in json.loads((h/'expansion.json').read_text())}
    split={x['id']:x for x in json.loads((h/'split.json').read_text())}
    labs={x['id']:x for x in read(h/'history/detail-v3-labels.jsonl')};q=read(h/'js-queue.jsonl')
    review={x['id']:x for x in read(z.source_review)};aut={x['id']:x['nodes'] for x in read(z.authority)}
    require=lambda x,m: None if x else (_ for _ in ()).throw(ValueError(m))
    require(len(q)==len({x['id'] for x in q})==len({x['reviewId'] for x in q})==123,'queue')
    require(len(files)==31 and len(labs)==479 and len(review)==479,'source population')
    for f in files.values():
        b=(h/f['path']).read_bytes();require(hashlib.sha256(b).hexdigest()==f['sha256']==split[f['id']]['sha256'],'stale source hash')
        require(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==f['blob'],'source blob')
        require((h/f['license']).is_file(),'license')
    rows=[]
    for r in q:
        # Explicitly discard historical modes, decision and proof fields.
        l=labs[r['id']];f=files[l['file']];s=review[l['id']]
        require(l['inclusion']=='eligible' and f['path'].endswith('.js'),'eligible implementation')
        require(all(r[k]==l[k] for k in ('file','start','end','anchorStart','anchorEnd','provider','family','operation')) and r['tier']==l['evidenceTier'],'label identity drift')
        require(r['sourceSha256']==f['sha256']==l['provenance']['sha256'] and r['split']==split[f['id']]['split'],'source/split')
        require(s['syntax'] in ('exact','contained') and all(s[k]==r[k] for k in ('start','end','anchorStart','anchorEnd')),'source interval')
        fid=r['file'];mid=int(r['reviewId'][1:]);provider=l['provider'];tier=l['evidenceTier'];hits=authority(l,aut[fid]);lexical=[x['origin'] for x in hits if x.get('origin')]
        # Each cluster below was independently reviewed on source bytes and
        # exact AST spans. These are descriptive failure mechanisms, not
        # detector rules or source-ID scoring exceptions.
        if provider=='node:crypto':
            require(mid in (66,67,68,70) and tier=='bound-static','public source block')
            primary='single-ast';available='public-node-explicit-namespace'
            observed='Unshadowed explicit node:crypto ESM namespace; generic public operation and local receiver lifecycle statically visible.'
            missing=['dedicated-bound-static-evidence-contract']
            adverse='A local same-name object or mutation/opaque escape must invalidate the applicable binding or receiver; runtime result unproved.'
            if mid in (66,67,68):
                observed+=' One block-local const HMAC receiver, no later reassignment or escape before its update/digest; HS-prefixed branch does not select an exact digest.'
                if mid==66:observed+=' Admitted local helper switch narrows successful digest strings to three choices; dynamic choice still unresolved.'
                available='single-ast-with-optional-admitted-graph-digest-set'
                graph=['R10','R11']
            else:graph=['R12'];observed+=' Direct comparison in try after async local sign; arguments and successful signature verification unknown.'
        elif provider=='node:internalBinding/crypto':
            primary='authenticated-source-metadata-required';available='ambient-privileged-looking-binding-request-and-local-receiver-syntax'
            observed='Literal ambient internalBinding crypto request with local destructured constructor/method or receiver use. The supplied source syntactically requests it; no authenticated privileged loader or native implementation is present.'
            missing=['authenticated-node-internal-binding-identity','qualifying-provider-evidence']
            if tier=='bound-static':missing+=['dedicated-bound-static-evidence-contract']
            adverse='An ordinary program can define the same global internalBinding and return unrelated constructors; identical unbound syntax alone cannot establish privilege.'
            graph=[fid]
        elif provider=='jose':
            primary='authenticated-source-metadata-required';available='local-call-or-relative-import-syntax'
            missing=['authenticated-caller-package-owner','lexical-provider-vs-caller-contract']
            adverse='Copy same bytes into another package or define same-name helper locally; filename, imports of siblings, comments and repository labels do not prove owning package.'
            graph=[fid]
            if mid==69:
                available='admitted-graph-with-owner-metadata-missing';graph=['R11','R12','R10']
                observed='Relative default import ./sign.js is admitted; caller and callee both guard HS prefix and callee uses public createHmac. Local async call remains conditional and source-only; owning JOSE package identity is not authenticated.'
            else:
                observed='Relative helper import or returned receiver found in syntax. The referenced helper implementation is outside the admitted subset, so validate/verify behavior cannot be established from its name.'
                missing+=['admitted-helper-definition']
        elif provider=='jsonwebtoken':
            primary='authenticated-source-metadata-required';available='single-ast-local-policy-expression'
            observed='Exact local JWS algorithm allowlist, default, key-type/curve/modulus or signature policy test/assignment syntax. Caller package name is not a lexical import or independently authenticated file owner.'
            missing=['authenticated-caller-package-owner','lexical-provider-vs-caller-contract']
            adverse='An unrelated module can implement identical generic array/field/branch logic. Changing directory, header or filename does not create package authority; configuration is not use or verification.'
            graph=[fid]
            if mid in (83,98):available='admitted-relative-helper-with-owner-metadata-missing';graph+=['R17'];observed+=' Relative validateAsymmetricKey helper is admitted but caller ownership and selected key remain distinct.'
        elif provider.startswith('node:internal/crypto/'):
            available='literal-module-request-or-local-caller-syntax';graph=[fid]
            adverse='A non-Node loader can return any object for the same module request; an identical caller in a renamed directory need not be Node WebCrypto. Keep requested callee and observed local context distinct.'
            observed='Explicit local internal API request, member call, local dispatch wrapper, or key configuration syntax. Module request is not authenticated built-in identity.'
            # Exact request for random/keys is lexically internal/crypto/...,
            # whereas expected provider uses a node: prefix. Caller labels
            # for webcrypto/mac/hash/sig describe a distinct concept.
            if mid in (168,219,196,197):
                primary='expectation-disputed';missing=['provider-spelling-or-canonical-owner-contract','authenticated-internal-module-identity']
                observed+=' Exact requested module lacks the reference node: prefix; no arbitrary prefix alias.'
            elif mid in (140,167,189):
                primary='authenticated-source-metadata-required';missing=['authenticated-caller-module-owner','lexical-provider-vs-caller-contract']
                observed+=' Local function/class or setting expression does not import itself as an owning module.'
            else:
                primary='expectation-disputed';missing=['lexical-provider-vs-caller-contract','authenticated-caller-module-owner']
                observed+=' Reference provider describes caller internal module, while lexical callee request or receiver lineage identifies a different implementation.'
            if l['operation'] in ('encapsulate','decapsulate','public-key-derivation'):
                missing+=['closed-product-operation-vocabulary']
                observed+=' Operation name is outside current dedicated source-only v1 closed vocabulary; retain uncertainty or separate explicit versioned capability, not silent scoring alias.'
        else:raise ValueError('unclassified source row '+r['id'])
        rows.append(dict(reviewId=r['reviewId'],id=r['id'],file=fid,split=r['split'],language='javascript',provider=provider,family=l['family'],operation=l['operation'],tier=tier,
            sourceSha256=f['sha256'],start=l['start'],end=l['end'],anchorStart=l['anchorStart'],anchorEnd=l['anchorEnd'],
            syntax=s['syntax'],exactNodeKinds=s['exactNodeKinds'],exactAnchorKinds=s['exactAnchorKinds'],sourceOriginCandidates=lexical,
            category=primary,availableSourceEvidence=available,admittedGraphMembers=graph,observed=observed,missingFields=missing,adverse=adverse,
            runtime='not-established',strictFeasibility='optional lexical binding proof only; unchanged source-only product cannot supply bound tier' if primary=='single-ast' else 'missing evidence or taxonomy agreement; no default strict claim'))
    require(collections.Counter(x['tier'] for x in rows)=={'source-only':96,'bound-static':27},'tier census')
    require(sum(x['tier']=='bound-static' and x['provider']=='node:crypto' for x in rows)==4,'public bound census')
    require(sum(x['tier']=='bound-static' and x['provider']=='node:internalBinding/crypto' for x in rows)==23,'privileged bound census')
    path=z.out/'detail-jsproof-feasibility.jsonl';out(path,rows)
    categories=['single-ast','admitted-graph','authenticated-source-metadata-required','runtime-evidence-required','expectation-disputed','unsupported-syntax']
    c=collections.Counter(x['category'] for x in rows);missing=collections.Counter(k for x in rows for k in x['missingFields'])
    summary=dict(sourceFirst=True,scannerPredictionsRead=False,count=len(rows),tierCounts=collections.Counter(x['tier'] for x in rows),
        categoryCounts={k:c[k] for k in categories},availableEvidenceCounts=collections.Counter(x['availableSourceEvidence'] for x in rows),
        missingFieldWaterfall=missing,feasibilitySha256=sha(path),labelsSha256=sha(h/'history/detail-v3-labels.jsonl'),
        queueSha256=sha(h/'js-queue.jsonl'),splitSha256=sha(h/'split.json'),censusSha256=sha(z.census),sourceReviewSha256=sha(z.source_review),
        authoritySha256=sha(z.authority),classificationPolicy='Category identifies earliest missing proof of full label tuple. Available AST/graph evidence and additional missing fields separately included. Runtime required for claims beyond requested source evidence; none categorically requires runtime to describe syntax only.')
    out(z.out/'detail-jsproof-feasibility-seal.jsonl',[summary]);print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()
