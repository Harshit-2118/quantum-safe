"""Measure all four factorial pairings using the unchanged V3 strict scorer.

Prediction must already be sealed in a separate source-only stage.
"""
import argparse, collections, hashlib, json, pathlib, runpy
P=pathlib.Path
S=runpy.run_path(str(P(__file__).with_name('benchmark-v3-score.py')))
def rows(p): return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l]
def dump(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def write(p,data): p.write_text(dump(data)+'\n',encoding='utf8')
def jsonl(p,data): p.write_text(''.join(dump(r)+'\n' for r in data),encoding='utf8')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def evaluate(handoff,scans,evidence,baseline_only=False):
    labels=rows(handoff/'history/detail-v3-labels.jsonl')
    coverage={r['file']:r for r in rows(handoff/'history/detail-v3-label-coverage.jsonl')}
    fact=[];waters=[];slices=[];primary=[];primary_pred=[];primary_files=[];seals=[];risk=[]
    matched={};diagnostics=[]
    for split in ('repair','replication'):
        for mode in ('project','isolated'):
            keys=['base-old','base-new'] if baseline_only else ['base-old','base-new','final-old','final-new']
            cohort={key:json.loads((scans/f'{key}-{split}-{mode}.json').read_bytes()) for key in keys}
            old=cohort['base-old'];new=cohort.get('final-new',old)
            files={f['id']:f for f in old['files']}; endfiles={f['id']:f for f in new['files']}
            assert set(files)==set(endfiles)
            mrows=[]
            for file,b in files.items():
                f=endfiles[file]
                x={k:b[k] for k in ('id','repo','language','split','path','sha256','length','role')}
                x.update(base=b['status'],final=f['status'],baseReasons=b['reasons'],finalReasons=f['reasons'],baseParserParsed=b['parserParsed'],finalParserParsed=f['parserParsed'])
                if not any(l['file']==file for l in labels):
                    x['zeroEligibleReason']=coverage[file].get('zeroTargetReason') or coverage[file].get('zeroEligibleReason')
                mrows.append(x)
            ls=[l for l in labels if l['file'] in files]
            for key,c in cohort.items():
                phase,adapter=key.split('-')
                target={f['id']:f for f in c['files']}
                assert set(target)==set(files)
                # Each pairing gets its actual coverage status, never assigned
                # from another phase. Preserve the common source membership.
                ms=[dict(m,**{phase:target[m['id']]['status']}) for m in mrows]
                ps=[dict(p,phase=phase) for p in c['predictions']]
                assert all(sum(p['file']==f['id'] for p in ps)==f['observations'] for f in target.values())
                score=S['score'](ms,ls,ps,phase,str(handoff));write(scans/f'score-{key}-{split}-{mode}.json',score)
                # Secondary display-family alias only for exact native hashlib
                # callable identity, not labels or a nearby source match. No
                # provider alias, coordinate rewrite, tier change or score credit.
                alias={('hashlib.scrypt','scrypt API'):'scrypt',('hashlib.pbkdf2_hmac','PBKDF2 API'):'PBKDF2'}
                alt=[];mapped=[]
                for p in ps:
                    family=alias.get((p.get('raw',{}).get('resolvedCallee'),p['family'])) if p['evidenceTier']=='bound-static' else None
                    if family:
                        mapped.append({'id':p['id'],'from':p['family'],'to':family})
                        alt.append(dict(p,family=family))
                    else:alt.append(p)
                alt_score=S['score'](ms,ls,alt,phase,str(handoff))
                diagnostics.append(dict(version=1,pairing=key,split=split,mode=mode,primaryCredit=False,strict=score['strict'],displayAliasDiagnostic=alt_score['strict'],mapping=mapped))
                summary={k:score[k] for k in ('strict','canonical','coverage','recommendations','micro','macro')}
                fact.append(dict(pairing=key,split=split,mode=mode,receiptSha256=sha(scans/f'{key}-{split}-{mode}.json'),**summary))
                seal={ 'pairing':key,'split':split,'mode':mode,'predictionSha256':sha(scans/f'{key}-{split}-{mode}.json'),'sourceManifestSha256':c['manifestSha256'],'splitSha256':c['splitSha256'],'labelsSha256':sha(handoff/'history/detail-v3-labels.jsonl'),'strictScoreSha256':sha(scans/f'score-{key}-{split}-{mode}.json')}
                seals.append(seal)
                matched[(key,split,mode)]={r['label'] for r in score['rows']['strict'] if r['label'] and r['prediction']}
                for t in ('evidenceTier','operation'):
                    score['slices'][t]=S['sliced'](score['rows']['strict'],{l['id']:l for l in ls},{p['id']:p for p in ps},{m['id']:m for m in ms},t,phase)
                for dim,groups in score['slices'].items():
                    slices.extend(dict(pairing=key,split=split,mode=mode,dimension=dim,value=v,**stat) for v,stat in groups.items())
                for m in ms:
                    rr=[p for p in ps if p['file']==m['id']]
                    sp=[r for r in score['rows']['strict'] if r['file']==m['id']]
                    count=collections.Counter(p['evidenceTier'] for p in rr)
                    f=target[m['id']]
                    w=dict(pairing=key,split=split,mode=mode,file=m['id'],admitted=True,parserParsed=f['parserParsed'],status=f['status'],reasons=f['reasons'],observations=len(rr),evidenceTiers=dict(count),eligible=sum(p['inclusion']=='eligible' for p in rr),unknown=sum(p['inclusion']=='unknown' for p in rr),excluded=sum(p['inclusion']=='excluded' for p in rr),strict=S['tally'](sp),recoveryStatus=f.get('recoveryStatus','not-run'),recoveryAdded=f.get('recoveryAdded',0),recoverySuppressed=f.get('recoverySuppressed',0))
                    assert w['observations']==w['eligible']+w['unknown']+w['excluded']
                    waters.append(w)
                if mode=='project' and key in ('base-old','final-new'):
                    primary+=score['rows']['strict']
                    primary_pred+=ps
                    if key=='final-new': primary_files+=mrows
                for r in score['rows']['strict']:
                    if r['label'] is None:
                        p=next(q for q in ps if q['id']==r['prediction'])
                        near=[l for l in ls if l['file']==p['file'] and (l['start']==p['start'] or l['anchorStart']==p['anchorStart'])]
                        eligible_near=[l for l in near if l['inclusion']=='eligible']
                        mismatch=[sorted(k for k in S['MATCH_FIELDS'] if l[k]!=p[k]) for l in eligible_near]
                        reason=('no-exact-start-or-anchor' if not near else 'only-unknown-or-excluded-at-start' if not eligible_near else 'attribute-difference' if all(mismatch) else 'span-or-single-use')
                        risk.append(dict(pairing=key,split=split,mode=mode,prediction=r['prediction'],file=r['file'],reason=reason,nearbyLabelIds=[l['id'] for l in near],eligibleAttributeDifferences=mismatch,nativeFact=p.get('productId'),semanticFalsePositive='not-established-by-strict-mismatch'))
    if baseline_only:
        print(dump([x for x in fact]));return
    # Attribute via set membership; each newly matched label appears once.
    for split in ('repair','replication'):
        for mode in ('project','isolated'):
            a,b,c,d=(matched[(k,split,mode)] for k in ('base-old','base-new','final-old','final-new'))
            new=d-a
            groups={'adapterOnly':new&b-c,'extractionOnly':new&c-b,'either':new&b&c,'joint':new-b-c}
            assert sum(map(len,groups.values()))==len(new)
            fact.append(dict(pairing='attribution',split=split,mode=mode,newStrict=len(new),lostStrict=len(a-d),groups={k:sorted(v) for k,v in groups.items()},jointMeaning='requires new product evidence and recovery projection; separately inspect actual native facts'))
    evidence.mkdir(exist_ok=True)
    for name,content in [('detail-factorial',fact),('detail-waterfall',waters),('detail-v3-slices',slices),('detail-v3-seals',seals),('detail-v3',primary),('detail-v3-predictions',primary_pred),('detail-v3-files',primary_files),('detail-recovery-unmatched',risk),('detail-display-family-diagnostic',diagnostics)]:
        jsonl(evidence/(name+'.jsonl'),content)
    for name in ('detail-v3-labels','detail-v3-agreement','detail-v3-transforms'):
        (evidence/(name+'.jsonl')).write_bytes((handoff/'history'/(name+'.jsonl')).read_bytes())
    print(dump([x for x in fact if x['mode']=='project']))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('handoff','scans','evidence'):p.add_argument('--'+k,type=P,required=True)
    p.add_argument('--baseline-only',action='store_true')
    a=p.parse_args();evaluate(a.handoff.resolve(),a.scans.resolve(),a.evidence.resolve(),a.baseline_only)
if __name__=='__main__':main()
