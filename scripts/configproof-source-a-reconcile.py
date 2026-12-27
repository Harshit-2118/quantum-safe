#!/usr/bin/env python3
"""Audit historical exact absence only after sealed independent source review A."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
PIN='7b101257b52903e4f25e7605ad804b20f91097b2a9ff7ecbfd40cf7633bd6487'
def rows(path):
    return [json.loads(s) for s in path.read_text().splitlines()]
def digest(path): return sha256(path.read_bytes()).hexdigest()
def exact(x,y):
    return all(x.get(k)==y.get(k) for k in ('start','end','anchorStart','anchorEnd'))
def overlap(x,y): return x['start']<y['end'] and y['start']<x['end']
def reconcile(handoff, seal):
    if digest(seal)!=PIN: raise ValueError('source-review-seal-mismatch')
    sr=rows(seal)
    q=rows(handoff/'configuration-queue.jsonl')
    if len(q)!=26 or [x['id'] for x in q]!=[x['id'] for x in sr]: raise ValueError('queue-mismatch')
    prior=handoff/'prior'
    labels={x['id']:x for x in rows(prior/'detail-v3-labels.jsonl')}
    reviews={x['id']:x for x in rows(prior/'detail-jsbench-source-review.jsonl')}
    raw={(x['file'],x['mode'],x['phase']):x for x in rows(prior/'detail-jsbench-replay-raw.jsonl')}
    st={(x['reference']['id'],x['mode']):x for x in rows(prior/'detail-jsbench-site-ledger.jsonl')}
    predictions=defaultdict(list)
    for x in rows(prior/'detail-jsbench-prediction-ledger.jsonl'):
        predictions[x['file'],x['mode']].append(x)
    suppression=defaultdict(set)
    for x in rows(prior/'detail-jsbench-replay-suppression.jsonl'):
        suppression[x['file'],x['mode'],x['phase']].add(x['id'])
    out=[]
    for s,t in zip(sr,q):
        i=s['id']
        l=labels[i]
        if any(s[k]!=t[k] for k in t):raise ValueError('queue-source-binding-changed')
        if l['inclusion']!='eligible' or l['evidenceTier']!='source-only' or not exact(l,s) or l['provenance']['sha256']!=s['sourceSha256']:
            raise ValueError('historical-reference-identity-changed')
        for m in ('isolated','project'):
            old=st[i,m]['reference']['fields']['configuration']
            if old['state']!='supported' or old['basis']!='source':raise ValueError('historical-configuration-state-changed')
            phase_data={}
            for phase in ('base','final'):
                k=(s['file'],m,phase)
                r=raw[k]
                if r['sha256']!=s['sourceSha256']:raise ValueError('stale historical native input')
                same=[z for z in r['facts'] if exact(z,s)]
                overlaps=[z for z in r['facts'] if overlap(z,s)]
                phase_data[phase]={
                    'fileStatus':r['status'],'coverageReasons':r['reasons'],
                    'exactIds':[z['id'] for z in same],
                    'overlapIds':[z['id'] for z in overlaps],
                    'suppressedExactIds':[z['id'] for z in same if z['id'] in suppression[k]],
                    'nativeConfigurationCount':sum(z['operation']=='configuration' for z in same)}
            p=predictions[s['file'],m]
            perfect=[z for z in p if z['projected'] and exact(z['projected'],s)]
            pts=[z['id'] for z in p if z['projected'] and z['projected']['locationKind']=='point' and s['start']<=z['projected']['start']<s['end']]
            state=[z['diagnostic']['fields']['configuration']['state'] for z in perfect if z['diagnostic']]
            if phase_data['final']['exactIds']:
                # An exact prior raw site survives; projection intentionally refuses to promote generic kind to config subfield.
                assert perfect and state==['unavailable']
                miss='exact-raw-present-no-independent-configuration-field'
            else:
                assert not perfect and not state
                assert not phase_data['final']['overlapIds']
                miss='raw-operation-absent-with-point-only' if pts else 'raw-operation-absent'
            rel=s['relation']
            if phase_data['final']['exactIds']:
                cause='generic-configuration-fact-not-independent-config-proof'
                counter='internal-validation-existing'
            elif rel=='declaration':
                cause='baseline-native-emitter-only-call-new-instanceof-not-variable-statement'
                counter='declaration-absent'
            elif rel=='default-assignment':
                cause='baseline-native-emitter-only-call-new-instanceof-not-assignment'
                counter='privileged-default-absent' if i.startswith('V3-R27-') else 'conditional-default-absent'
            elif rel=='validation-call':
                cause='relative-helper-body-or-lexical-provider-not-resolved'
                counter='relative-helper-absent'
            elif rel=='membership-check':
                cause='local-or-opaque-receiver-not-closed-provider-api'
                counter='membership-absent'
            elif rel=='mutation':
                cause='local-list-mutation-not-closed-provider-api'
                counter='conditional-mutation-absent'
            else:
                cause='external-helper-binding-not-closed-provider-api'
                counter='external-helper-forwarding-absent'
            out.append({'id':i,'file':s['file'],'split':s['split'],'mode':m,'sourceSha256':s['sourceSha256'],
                'historicalCategory':reviews[i]['historicalCategory'],'oldConfigurationCategory':old['value'],
                'historicalTier':l['evidenceTier'],'historicalRaw':phase_data,'exactProjectedIds':[z['id'] for z in perfect],
                'pointOnlyIds':pts,'oldConfigPredictionStates':state,'miss':miss,'baselineCause':cause,
                'counterexample':'baseline-'+m+'-'+counter,
                'independentSourceCategory':s['category'],'independentSourceRelation':s['relation'],
                'residualRisk':s['reason'],'authenticationProven':False,'effectiveConfigurationProven':False})
    return out
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--handoff',required=True,type=Path);p.add_argument('--seal',required=True,type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args();o=reconcile(a.handoff,a.seal)
    with a.out.open('x',encoding='utf8') as f:
        for x in o:f.write(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n')
    print(json.dumps({'rows':len(o),'byMode':{m:dict(Counter(x['miss'] for x in o if x['mode']==m)) for m in ('isolated','project')},
      'categoryOverlap':dict(Counter(x['historicalCategory'] for x in o if x['mode']=='project')),
      'oldConfigCategories':dict(Counter(x['oldConfigurationCategory'] for x in o if x['mode']=='project')), 'digest':digest(a.out)}))
if __name__=='__main__':main()
