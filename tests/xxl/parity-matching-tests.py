#!/usr/bin/env python3
"""Distinct named invariants for developmental parity; no target execution."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import parity_matching as m

def check(condition,description):
    if not condition:raise AssertionError(description)
    return description

def rejects(fn):
    try:fn()
    except (ValueError,TypeError,KeyError):return True
    return False

def label(name='L',s=10,e=20,a=12,b=15,**kw):
    return dict(id=name,file='R01',start=s,end=e,anchorStart=a,anchorEnd=b,operation='digest',family='SHA-256',provider='hashlib',evidenceTier='bound-static',inclusion='eligible',**kw)

def pred(name='P',s=10,e=20,a=12,b=15,**kw):
    return dict(id=name,file='R01',start=s,end=e,anchorStart=a,anchorEnd=b,operation='digest',family='SHA-256',provider='hashlib',evidenceTier='source-only',locationKind='span',usable=True,**kw)

def exhaustive_cardinality(g):
    # Separate brute force: enumerate each label's no-match or candidate choice.
    best=0
    for choices in itertools.product(*[[None]+g[k] for k in g]):
        used=[x for x in choices if x is not None]
        if len(used)==len(set(used)):best=max(best,len(used))
    return best

def case_graph_oracle():
    for mask in range(512):
        g={f'L{i}':[f'P{j}' for j in range(3) if mask&(1<<(i*3+j))] for i in range(3)}
        got=m.assign_graph(g)
        if len(got)!=exhaustive_cardinality(g) or len(set(got.values()))!=len(got):return False
    return True

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--handoff',type=Path,required=True);ap.add_argument('--receipts',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();f,l,s=m.load_population(a.handoff);cw=m.load_crosswalk()
    raw=m.rows(a.receipts);report=m.build_report(a.handoff,raw);runs=report['runs'];eligible=[x for x in l.values() if x['inclusion']=='eligible']
    by_run={(r['command'],r['mode']):r for r in runs}
    strata=lambda r,d,k:next(x for x in r['summaries']['strata'] if x['dimension']==d and x['key']==k)
    overall=lambda r:strata(r,'overall','all')
    def counts(field):return Counter(x[field] for x in l.values())
    def actual_site_count(r,state):return sum(x['state']==state for x in r['sites'])
    def t(name,fn,mode='synthetic'):
        tests.append((name,fn,mode))
    tests=[]
    t('05-01',lambda:check(len(l)==479,'479 pinned reference rows'),'measurement')
    t('05-02',lambda:check(len(eligible)==315,'315 eligible references'),'measurement')
    t('05-03',lambda:check(counts('inclusion')['unknown']==94,'94 unknown references'),'measurement')
    t('05-04',lambda:check(counts('inclusion')['excluded']==70,'70 excluded references'),'measurement')
    t('05-05',lambda:check(sum(f[x['file']]['language']=='typescript' for x in eligible)==0,'TypeScript denominator zero, not a perfect or failed estimate'),'measurement')
    def pin_test():
        name='history/detail-v3-labels.jsonl';raw=m.pinned_bytes(a.handoff,name)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/name;p.parent.mkdir();p.write_bytes(raw+b' ')
            return check(m.sha(raw)==m.INPUT_PINS[name] and rejects(lambda:m.pinned_bytes(Path(tmp),name)),'immutable label pin verified; one-byte tamper rejected')
    t('05-06',pin_test,'measurement')
    t('05-07',lambda:check(len({m.eligible_identity(x) for x in eligible})==315 and len(l)==len(set(l)),'unique IDs and eligible reference site identities'),'measurement')
    t('05-08',lambda:check(all(f[x['file']]['role']=='source' and x['provenance']['repo']==f[x['file']]['repo'] and x['provenance']['sha256']==f[x['file']]['sha256'] for x in eligible),'eligible labels source role and exact scope provenance'),'measurement')
    t('05-09',lambda:check(not m.representable(dict(operation='public-key-derivation',family='RSA'),dict(role='source',language='python'),'source-inventory',cw)[0],'operation incompatible with source-only contract'))
    t('05-10',lambda:check(not m.normalized_default(dict(id='p',point=0, family='Signature API',callee='node:crypto.sign',flowAlgorithm='Signature API',algorithmStatus='unresolved-key-type',operation='signing',evidenceScope='source-bound',evidenceTier='bound-static',bindingMethod='native'),cw['defaultScan'],cw['defaultFamilyVocab'],5,'abcde')['usable'],'known invocation with unresolved family is unmeasurable'))
    t('05-11',lambda:check(all(x['id'] not in {z['id'] for z in r['sites']} for x in l.values() if x['inclusion']=='unknown' for r in runs),'unknown references never promoted into eligible matches'),'measurement')
    t('05-12',lambda:check(Counter(f[x['file']]['split'] for x in eligible)=={'repair':170,'replication':145} and all('Exposed development' in r['summaries']['scopeWarning'] for r in runs),'170 repair/145 replication and exposure warning'),'measurement')
    t('06-01',lambda:check(m.geometry(label(),pred(a=13,b=16)),'exact invocation span independent of different selector'))
    t('06-02',lambda:check(m.geometry(label(),pred(s=9,e=21)),'exact selector span despite differing invocation extent'))
    t('06-03',lambda:check(not m.geometry(label(),pred(s=20,e=26,a=22,b=24)) and not m.geometry(label(),pred(e=21,b=16)),'end-exclusive touching and changed endpoint not equivalent'))
    t('06-04',lambda:check(m.geometry(label(),dict(file='R01',locationKind='point',point=10,selectorPoint=None)) and not m.geometry(label(),dict(file='R01',locationKind='point',point=11,selectorPoint=None)),'point matches invocation start, not interior'))
    def nested():
        ll={'outer':label('outer',10,30,10,14),'inner':label('inner',16,22,16,19)}
        pp={'one':pred('one',10,30,10,14),'two':pred('two',16,22,16,19)}
        g,p=m.assignments(ll,pp)
        return check(p=={'outer':'one','inner':'two'},'nested calls map their own spans, not containment')
    t('06-05',nested)
    t('06-06',lambda:check(m.geometry(label('a',1,5,1,2),pred('pa',1,5,1,2)) and not m.geometry(label('a',1,5,1,2),pred('pb',6,10,6,7)),'adjacent same-line calls distinct'))
    t('06-07',lambda:check(not m.geometry(label(),pred(s=11,e=21,a=13,b=16)),'overlap alone never candidate edge'))
    def duplicate_prediction():
        g,p=m.assignments({'L':label()},{'p1':pred('p1'),'p2':pred('p2')})
        return check(len(g['L'])==2 and len(p)==1 and rejects(lambda:m.index([{'id':'p'},{'id':'p'}],'id')),'duplicate geometry consumes one label; reused prediction ID rejected')
    t('06-08',duplicate_prediction)
    t('06-09',lambda:check(rejects(lambda:m.ensure_unique_eligible([label('old'),label('new')])),'same reference identity with different IDs rejected'))
    t('06-10',lambda:check(case_graph_oracle(),'all 512 three-by-three graphs agree with exhaustive independent cardinality oracle'))
    t('06-11',lambda:check(m.assign_graph({'L2':['P2','P1'],'L1':['P1','P2']})==m.assign_graph({'L1':['P2','P1'],'L2':['P1','P2']}),'deterministic tie-breaking independent of edge order'))
    t('06-12',lambda:check(m.assignments({'A':label('A'),'B':label('B',30,40,32,35)},{'x':pred('x'),'y':pred('y',30,40,32,35)})==m.assignments({'B':label('B',30,40,32,35),'A':label('A')},{'y':pred('y',30,40,32,35),'x':pred('x')}),'row reversals preserve match graph and assignment'))
    t('07-01',lambda:check(all(overall(r)['exact']==actual_site_count(r,'exact') and overall(r)['eligible']==len(r['sites'])==315 and overall(r)['endToEndEligibleSiteReach']==overall(r)['exact']/315 for r in runs),'independent site micro count and denominator agree'),'measurement')
    def macro():
        for r in runs:
            values=[q['conditionalAgreement'] for q in r['summaries']['strata'] if q['dimension']=='repo' and q['conditionalAgreement'] is not None]
            mac=r['summaries']['repositoryMacro']['conditionalAgreement']
            if mac['repositories']!=len(values) or mac['value']!=(sum(values)/len(values) if values else None):return False
        return True
    t('07-02',lambda:check(macro(),'equal-weight repository macro uses only nonempty denominators'),'measurement')
    t('07-03',lambda:check(all([strata(r,'language',k)['eligible'] for k in ('python','javascript','typescript')]==[192,123,0] and sum(z['predictions'] for z in r['summaries']['strata'] if z['dimension']=='language')==overall(r)['predictions'] for r in runs),'separate language populations 192,123,0 and anonymous mixed bucket preserves prediction totals'),'measurement')
    t('07-04',lambda:check(all(sum(z['eligible'] for z in r['summaries']['strata'] if z['dimension']=='family')==315 and sum(z['predictions'] for z in r['summaries']['strata'] if z['dimension']=='family')==overall(r)['predictions'] for r in runs),'family strata retain all eligible and unknown-family prediction counts'),'measurement')
    t('07-05',lambda:check(all([strata(r,'split',k)['eligible'] for k in ('repair','replication')]==[170,145] for r in runs),'per-project split denominator fixed'),'measurement')
    t('07-06',lambda:check(all(strata(r,'coverage','complete')['eligible']==sum(s['file'] in {x['id'] for x in r['files'] if x['status']=='complete'} for s in r['sites']) for r in runs),'complete-only denominator depends on actual file receipt status'),'measurement')
    t('07-07',lambda:check(all(strata(r,'coverage','partial')['eligible']==sum(s['file'] in {x['id'] for x in r['files'] if x['status']=='partial'} for s in r['sites']) for r in runs),'partial-only denominator not presented as complete'),'measurement')
    t('07-08',lambda:check(all(strata(r,'coverage','unavailable')['evaluated']==strata(r,'coverage','unavailable')['exact']==0 for r in runs),'unavailable files never counted as evaluated/matched'),'measurement')
    t('07-09',lambda:check(all(sum(overall(r)['attributeAgreement']['authority'].values())==overall(r)['exact'] and all(x['attributes']['execution']=='unassessed' for x in r['sites'] if x['state']=='exact') for r in runs),'tier confidence bins preserved and no execution promotion'),'measurement')
    t('07-10',lambda:check(all(overall(r)['unknown']==94 and overall(r)['excluded']==70 and overall(r)['eligible']+overall(r)['unknown']+overall(r)['excluded']==479 for r in runs),'unknown/excluded remain separate unassessed reference strata'),'measurement')
    t('07-11',lambda:check(m.ratio(0,0) is None and m.ratio(0,4)==0.0 and all(strata(r,'language','typescript')['conditionalAgreement'] is None for r in runs),'empty denominator null distinct from measured zero'),'measurement')
    t('07-12',lambda:check(all(x['precision'] is None and x['precisionReason'] for r in runs for x in r['summaries']['strata']),'precision unavailable without adjudicable prediction census'),'measurement')
    def factorial(before,after,bo,no,on,nn,same=True):
        return m.classify_factorial(same_contract=same,native_before=before,native_after=after,old_old=bo,new_old=no,old_new=on,new_new=nn)
    t('08-01',lambda:check(factorial(set(),{'new'},False,True,False,True)=='detector-only-gain','detector-only factorial contrast'))
    t('08-02',lambda:check(factorial({'same'},{'same'},False,False,True,True)=='adapter-only-gain','unchanged native observation mapped only by new projection'))
    t('08-03',lambda:check(factorial(set(),{'new'},False,False,False,True)=='joint-gain','gain requires both detector and projection change'))
    t('08-04',lambda:check(factorial({'old'},set(),True,False,False,False)=='lost-native-fact','lost native observation distinct from projection loss'))
    t('08-05',lambda:check(factorial({'one'},{'two'},False,False,False,True,False)=='incompatible-contracts' and all(x['factorialAttribution']=='incompatible-contracts' for x in report['comparison']),'different command contracts cannot establish causal detector gains'))
    t('08-06',lambda:check(m.attribute_rows(label(),dict(pred(),provider='hmac'))['provider']=='different','wrong provider remains visible even with exact geometry + operation/family'))
    t('08-07',lambda:check(m.attribute_rows(label(),pred())['authority']=='incomparable-tier','source-only evidence never promoted to bound-static'))
    t('08-08',lambda:check(not m.assignments({'L':label()},{'p':dict(pred(),operation='mac')})[1] and not m.assignments({'L':label()},{'p':dict(pred(),family='MD5')})[1],'wrong operation or family cannot receive endpoint exact match'))
    t('08-09',lambda:check(not m.normalized_default(dict(family='SHA-256',point=0,evidenceTier='text',evidenceScope='source-bound'),cw['defaultScan'],cw['defaultFamilyVocab'],8,'hash TODO')['usable'],'name-only or text evidence cannot establish bound operation'))
    t('08-10',lambda:check(all(p['state']=='unassessed' for r in runs for p in r['predictions'] if p['reason'] in ('no-adjudicable-reference-geometry','only-unknown-or-excluded-reference-geometry')),'out-of-scope prediction rows remain unassessed'),'measurement')
    t('08-11',lambda:check(m.representable(label(),dict(role='source',language='python'),'default-scan',cw)==(False,'automatic-python-regex-only'),'default automatic Python has no equivalent semantic operation contract'))
    t('08-12',lambda:check(factorial({'old'},{'new'},True,False,False,False)=='multiple-loss-causes' and factorial(None,{'new'},False,False,False,True)=='unresolved-evidence','multiple loss causes and missing factorial evidence remain separate'))
    t('control-utf16',lambda:check(m.point_offset('😀a\r\nb',1,3)==1 and m.point_offset('😀a\r\nb',1,2) is None and m.point_offset('😀a\r\nb',2,1)==4 and m.point_offset('\ufeffa',1,1)==1,'astral UTF16 surrogate, CRLF, BOM conversion'))
    t('control-reversed-span',lambda:check(rejects(lambda:m.normalized_source(pred(s=20,e=10),cw['sourceInventory'],99)),'reversed span rejected'))
    t('control-count-preservation',lambda:check(all(overall(r)['predictions']==overall(r)['matchedPredictions']+overall(r)['unmatchedPredictions']+overall(r)['unassessedPredictions'] and overall(r)['predictions']==len(r['predictions'])+sum(x['count'] for x in r['unattributed']) for r in runs),'every native prediction accounted, including unattributed opaque count'),'measurement')
    t('control-historical',lambda:check(all(next(x for x in r['strata'] if x['dimension']=='overall')['tp']==77 and next(x for x in r['strata'] if x['dimension']=='overall')['fp']==164 and next(x for x in r['strata'] if x['dimension']=='overall')['fn']==238 for r in report['history']['runs'] if r['phase']=='final'),'historical strict final pair count unchanged 77/164/238; not fresh'),'measurement')
    result=[]
    for ident,fn,mode in tests:
        try:obs=fn();result.append(dict(id=ident,state='pass',mode=mode,observed=obs))
        except Exception as exc:result.append(dict(id=ident,state='fail',mode=mode,observed=type(exc).__name__+': '+str(exc)[:180]))
    with a.output.open('x',encoding='utf-8') as out:
        for r in result:out.write(json.dumps(r,sort_keys=True)+'\n')
    print(json.dumps(dict(Counter(x['state'] for x in result)),sort_keys=True))
    for r in result:
        if r['state']!='pass':print(r)
    return 0 if all(r['state']=='pass' for r in result) else 1
if __name__=='__main__':raise SystemExit(main())
