"""Independent frozen scorer and actual receipt measurement controls."""
import argparse,runpy,json,sys,copy
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser()
for k in ('scanner','baseline','reference','outer','ordinary','scale','audit','out'):p.add_argument('--'+k,type=Path,required=True)
p.add_argument('--only')
a=p.parse_args();m=runpy.run_path(str(a.scanner/'scripts/test-phase7-real-replay.py'));r=m['Replay'](a.scanner,a.reference,a.outer)
v=m['rows'](a.audit);normal=m['rows'](a.ordinary/'receipts.jsonl');scaled=m['rows'](a.scale/'receipts.jsonl')
A= r.matching.build_report(r.reference,normal);B=r.scale['summarize_scale'](r.reference,scaled)
assert v[0]['tree']==r.tree and A==m['read'](a.ordinary/'analysis.json') and B==m['read'](a.scale/'analysis.json')
score=r.score;parity=r.matching
out=[]; selected=set(a.only.split(',')) if a.only else None
def add(id,expected,func):
    if selected is not None and id not in selected:return
    try:ok,observed=func()
    except Exception as e:ok,observed=False,{'exception':type(e).__name__}
    out.append({'id':id,'test':id,'mode':'measurement','state':'pass' if ok else 'fail','expected':expected,'observed':json.dumps(observed,sort_keys=True)})
def t(label,pred,endpoint='strict'):
    return score['tally'](score['matching']({'L':label},{'P':pred},endpoint))
def exactly(k,x):
    return x['tp']==k,x
# Use a tiny intentionally artificial row (never scored as new real data).
L={'id':'L','file':'F','start':11,'end':30,'anchorStart':11,'anchorEnd':17,'operation':'digest','family':'SHA-256','provider':'node:crypto','evidenceTier':'bound-static','inclusion':'eligible'}
P=L|{'id':'P','locationKind':'span'}
add('28-02','Strict V3 original exact geometry altered end offset rejects match while canonical selector remains independently matched',lambda:(t(L,P|{'end':31})['tp']==0 and t(L,P|{'end':31},'canonical')['tp']==1,{'strict':t(L,P|{'end':31}),'canonical':t(L,P|{'end':31},'canonical')}))
add('28-04','Unknown reference is not an eligible strict negative; no label scored, precision unavailable in actual parity report',lambda:(t(L|{'inclusion':'unknown'},P)['eligible']==0 and all(x['precision'] is None for run in A['runs'] for x in run['summaries']['strata']),{'strictEligible':t(L|{'inclusion':'unknown'},P)['eligible'],'partialReferencePrecision':None}))
# Different actual raw native facts and strict projection in exact geometric populations.
wv=[x for x in v if x.get('kind')=='strict-waterfall']
add('28-05','Native exact match and strict match are separately measured at 630 original label-mode rows; retain native/projection discrepancy count',lambda:(len(wv)==630 and all(type(x['nativeExactMatch']) is bool and type(x['strictMatch']) is bool for x in wv),{'nativeExact':sum(x['nativeExactMatch'] for x in wv),'strictExact':sum(x['strictMatch'] for x in wv),'different':sum(x['nativeExactMatch']!=x['strictMatch'] for x in wv)}))
add('28-06','Same geometry/family with wrong operation rejected by strict V3 even while semantic-location pairing can find it',lambda:(t(L,P|{'operation':'mac'})['tp']==0 and score['tally'](score['matching']({'L':L},{'P':P|{'operation':'mac'}},'strict',semantic=True))['tp']==1,{'strict':t(L,P|{'operation':'mac'}),'semanticLocation':score['tally'](score['matching']({'L':L},{'P':P|{'operation':'mac'}},'strict',semantic=True))}))
def withheld_native():
    # Simulated failure only, not an accepted native receipt. Preserve admitted
    # file identity while removing parser evidence and counts in one known file.
    stage=copy.deepcopy([q for q in normal if q['command']=='source-inventory' and q['mode']=='isolated'])
    orig=next(q for q in A['runs'] if q['command']=='source-inventory' and q['mode']=='isolated')
    selected=next(q for q in orig['sites'] if q['state']=='exact')
    fid=selected['file'];receipt=next(q for q in stage if q['files'][0]['fileId']==fid)
    receipt['files'][0].update(status='unavailable',parserStatus='parser-failed',reasons=['parser-failed'],seenBytes=None,predictions=[])
    receipt['summary'].update({k:None for k in ('reportedFiles','reportedBytes','reportedFindings','unattributedPredictions')})
    receipt['failure']='child-process-unavailable'
    result=parity.build_run('source-inventory','isolated',stage,r.files,r.labels,r.text,parity.load_crosswalk())
    site=next(q for q in result['sites'] if q['id']==selected['id'])
    return site['state']=='unavailable' and not site['evaluated'] and site['representable'] and len(result['sites'])==315,{'before':selected['state'],'after':site['state'],'evaluated':site['evaluated'],'fixedPopulation':len(result['sites']),'simulated':True}
add('28-08','Withholding native parser evidence in a copied successful receipt changes exact to unavailable, never clean false negative or reduced population',withheld_native)
# Source inventory provider agreement is separate from exact operation/family agreement.
def attrs(mode):
    q=next(x for x in A['runs'] if x['command']=='source-inventory' and x['mode']==mode)
    rows=[x for x in q['sites'] if x['state']=='exact']
    return rows,Counter(x['attributes']['provider'] for x in rows)
add('28-09','Source-inventory actual isolated matched rows conserve provider agreement categories without implying authority',lambda:(sum(attrs('isolated')[1].values())==len(attrs('isolated')[0]) and all(x['attributes']['execution']=='unassessed' for x in attrs('isolated')[0]),dict(attrs('isolated')[1])))
add('28-10','Same geometry and operation/family with different provider cannot earn original strict match; semantic projection explicitly discloses difference',lambda:(t(L,P|{'provider':'hashlib'})['tp']==0 and parity.attribute_rows(L,P|{'provider':'hashlib'})['provider']=='different',{'strict':t(L,P|{'provider':'hashlib'}),'provider':parity.attribute_rows(L,P|{'provider':'hashlib'})['provider']}))
add('28-11','Actual project-mode provider categories separately counted, all source-inventory exact rows retain tier classification',lambda:(sum(attrs('project')[1].values())==len(attrs('project')[0]) and all(x['attributes']['authority'] in ('same-tier','incomparable-tier') for x in attrs('project')[0]),dict(attrs('project')[1])))
add('28-12','Missing provider cannot be treated as exact even at same geometry and operation/family',lambda:(t(L,P|{'provider':'unknown'})['tp']==0 and parity.attribute_rows(L,P|{'provider':None})['provider']=='unassessed',{'strict':t(L,P|{'provider':'unknown'}),'provider':parity.attribute_rows(L,P|{'provider':None})['provider']}))
# Fixed truth excludes the two declaration controls and all external TS invocation labels.
field=m['read'](a.outer/'field-inputs.json');hist={x['sha256'] for x in r.manifest}
internal=[x for x in field if x['stratum']=='first-party-typescript']
add('28-17','Six first-party TS input bytes match declared source and do not duplicate legacy source SHA256; no external TS extrapolation',lambda:(len(internal)==6 and all(r.kit['base']['files'][x['path']]==x['sha256']==m['sha']((a.baseline/x['path']).read_bytes()) for x in internal) and all(x['sha256'] not in hist for x in internal),{'firstParty':len(internal),'legacyTypeScriptEligible':sum(r.files[x['file']]['language']=='typescript' for x in r.eligible.values()),'note':'Input identity uses original base file pin even if candidate analyzer has changed.'}))
def stage_rejected():
    altered=copy.deepcopy(normal)
    altered[0]['sourceDigestAfter']='0'*64
    try:r.runner.validate_receipts(r.reference,altered,tree=r.tree)
    except ValueError:return True,{'rejected':True,'mutated':'sourceDigestAfter'}
    return False,{'rejected':False}
add('28-26','Changing a staged input digest in a copy of actual ordinary receipt is rejected by original validator',stage_rejected)
add('28-30','Actual unadjudicated predictions remain unassessed rather than clean negative or precision denominator',lambda:(any(z['state']=='unassessed' for q in A['runs'] for z in q['predictions']) and all(q['precision'] is None for run in A['runs'] for q in run['summaries']['strata']),{'unassessed':sum(z['state']=='unassessed' for q in A['runs'] for z in q['predictions']),'precision':None}))
def zero():
    q=t(L|{'inclusion':'unknown'},P|{'inclusion':'excluded'})
    return q['precision'] is None and q['recall'] is None and q['eligible']==0,q
add('28-32','With both eligible prediction and label populations absent, original scorer returns null precision and recall, not perfect or zero',zero)
if selected is not None:assert len(selected)==len(out)
a.out.write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in out))
print(json.dumps({'tree':r.tree,'tests':{x['id']:x['state'] for x in out}}))
raise SystemExit(any(x['state']!='pass' for x in out))
