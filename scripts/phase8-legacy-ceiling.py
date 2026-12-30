"""Opaque accounting derived from pinned admitted references and actual exact V3 receipts.
Original labels, geometry, and pair assignments are not changed. The ceiling is
an upper bound for JS lexical public-operation work, not measured recall.
"""
import argparse,hashlib,json,runpy
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,required=True);p.add_argument('--reference',type=Path,required=True);p.add_argument('--outer',type=Path,required=True);p.add_argument('--audit',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
m=runpy.run_path(str(a.scanner/'scripts/test-phase7-real-replay.py'));r=m['Replay'](a.scanner,a.reference,a.outer)
audit=m['rows'](a.audit);assert audit[0]['tree']==r.tree
water={ (v['case'],v['mode']):v for v in audit if v['kind']=='strict-waterfall'}
assert len(water)==630
cw=r.matching.load_crosswalk()['sourceInventory']
families=set(cw['families']);ops=set(cw['operations'])
rows=[]
for lid,x in sorted(r.eligible.items()):
    f=r.files[x['file']];sid=r.site_id[lid];provider=x['provider'];op=x['operation'];fam=x['family'];role=x['role']
    pc='other'
    if provider.startswith('node:internalBinding/'):pc='privileged'
    elif provider.startswith('node:internal/'):pc='private-module'
    elif provider=='node:crypto':pc='public-node'
    elif provider=='jose':pc='relative-jose'
    elif provider=='jsonwebtoken':pc='configuration-package'
    else:pc='python-provider'
    # Scope constraint is intentionally separate from observed first failing layer.
    if f['language']=='python':
        limit='python-unchanged-outside-js-production-scope'
        possible='inherited-evidence-only-not-upper-bound'
        missing='see-measured-stage'
    elif op=='configuration':
        limit='configuration-not-invoked-operation'
        possible='configuration-only'
        missing='invocation-label'
    elif pc=='privileged':
        limit='privileged-binding-outside-proof'
        possible='outside-public-scope'
        missing='privileged-authorization'
    elif pc=='private-module':
        limit='private-caller-or-module-identity-unproven'
        possible='outside-public-scope'
        missing='admitted-private-provider-and-caller-metadata'
    elif pc=='relative-jose':
        limit='relative-callee-package-identity-unproven'
        possible='outside-public-scope'
        missing='package-authority-for-relative-import'
    elif pc=='public-node':
        limit='public-lexical-operation-hypothetical-ceiling'
        possible='potential-lexical-only-no-runtime-proof'
        missing='bound-static-tier-exact-original-geometry-and-family'
    else:
        raise ValueError('unclassified javascript reference')
    mm={mode:{k:v for k,v in water[(sid,mode)].items() if k in ('parserParsed','nativeStatus','firstLimitingLayer','strictMatch','canonicalMatch','exactNativeRows','anchorNativeRows','eligibleExactGeometryPredictions','eligibleAnchorPredictions','nativeExactMatch')} for mode in ('isolated','project')}
    assert all(water[sid,m]['split']==f['split'] for m in mm)
    if f['language']=='python':
        possible='decided-by-original-static-scorer' if any(v['strictMatch'] for v in mm.values()) else 'unresolved-unchanged-python-no-impossibility-claim'
        missing='none-for-exact-static-match-runtime-uncollected' if any(v['strictMatch'] for v in mm.values()) else 'see-measured-stage'
    req=[x[k] for k in ('operation','family','provider','evidenceTier','start','end','anchorStart','anchorEnd')]
    rows.append(dict(id=sid,tree=r.tree,split=f['split'],stratum=f['language'],endpoint='fixed-v3-strict',state='strict-match' if all(v['strictMatch'] for v in mm.values()) else 'strict-unmatched' if all(not v['strictMatch'] for v in mm.values()) else 'mode-dependent',reason=limit,receipt='strict-waterfall:'+sid,
      originalRequirementsSha256=hashlib.sha256(m['canon'](req)).hexdigest(),operation=op,role=role,family=fam,providerClass=pc,authority=x['evidenceTier'],exactGeometryRequired=True,
      missingEvidence=missing,determination=possible,familySpecificity='combined-or-generic' if '/' in fam or fam.endswith(' API') or fam in ('HMAC','SHA','MAC','TLS','JWS','JWK') else 'original-specific-label-no-runtime-claim',sourceInventoryVocabulary={'operation':op in ops,'family':fam in families},modeResults=mm))
assert len(rows)==315 and len({x['id'] for x in rows})==315
JS=[v for v in rows if v['stratum']=='javascript']; public=[v for v in JS if v['reason']=='public-lexical-operation-hypothetical-ceiling']
assert len(JS)==123 and len(public)==4
assert not [v for v in JS if v['split']=='replication' and v['operation']!='configuration']
assert len({r.files[r.eligible[lid]['file']]['repo'] for lid in r.eligible if r.site_id[lid] in {v['id'] for v in public}})==1
counts=Counter((x['split'],x['stratum'],x['reason']) for x in rows)
summary={'tree':r.tree,'eligible':len(rows),'js':len(JS),'tsEligible':0,'strictUpperBoundForPublicJSInvocation':4,'projectsUpperBound':1,'replicationOperationUpperBound':0,'target':{'operations':5,'projects':2,'replicationOperations':1},'counts':[dict(split=k[0],stratum=k[1],reason=k[2],n=n) for k,n in sorted(counts.items())]}
a.out.write_text(''.join(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n' for v in rows))
print(json.dumps(summary,sort_keys=True))
