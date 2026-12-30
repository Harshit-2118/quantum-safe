#!/usr/bin/env python3
"""Verify individually named matrix pass assertions against immutable scored receipts.
Does not generate, change, or infer any matrix state. Run exits 0 only if all named IDs pass.
"""
import argparse,hashlib,json
from pathlib import Path
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=argparse.ArgumentParser();a.add_argument('--matrix',type=Path,required=True);a.add_argument('--scored',type=Path,required=True);a.add_argument('--truth-seal',type=Path,required=True);a.add_argument('--task-id',action='append',required=True);x=a.parse_args()
assert len(x.task_id)==len(set(x.task_id)),'duplicate selected task'
assert sha(x.truth_seal)=='f9f2f6ceba724abbdfbb9ff1d569432deaf4daab9532cb8d0cf45724d2396ba0','original truth seal mismatch'
sealed=json.loads((x.scored/'RECEIPT-SEAL.json').read_bytes())
for f,h in sealed.items():assert sha(x.scored/f)==h,'score receipt hash mismatch'
summary=json.loads((x.scored/'summary.json').read_bytes());assert summary['truthSealSha256']==sha(x.truth_seal),'score truth seal mismatch'
matrix=json.loads(x.matrix.read_bytes());assert matrix['candidateMeasured'] is True,'candidate not measured'
rows={r['id']:r for r in matrix['rows']};assert len(rows)==64
seen=set();verified=[]
for task in x.task_id:
 r=rows[task];assert r['state']=='pass' and r['candidateState']=='pass','mapped task not passing: '+task
 route=r['route'];lid=r['assertionId'];assert lid and lid not in seen;seen.add(lid)
 d=json.loads((x.scored/(route+'.json')).read_bytes()); matches=[v for v in d['dispositions'] if v['assertionId']==lid];assert len(matches)==1
 q=matches[0];assert q['accepted'] and q['disposition']=='pass' and q['canonical']==r['canonical'],'underlying pass mismatch'
 if r['facet'] in ('canonical','transfer'):assert q['canonical']=='tp' and q['paired']==r['exactClaim'],'exact positive not paired'
 elif r['facet']=='counterexample':assert q['canonical']=='tn' and q['cliExit']==0 and r['pairedPositiveContext']['state']=='pass','negative qualification failed'
 else:assert q['cliExit']==0 and not q['sameGeomDefiniteHmac'] and not q['nearStartHmac'],'uncertainty qualification failed'
 verified.append({'taskId':task,'assertionId':lid,'route':route,'canonical':q['canonical'],'cliExit':q['cliExit'],'receiptSha256':sealed[route+'.json']})
print(json.dumps({'status':'pass','selected':verified,'truthSealSha256':sha(x.truth_seal),'matrixSha256':sha(x.matrix),'scoreReceiptSealSha256':sha(x.scored/'RECEIPT-SEAL.json')},sort_keys=True))
