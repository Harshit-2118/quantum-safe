#!/usr/bin/env python3
"""Pre-candidate matrix alignment; no detector or source imports.
One primary assertion per task; negative twins are context requirements, not extra credits.
"""
import argparse,hashlib,json
from pathlib import Path
# Each tuple: primary ID, route, context grade, rationale. Blocked slots do not claim an unrelated result.
O='ordinary-project'; P='optional-project'; I='ordinary-isolated'; Q='optional-isolated'
M=[
# Track 08
('T01-A01',O,'exact','Direct ESM named import in webhook authentication.'),
('T01-A05',O,'exact','Paired direct ESM unkeyed digest twin.'),
('T03-A04',P,'exact','Different ESM namespace and static literal-property selector.'),
('T01-A09',O,'exact','Runtime digest selector on direct ESM import.'),
('T08-A01',P,'exact','CommonJS module-export forwarding gateway.'),
('T08-A05',P,'exact','CommonJS gateway exports an unkeyed twin.'),
('T02-A01',O,'exact','Different CommonJS destructuring rename and direct export.'),
('T08-A10',P,'exact','Opaque CJS gateway method selection.'),
('T14-A01',P,'exact','Typed cross-file manifest helper.'),
('T14-A05',P,'exact','Typed cross-file unkeyed helper twin.'),
('T18-A01',P,'exact','Different typed digest-factory utility provider; provider vocabulary limitation retained.'),
('T14-A09',P,'exact','Typed helper receives runtime digest.'),
('T23-A01',P,'exact','Returned closure acting as callable bridge.'),
('T23-A05',P,'exact','Returned unkeyed closure twin.'),
(None,None,'blocked','No second independently structured callback bridge with statically known target. Local forwarding is not callback provenance.'),
('T23-A10',P,'exact','Opaque decorator may replace returned callback.'),
('T07-A01',P,'exact','Project entry through ESM barrel / named re-export.'),
('T07-A05',P,'exact','Project entry through alternate unkeyed re-export.'),
('T17-A01',P,'exact','Different typed graph with malformed sibling and valid edge.'),
('T17-A09',P,'exact','Intentionally missing imported graph edge.'),
(None,None,'blocked','No class-based service receiver in sealed truth.'),
(None,None,'blocked','No class-based negative service twin in sealed truth.'),
(None,None,'blocked','No structurally distinct service-class owner in sealed truth.'),
(None,None,'blocked','No service-class receiver escape assertion in sealed truth.'),
(None,None,'blocked','No fixture implements a CLI adapter; running scanner CLI is not source CLI adapter evidence.'),
(None,None,'blocked','No CLI adapter source-level refusal twin.'),
(None,None,'blocked','No second source-level CLI adapter mode.'),
(None,None,'blocked','No unresolved CLI adapter argument source.'),
('T04-A01',P,'exact','Frozen object digest and function registry.'),
('T04-A05',P,'exact','Frozen object unkeyed selector twin.'),
('T16-A01',P,'exact','Different imported typed config object.'),
('T04-A09',P,'exact','Runtime selector over frozen digest registry.'),
# Track 26
('T05-A02',O,'exact','Node telemetry tags using strong update.'),
('T05-A06',O,'exact','Node telemetry unkeyed strong-update twin.'),
('T01-A03',P,'exact','Different named-import billing service.'),
('T05-A09',O,'exact','Branch-induced keyed/unkeyed join.'),
('T13-A01',O,'exact','Typed storage auth constant.'),
('T13-A05',O,'exact','Typed storage unkeyed digest constant twin.'),
('T15-A02',P,'exact','Different typed static tuple selector.'),
('T13-A09',O,'exact','Typed service runtime config.'),
('T20-A01',P,'exact','Incremental digest-factory utility library.'),
('T20-A05',P,'exact','Incremental unkeyed digest factory twin.'),
('T19-A02',P,'exact','Different provider digest-specific utility API.'),
('T20-A09',P,'exact','Opaque factory in incremental API.'),
('T12-A01',P,'partial-context','JWT verification policy, but no middleware integration in synthetic source.'),
('T12-A05',P,'partial-context','JWT asymmetric verification twin, but no middleware integration.'),
('T12-A03',P,'partial-context','Compact verification API distinct from jwtVerify; middleware integration unproved.'),
('T12-A09',P,'partial-context','Unrestricted JWT verify policy; no middleware integration.'),
('T02-A02',O,'exact','CommonJS session-cookie helper.'),
('T02-A06',O,'exact','Unkeyed session-cookie helper twin.'),
('T11-A04',P,'exact','Distinct JOSE session token signer and header policy.'),
('T02-A09',O,'exact','Session helper runtime digest selector.'),
('T17-A02',P,'partial-context','Job tag dependency graph; no actual worker lifecycle.'),
('T17-A06',P,'partial-context','Unkeyed job-ID twin; no actual worker lifecycle.'),
('T06-A04',P,'partial-context','Queue-tag helper across local forwarding; no worker lifecycle.'),
('T17-A10',P,'partial-context','Runtime digest in job-tag graph; no worker lifecycle.'),
('T01-A02',O,'partial-context','Webhook refund request MAC; no HTTP adapter function.'),
('T01-A06',O,'partial-context','Webhook unkeyed refund twin; no actual adapter function.'),
(None,None,'blocked','No second structurally distinct request-adapter implementation. Header tagging alone does not establish request adaptation.'),
('T01-A10',O,'partial-context','Runtime webhook provider; no HTTP adapter function.'),
('T07-A02',P,'exact','ESM dependency barrel forwarding provider.'),
('T07-A06',P,'exact','ESM dependency barrel unkeyed export twin.'),
('T14-A02',P,'exact','Different typed cross-file dependency wrapper.'),
('T08-A09',P,'exact','Opaque digest at dependency gateway.'),
]
def main():
 a=argparse.ArgumentParser();a.add_argument('--tasks',type=Path,required=True);a.add_argument('--normalized',type=Path,required=True);a.add_argument('--baseline',type=Path,required=True);a.add_argument('--candidate',type=Path);a.add_argument('--out',type=Path,required=True);args=a.parse_args()
 t=[x for x in json.loads(args.tasks.read_text()) if x['id'].split('-')[0] in ('08','26')]; assert len(t)==len(M)==64
 src={d['assertion_id']:d for d in map(json.loads,args.normalized.read_text().splitlines())}
 assert len({row[0] for row in M if row[0]})==sum(row[0] is not None for row in M)
 def load(root):
  return {route:{d['assertionId']:d for d in json.loads((root/(route+'.json')).read_text())['dispositions']} for route in (O,P,I,Q)}
 before=load(args.baseline); after=load(args.candidate) if args.candidate else before
 out=[]
 for task,(lid,route,context,note) in zip(t,M):
  row={'id':task['id'],'subject':task['subject'],'facet':task['facet'],'assertionId':lid,'route':route,'context':context,'alignment':note}
  if lid is None:
   row.update(state='blocked',reason=note,evidence=None)
  else:
   expected={'canonical':'positive','counterexample':'negative','transfer':'positive','uncertainty':'uncertain'}[task['facet']]
   assert src[lid]['state']==expected,(task['id'],lid,src[lid]['state'])
   b,c=before[route][lid],after[route][lid]
   state=c['disposition'];reason=c['reason']; twin=src[lid]['negative_twin']
   if task['facet']=='counterexample':
    tw=after[route][twin]
    row['pairedPositiveContext']={'assertionId':twin,'state':tw['disposition'],'canonical':tw['canonical']}
    if state=='pass' and tw['disposition']!='pass':
     state='partial';reason='negative-withheld-but-paired-positive-not-exact'
   if context=='partial-context' and state=='pass':
    state='partial';reason='source-crypto-assertion-only-context-unconfirmed'
   row.update(state=state,reason=reason,baselineState=b['disposition'],baselineCanonical=b['canonical'],candidateState=c['disposition'],canonical=c['canonical'],evidence={'file':route+'.json','assertionId':lid},exactClaim=c['paired'],cliExit=c['cliExit'],coverageStatus=c['status'])
  out.append(row)
 assert len(out)==64
 with args.out.open('x') as f:json.dump({'schema':'phase8-transfer-matrix-v1','primaryAssertions':sum(x['assertionId'] is not None for x in out),'mappingPreCandidate':True,'candidateMeasured':bool(args.candidate),'rows':out},f,sort_keys=True,indent=2);f.write('\n')
 print('rows',len(out),'primaryAssertions',sum(x['assertionId'] is not None for x in out),'sha256',hashlib.sha256(args.out.read_bytes()).hexdigest())
if __name__=='__main__':main()
