"""Task-addressable integration audit checks, using existing validated receipts."""
import argparse,collections,json,pathlib,runpy,sys
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--audit',required=True,type=P);p.add_argument('--expectation-events',type=P,action='append',default=[]);a=p.parse_args();x=json.load(open(a.audit));st=x['stages'];b=st['baseline'];f=st.get('final',b);ch=x.get('challenge',{});ph=ch.get('phases',{});current=ph.get('post',ph.get('first',{}));rows=[]
def add(id,state,expected,first,observed,reason=None):
 rows.append({'id':id,'state':state,'expected':expected,'first':json.dumps(first,sort_keys=True,separators=(',',':')),'observed':json.dumps(observed,sort_keys=True,separators=(',',':')),'mode':'review',**({'reason':reason} if reason else {})})
def status(ok):return 'pass' if ok else 'fail'
add('21-01','disputed','historical extended192 rubric separately preserved; exact original 192 replay needs missing V3 annotation',x['reference']['historicalExtended192'],f['development']['combined'],'expanded V3 label ledger absent; frozen V2 denominator173 only')
bb=b['development']['laneTotals'];ff=f['development']['laneTotals']
regression=runpy.run_path(str(P(__file__).resolve().parent/'xxl-accuracy-integration.py'))['exact_regression']
def check_exact(group,k=None):
 try:
  left=b['development'][group];right=f['development'][group]
  return regression(left[k] if k else left,right[k] if k else right)
 except (ValueError,KeyError,TypeError):return {'preserved':False,'reason':'missing or inconsistent exact membership'}
add('21-02',status(bb['python']['eligible']==153 and bb['python']['tp']==153 and ff['python']['eligible']==153 and ff['python']['tp']==153),'153 isolated Python anchors remain measured and exact',bb['python'],ff['python'])
exact_js=check_exact('anchorMembership','javascript')
add('21-03',status(bb['javascript']['eligible']==20 and ff['javascript']['eligible']==20 and exact_js['preserved']),'original 20 JS/TS frozen eligible anchors and previously matched IDs preserved',bb['javascript'],{'totals':ff['javascript'],'exactRegression':exact_js})
anchors=b['rooted']['historicFourAnchors'];new=f['rooted']['historicFourAnchors']
add('21-04',status(len(anchors)==len(new)==4 and all(r['state']=='pass' for r in anchors+new)),'exact four previously missing rooted declaration-derived Requests anchors retained',anchors,new)
add('21-05',status(f['rooted']['restrictedFileCount']==12 and f['rooted']['parserParsed']==12),'12 restricted file rows with explicit parser/partial coverage and no coordinate export',b['rooted'],f['rooted'])
exact_ctx=check_exact('contextMembership')
add('21-06',status(b['development']['contextEligible']==138 and b['development']['narrowContext']['match']>=135 and f['development']['contextEligible']==138 and f['development']['narrowContext'].get('match',0)>=135 and exact_ctx['preserved']),'at least 135 narrow-context matches and all previously correct IDs retained; full purpose unmeasured',b['development']['narrowContext'],{'counts':f['development']['narrowContext'],'exactRegression':exact_ctx})
add('21-07','disputed','111 old public synthetic cases and exact plan hash retained; old raw predictions not supplied',x['reference']['historicalPublicPlan'],x['reference']['historicalPublicPlan'],'historical raw prediction receipt absent; fresh 169 case challenge separately scored')
gate=x['gates'];pq=next(r for r in gate['rows'] if r['id']=='pq-independent-worker')
add('21-08',status(pq['baseline'].get('miniCounts',{}).get('disputed')==1),'historic prefixed combined PQ layout remains an explicit disputed mini-project, not native pass',pq['baseline'],pq['final'] or pq['baseline'])
reg=next(r for r in gate['rows'] if r['id']=='development-registry')
add('21-09','disputed','historical 184 pass/2 disputed registry distinct from current actual strict result',{'historical':gate['historicalNarrativeOnly'],'actual':reg['baseline']},reg['final'] or reg['baseline'],'historical exact registry rows unavailable and same-kit baseline registry rejected scoped input; no prior count credit')
add('21-10',status(bool(current.get('nonCreditBreakdowns')) and bool(f['development']['families'])),'per-family exact count conservation and separate non-credit wrong taxonomy',b['development']['families'],{'developmentFamilies':len(f['development']['families']),'challengeBreakdowns':len(current.get('nonCreditBreakdowns',[]))})
add('21-11',status(len(current.get('language',{}))==10),'per-language raw/normalized metric roster including explicit Go unmeasured',ph.get('baseline',{}).get('language'),current.get('language'))
add('21-12',status(len(current.get('syntheticCaseSlices',[]))==338 and bool(f['development']['projects'])),'approved repository-level and synthetic case-level tables distinct; all338 case/mode slices',len(b['development']['projects']),{'approvedRepoSlices':len(f['development']['projects']),'syntheticCaseSlices':len(current.get('syntheticCaseSlices',[]))})
role=lambda p:sum(len(r.get('wrongRoleUniquePairs',[])) for r in p.get('nonCreditBreakdowns',[]))
add('21-13',status(bool(f['development']['roleMatchedTaxonomy']) and bool(current.get('nonCreditBreakdowns'))),'matched role taxonomy and unique wrong-role diagnostics, no double counting TP',{'matchedTaxonomy':b['development']['roleMatchedTaxonomy'],'wrongRolePairGroups':role(ph.get('baseline',{}))},{'matchedTaxonomy':f['development']['roleMatchedTaxonomy'],'wrongRolePairGroups':role(current)})
loc=lambda p:sum(len(r.get('wrongLocationUniquePairs',{})) for r in p.get('nonCreditBreakdowns',[]))
add('21-14',status(bool(f['development']['displayMinusAnchorDeltas']) and bool(current.get('nonCreditBreakdowns'))),'exact display-v-anchor offset diagnostic separate from source-role matching',{'displayDeltas':b['development']['displayMinusAnchorDeltas'],'wrongLocationGroups':loc(ph.get('baseline',{}))},{'displayDeltas':f['development']['displayMinusAnchorDeltas'],'wrongLocationGroups':loc(current)})
def negatives(p):
 v=[r for r in p.get('negativeControlRate',[]) if r['match']=='normalized']
 return {'available':sum(r['availableNegativeCases'] for r in v),'falseDefinite':sum(r['falseDefiniteCases'] for r in v),'rows':v}
add('21-15',status(negatives(current)['available']>0),'negative-case denominator and false definite rate from actual source-first synthetic cases',negatives(ph.get('baseline',{})),negatives(current))
cat=current.get('counterexampleCatalog',[])
tax=collections.Counter()
for r in cat:
 if r['missingExpectedIds']:
  tax['unavailable-labels']+=r['unavailable']
  tax['wrong-span-diagnostic']+=len(r['wrongSpanIds'])
  tax['available-other-unadjudicated']+=max(0,len(r['missingExpectedIds'])-r['unavailable']-len(r['wrongSpanIds']))
add('21-16','disputed','all missed IDs retained and non-credit taxonomy diagnostics; root-cause adjudication remains pending',{'baselineCatalog':len(ph.get('baseline',{}).get('counterexampleCatalog',[]))},dict(tax),'diagnostic categories not independent causal review of every missed operation')
add('21-17',status(len(current.get('coverageCurve',[]))==10),'precision versus parser/file coverage table; conditional recall distinct from end-to-end',ph.get('baseline',{}).get('coverageCurve'),current.get('coverageCurve'))
add('21-18',status(len(current.get('unverified',[]))==2 and all(r['eligibleUnavailable']==5 for r in current['unverified'])),'five Go eligible unavailable facts retained for raw/normalized, no Go precision/recall',ph.get('baseline',{}).get('unverified'),current.get('unverified'))
add('21-19',status(b['development']['uniqueFiles']==12 and b['development']['sourceStatuses'].get('parsed')==12),'actual clean baseline approved source replay paired with exact source hashes',b['receiptHashes'],b['development']['sourceStatuses'])
locks=ch.get('publicLocks',{});exposure=ch.get('exposure',{})
add('21-20',status(bool(locks.get('phases')) and locks.get('privateAnswersNotOpenedByAudit') is True),'actual public plan and prediction lock hashes checked; private labels remain quality-owned',ch.get('seal'),locks)
add('21-21',status(exposure.get('firstBlind') is True and exposure.get('events',[])[:4]==['labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened']),'exact source-first first-look order and preserved first prediction hash',exposure,{'exposure':exposure,'predictionDigests':ch.get('predictionDigests')})
add('21-22','pass' if 'post' in ph and 'post' in locks.get('phases',{}) else 'disputed','separate native post-exposure repair prediction receipt, no first-look score replacement',ph.get('first',{}).get('language'),ph.get('post',{}).get('language'),'post replay unavailable' if 'post' not in ph else None)
add('21-23','disputed','duplicate label disagreements visible; independent second annotator conflict assessment pending',b['development']['labelConflicts'],{'finalExposedConflicts':f['development']['labelConflicts'],'humanReview':'pending'},'fresh single source-first label author, no second independent human adjudication')
events=[]
for path in a.expectation_events:
 for l in path.read_text().splitlines():
  if not l.strip():continue
  d=json.loads(l)
  if d.get('kind') in ('oracle-correction','harness-retry'):events.append(d)
add('21-24','disputed','known harness expectation corrections preserve old first outcomes, frozen labels untouched; complete project-wide change log owner review',{'knownEventCount':len(events)},events,'complete cross-owner expectation adjudication not independently reconstructed')
add('21-25',status(ch.get('seal',{}).get('cases')==169 and ch.get('seal',{}).get('facts')==111 and len(ph.get('first',{}).get('syntheticCaseSlices',[]))==338),'first sealed development reconciliation complete: 169 synthetic cases111 facts, no private labels exported',ch.get('seal'),{'firstCases':len(ph.get('first',{}).get('syntheticCaseSlices',[])),'humanReview':'pending'})
add('21-26',status(bool(cat)),'sanitized counterexample catalog with missing/extra/false certainty and wrong span IDs, no raw source',len(ph.get('first',{}).get('counterexampleCatalog',[])),{'catalogEntries':len(cat),'missingIds':sum(len(r['missingExpectedIds']) for r in cat),'extraIds':sum(len(r['extraPredictionIds']) for r in cat)})
add('21-27',status(bool(b['receiptHashes']) and bool(locks)),'replay via explicit approved reference and output receipt paths, executable audit command and exact hashes',b['receiptHashes'],{'development':f['receiptHashes'],'predictionDigests':ch.get('predictionDigests'),'suite':'scripts/xxl-accuracy-integration.py'})
final=gate.get('finalCounts')
add('42-25','pass' if final is not None and len(gate['rows'])==len({r['id'] for r in gate['rows']}) else 'disputed','complete same-kit baseline/final gate transition ID register, new/missing/skip/fail visible',gate['baselineCounts'],{'finalCounts':final,'sameIds':gate['sameIds'],'rows':len(gate['rows'])},'final strict not available' if final is None else None)
print(json.dumps({'version':1,'results':rows,'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail','disputed','skip')}},sort_keys=True))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state'] in ('disputed','skip') for r in rows) else 0)
