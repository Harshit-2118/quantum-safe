"""Compact, independent arithmetic and scope checks over extraction evidence.
This checks receipt consistency, not the truth of arbitrary submitted labels
or that a claimed command ran. CLI witnesses and native tests are separate."""
import argparse,collections as C,json,pathlib,hashlib
P=pathlib.Path
def rows(e,n):return [json.loads(x) for x in (e/('detail-'+n+'.jsonl')).read_text().splitlines() if x.strip()]
def need(b,msg):
    if not b:raise AssertionError(msg)
def main():
    a=argparse.ArgumentParser();a.add_argument('--handoff',type=P,required=True);a.add_argument('--evidence',type=P,required=True);p=a.parse_args();h,e=p.handoff,p.evidence
    tests={};facts={}
    def check(k,fn):
        try:facts[k]=fn();tests[k]='pass'
        except (AssertionError,KeyError,IndexError,ValueError) as ex: tests[k]='fail';facts[k]=str(ex)[:180]
    queue=rows(e,'jsproof-queue');unmatched=rows(e,'jsproof-unmatched-baseline');audit=rows(e,'jsproof-audit-summary')[0];sites=rows(e,'jsproof-sites')
    factors={(r['phase'],r['mode'],r['split']):r for r in rows(e,'jsproof-factorial')};praw=rows(e,'jsproof-raw-product');deltas=rows(e,'jsproof-raw-delta');gain=rows(e,'jsproof-gain-witness');diag=rows(e,'jsproof-raw-gain-diagnostics')
    pairs=rows(e,'jsproof-pairs');controls=rows(e,'jsproof-controls');witness=rows(e,'jsproof-cli-witness');prev=rows(e,'jsproof-prior-preservation')
    labels={r['id']:r for r in rows(e,'v3-labels') if r['inclusion']=='eligible'}
    modes=('project','isolated');splits=('repair','replication');phase=('base','final')
    def baseline():
        for m in modes:
            for s,w in zip(splits,((16,90,154),(51,38,94))):need(tuple(factors['base',m,s]['oldAdapter'][k] for k in ('tp','fp','fn'))==w,'baseline mismatch')
        return {'repair':[16,90,154],'replication':[51,38,94],'modes':list(modes)}
    check('evidence-baseline-both-modes',baseline)
    def canonical():
        for m in modes:
            for s,w in zip(splits,((14,92,156),(9,80,136))):need(tuple(factors['base',m,s]['canonical'][k] for k in ('tp','fp','fn'))==w,'canonical baseline mismatch')
        z=rows(e,'jsproof-baseline-canonical');need(len(z)>=44,'missing strict vs canonical examples')
        return {'canonicalRepair':[14,92,156],'canonicalReplication':[9,80,136],'identityExamples':len(z)}
    check('evidence-canonical-separated', canonical)
    def qcheck():
        expected={r['reviewId'] for r in [json.loads(x) for x in (h/'review-queue.jsonl').read_text().splitlines()]};actual={r['reviewId'] for r in queue}
        need(len(queue)==len(actual)==248 and actual==expected,'queue incomplete')
        need(all(r.get('historicalQueueMatchesActualReplay') and r.get('mechanism') and r.get('counterexample') for r in queue),'missing findings')
        return {'rows':len(queue),'stages':audit['stageCounts']}
    check('evidence-every-M',qcheck)
    def unmatch():
        need(len(unmatched)==len({r['id'] for r in unmatched})==128,'unmatched identities missing')
        need(all(r['presentInBothModes'] and r['category'] and r['semanticFalsePositive']!='true' for r in unmatched),'bad category')
        return {'counts':dict(C.Counter(r['category'] for r in unmatched))}
    check('evidence-unmatched-classification',unmatch)
    def mechanism():
        ranks=audit['rankedMechanisms'];need(sum(x['count'] for x in ranks)==248 and {x['split'] for x in ranks}==set(splits),'rank population mismatch')
        need(all(a['count']>=b['count'] for a,b in zip(ranks,ranks[1:])),'ranking')
        return {'top':ranks[:5]}
    check('evidence-rank-mechanisms',mechanism)
    def stages():
        need(len(sites)==len({r['id'] for r in sites})==315 and {r['id'] for r in sites}==set(labels),'site population')
        for r in sites:
            for m in modes:
                need(set(r['modes'][m]['stages'])=={'base-old','base-new','final-old','final-new'},'stage missing')
        return {m:dict(C.Counter(x['modes'][m]['stages']['base-old']['stage'] for x in sites)) for m in modes}
    check('evidence-315-stage-trace',stages)
    def base_missing():
        b=[r for r in sites if r['modes']['project']['stages']['base-old']['stage']!='matched'];need(len(b)==248,'base misses')
        c=C.Counter(r['modes']['project']['stages']['base-old']['stage'] for r in b);need(sum(c.values())==248,'double-counted stage')
        return dict(c)
    check('evidence-248-earliest-loss',base_missing)
    def disputes():
        d=rows(e,'jsproof-prior-disputes');need(len(d)==6 and len({r['id'] for r in d})==3 and all(r['priorReplayEqual'] for r in d),'historical disputes not retained')
        return {'ids':sorted({r['id'] for r in d}),'modeReceipts':len(d)}
    check('evidence-three-prior-disputes',disputes)
    def facet():
        need(len(factors)==12 and all(r['adapterBytesIdentical'] and r['oldAdapter']==r['newAdapter'] for r in factors.values()),'projection changed')
        return {'cells':12,'sameAdapterBytes':True,'aliases':'old/new identical by contract; both actual product phases'}
    check('evidence-frozen-factorial',facet)
    def gain_attribution():
        c=C.Counter((r['mode'],r['split'],r['language'],r['gain']) for r in gain)
        need(len(gain)==len({(r['mode'],r['id']) for r in gain}),'gain duplicated')
        for m in modes:
            transitions=[x for x in sites if x['modes'][m]['stages']['base-old']['matched'] is None and x['modes'][m]['stages']['final-old']['matched'] is not None]
            need(len(transitions)==sum(v for k,v in c.items() if k[0]==m),'gain attribution incomplete')
        return [{'mode':k[0],'split':k[1],'language':k[2],'gain':k[3],'n':v} for k,v in sorted(c.items())]
    check('evidence-gain-attribution',gain_attribution)
    def retained():
        for m in modes:
            b={x['id'] for x in sites if x['modes'][m]['stages']['base-old']['matched']}; f={x['id'] for x in sites if x['modes'][m]['stages']['final-old']['matched']}
            need(len(b)==67 and b<=f,'lost historical match')
        return {'baseMatchesEach':67,'lost':0,'finalMisses':{m:sum(not x['modes'][m]['stages']['final-old']['matched'] for x in sites) for m in modes}}
    check('evidence-preserve-67',retained)
    def rawfacts():
        need(len(praw)==124 and len(deltas)==62,'raw mode/file receipts incomplete')
        added=sum(len(x['added']) for x in deltas if x['mode']=='project');removed=sum(len(x['removed']) for x in deltas if x['mode']=='project')
        changed=sum(len(x['changed']) for x in deltas if x['mode']=='project')
        return {'addedProject':added,'removedProject':removed,'changedProject':changed,'scope':'raw source facts, not strict matches'}
    check('evidence-raw-inventory-crosswalk',rawfacts)
    def preservation():
        need(len(prev)==78 and all(x['retainedExact'] for x in prev),'one of 39 prior facts lost')
        prior=[r for r in witness if r['kind']=='historical-prior-raw-preservation'];need(len(prior)==39 and all(x['witnessPassed'] for x in prior),'historical CLI fact not retained')
        return {'rawReceipts':len(prev),'publicCLI':len(prior)}
    check('evidence-prior-39-cli',preservation)
    def comp():
        need(len(controls)==8 and all(x.get('exact',True) and not x.get('removed',[]) for x in controls),'prior companion/legacy lost')
        return {'controls':controls}
    check('evidence-companion-retention',comp)
    def unique():
        groups=C.defaultdict(list)
        for r in pairs:groups[r['phase'],r['mode'],r['endpoint'],r['split']].append(r)
        need(len(groups)==16,'missing pairing cells')
        for r in groups.values():
            a=[x['label'] for x in r if x['label']]; b=[x['prediction'] for x in r if x['prediction']]
            need(len(a)==len(set(a)) and len(b)==len(set(b)),'duplicate pairing')
        return {'groups':len(groups),'pairEndpointRows':len(pairs)}
    check('evidence-unique-endpoints',unique)
    def rates():
        for r in factors.values():
            t,f,n=(r['oldAdapter'][k] for k in ('tp','fp','fn'));m=r['oldAdapter'];need(m['eligible']==t+n,'denominator')
            for k,a,b in [('precision',t,t+f),('recall',t,t+n),('f1',2*t,2*t+f+n)]:
                need(m[k] is None if not b else abs(m[k]-a/b)<1e-12,'bad rate')
        return {m:{s:{ph:factors[ph,m,s]['oldAdapter'] for ph in phase} for s in (*splits,'combined')} for m in modes}
    check('evidence-split-and-combined-rates',rates)
    def cli():
        need(witness and all(r['witnessPassed'] for r in witness),'failed CLI witness')
        return {'witnesses':len(witness),'new':sum(r['kind']!='historical-prior-raw-preservation' for r in witness)}
    check('evidence-exact-cli-witness',cli)
    def per_split(s):
        r=[x for x in gain if x['mode']=='project' and x['split']==s and x['gain']=='new-native-operation']
        need(r,'no strict new product operation in split')
        return {'count':len(r),'ids':[x['id'] for x in r]}
    check('evidence-repair-strict-new',lambda:per_split('repair'))
    check('evidence-replication-strict-new',lambda:per_split('replication'))
    def jsraw():
        d=[r for r in diag if r['mode']=='project' and r['language'] in ('javascript','typescript') and r['semanticChange']=='new-operation-site']
        need(d,'no real JS native raw improvement')
        return {'added':len(d),'strict':sum(bool(r['assignedLabels']) for r in d),'nativeIds':[r['nativeFact']['id'] for r in d]}
    check('evidence-js-real-raw',jsraw)
    def jsstrict():
        r=[x for x in gain if x['mode']=='project' and x['language'] in ('javascript','typescript') and x['gain']=='new-native-operation'];need(len(r)>=1,f'{len(r)} new strict JS/TS operation(s), requires one')
        return {'newStrict':len(r)}
    check('evidence-js-first-strict-target',jsstrict)
    def source_integrity():
        fileindex={r['id']:r for r in json.loads((h/'expansion.json').read_text())}
        need(all(r['file'] in fileindex and r['sha256']==fileindex[r['file']]['sha256'] for r in praw),'raw source hash mismatch')
        need(all(r['sourceSha256']==fileindex[r['file']]['sha256'] for r in diag),'gain source hash mismatch')
        return {'rawFileModePhase':len(praw),'rawGainDiagnostics':len(diag)}
    check('evidence-source-digest-link',source_integrity)
    def tiers():
        facts=[f for r in praw for f in r['facts']];need(all(f['evidenceTier']=='source-only' and f['provenance']['runtimeOwnership']=='not-established' for f in facts),'native tier promotion')
        return {'rawFactsAcrossFourGroups':len(facts),'tiers':['source-only']}
    check('evidence-native-tier-boundary',tiers)
    def coordinate():
        a=rows(e,'jsproof-coordinate-final');need(len(a)==12 and sum(len(x['files']) for x in a)==62 and all(f['rawSemanticParity'] for x in a for f in x['files']),'coordinate replay missing')
        return {'ordinaryCLICalls':len(a),'fileModes':sum(len(x['files']) for x in a),'points':sum(x['coordinatePoints'] for x in a)}
    check('evidence-coordinate-cli-independent',coordinate)
    def challenge_scope():
        seal=rows(e,'jsproof-challenge-seal')[0]
        need(seal['pairs']>=120 and seal['distinctSourceBundles']>=240 and seal['cases']==310 and seal['unknown']>=30,'challenge scope')
        return {k:seal[k] for k in ('pairs','distinctSourceBundles','cases','planSha256','unknown')}
    check('evidence-challenge-sealed-scope',challenge_scope)
    def challenge_phase(phase):
        out={}
        for m in modes:
            a=rows(e,'jsproof-challenge-'+phase+'-'+m+'-summary')[0]
            n=[x for x in a['slices'] if x['polarity']=='negative'];u=[x for x in a['slices'] if x['polarity']=='unknown']
            need(a['rows']==310 and sum(x['eligible'] for x in n)==128 and sum(x['strictPass'] for x in n)>=127 and sum(x['strictPass'] for x in u)==36,'new safety failure or missing controls')
            out[m]={'predictionDigest':a['predictionDigest'],'strictNegative':sum(x['strictPass'] for x in n),'strictPositive':sum(x['strictPass'] for x in a['slices'] if x['polarity']=='positive'),'eligiblePositive':sum(x['eligible'] for x in a['slices'] if x['polarity']=='positive')}
        return out
    check('evidence-challenge-first-safety',lambda:challenge_phase('first'))
    check('evidence-challenge-post-safety',lambda:challenge_phase('post'))
    def admission():
        waterfall=rows(e,'waterfall')
        need(len(waterfall)==124 and all(x['admitted'] for x in waterfall),'admission drift')
        statuses=C.Counter((x['phase'],x['mode'],x['status']) for x in waterfall)
        eligible_js=[r for r in sites if r['language'] in ('javascript','typescript')]
        return {'fileModePhase':len(waterfall),'status':[{'phase':k[0],'mode':k[1],'status':k[2],'count':v} for k,v in sorted(statuses.items())],'jsEligible':len(eligible_js),'jsStrictBase':sum(bool(r['modes']['project']['stages']['base-old']['matched']) for r in eligible_js)}
    check('evidence-admission-vs-operation',admission)
    def extraction_only():
        need(all(x['adapterBytesIdentical'] for x in factors.values()),'adapter difference')
        g=[x for x in gain if x['mode']=='project']
        need(g and all(x['gain']=='new-native-operation' and x['nativeId'] and not x['sameRawAlreadyPresent'] for x in g),'non-extraction credited')
        return {'extractorOnly':len(g),'projectionOnly':0,'joint':0,'samePriorRaw':0}
    check('evidence-extraction-vs-projection',extraction_only)
    def priorities():
        a=rows(e,'jsproof-feasibility');need(len(a)==123 and len({x['id'] for x in a})==123 and all(x['observed'] and x['adverse'] for x in a),'missing source review')
        return {'sourceReviewed':True,'categories':dict(C.Counter(x['category'] for x in a))}
    check('evidence-priority-review',priorities)
    def cli_scope():
        a=[x for x in witness if x['kind']!='historical-prior-raw-preservation' and x['witnessPassed']]
        need({x['split'] for x in a}==set(splits) and {'python','javascript'}<={x['language'] for x in a},'CLI gains not both languages and splits')
        return {'scope':sorted({(x['split'],x['language']) for x in a}),'rawOrStrictWitnesses':len(a)}
    check('evidence-cli-both-languages-splits',cli_scope)
    def challenge_transforms():
        out={}
        for m in modes:
            z=rows(e,'jsproof-challenge-first-'+m+'-summary')[0]
            t=[x for x in z['slices'] if x['polarity']=='transform']
            need(sum(x['eligible'] for x in t)==14 and sum(x['strictPass'] for x in t)>=13,'transform safety')
            out[m]=sum(x['strictPass'] for x in t)
        return out
    check('evidence-challenge-move-format',challenge_transforms)
    def challenge_pairs():
        total={}
        for m in modes:
            a=rows(e,'jsproof-challenge-first-'+m)
            p={x['pair'] for x in a if x.get('pair')}
            need(len(a)==310 and len(p)==128,'pair universe')
            total[m]=len(p)
        return total
    check('evidence-challenge-128-pairs',challenge_pairs)
    def dispute_review():
        a=[rows(e,'jsproof-challenge-dispute-first-'+m+'-summary')[0] for m in modes]
        need(all(x['cases']==x['reproduced'] and x['cases']>=1 for x in a),'dispute replay incomplete')
        return {'reproducedByMode':{x['mode']:x['reproduced'] for x in a},'boundary':'source-only internal reviewer, never human holdout'}
    check('evidence-challenge-dispute-review',dispute_review)
    def jose_retained():
        for m in modes:
            b=next(r for r in praw if r['phase']=='base' and r['mode']==m and r['file']=='R12')
            c=next(r for r in praw if r['phase']=='final' and r['mode']==m and r['file']=='R12')
            # The source-only fact is lexical node:crypto comparison, not a
            # claim of bound authority or a caller-qualified jose provider.
            q=[f for f in b['facts'] if f['provider']=='node:crypto' and f['operation'] in ('comparison','constant-time-compare')]
            need(q and all(f in c['facts'] for f in q),'prior comparison lost')
        return {'modeReceipts':2,'sourceOnly':True}
    check('evidence-jose-comparison-preserved',jose_retained)
    def public_source():
        a=rows(e,'jsproof-public-source-proof');need(len(a)==4 and all(x['moduleRequest']=='node:crypto' and x['referenceTier']=='bound-static' and x['runtime']=='not-established' for x in a),'public source proof changed')
        return {'publicSites':len(a),'runtime':'not-established'}
    check('evidence-four-public-source',public_source)
    def privileged_source():
        a=rows(e,'jsproof-privileged-source-proof');b=[x for x in a if x.get('referenceProvider')=='node:internalBinding/crypto']
        need(len(b)==24 and sum(x['referenceTier']=='bound-static' for x in b)==23 and all(x['binderLexicalDeclarations']==0 and x['runtime']=='not-established' for x in b),'privileged authority promoted')
        return {'privilegedLexicalRequests':len(b),'boundReference':23}
    check('evidence-23-privileged-unverified',privileged_source)
    def source_only_feasibility():
        a=rows(e,'jsproof-feasibility');need(len(a)==123 and sum(x['tier']=='source-only' for x in a)==96 and sum(x['tier']=='bound-static' for x in a)==27,'feasibility tier reconciliation')
        return {'sourceOnly':96,'boundStaticReference':27}
    check('evidence-96-source-only',source_only_feasibility)
    def authority_cli():
        a=rows(e,'jsproof-authority-cli-parity');need(len(a)==12 and all(x['nestedPrecisionReportExact'] and x['admissionEqual'] and x['defaultSemanticsUnchanged'] for x in a),'optional authority changed default')
        return {'actualGroupModePairs':len(a),'actualCliRuns':2*len(a),'facts':sum(x['facts'] for x in a)}
    check('evidence-authority-default-parity',authority_cli)
    def public_examples():
        a=rows(e,'jsproof-authority-public-examples');need(len(a)==8 and len({x['id'] for x in a})==4 and all(x['rawAlreadyPresent'] and not x['strictEligibleMatch'] and not x['newExtractionCredit'] and x['frozenTier']=='source-only' and x['strictDifferences']==['evidenceTier'] for x in a),'public site relabeled or fabricated')
        return {'actualWitnesses':len(a),'strictCredits':0,'qualified':sum(x['bindingProof']['qualification']!='unresolved' for x in a)}
    check('evidence-optional-public-no-credit',public_examples)
    def no_authority_upgrade():
        a=rows(e,'jsproof-authority-native-proof');need(a and all(x['bindingProof']['authenticatedAuthority']=='not-established' for x in a),'inappropriate authority')
        return {'proofRows':len(a),'runtime':'not-established'}
    check('evidence-authority-no-upgrade',no_authority_upgrade)
    result={'tests':tests,'observations':facts}
    print(json.dumps(result,sort_keys=True));return int('fail' in tests.values())
if __name__=='__main__':raise SystemExit(main())
