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
    queue=rows(e,'extraction-queue');unmatched=rows(e,'extraction-unmatched-baseline');audit=rows(e,'extraction-audit-summary')[0];sites=rows(e,'extraction-sites')
    factors={(r['phase'],r['mode'],r['split']):r for r in rows(e,'extraction-factorial')};praw=rows(e,'extraction-raw-product');deltas=rows(e,'extraction-raw-delta');gain=rows(e,'extraction-gain-witness');diag=rows(e,'extraction-raw-gain-diagnostics')
    pairs=rows(e,'extraction-pairs');controls=rows(e,'extraction-controls');witness=rows(e,'extraction-cli-witness');prev=rows(e,'extraction-prior-preservation')
    labels={r['id']:r for r in rows(e,'v3-labels') if r['inclusion']=='eligible'}
    modes=('project','isolated');splits=('repair','replication');phase=('base','final')
    def baseline():
        for m in modes:
            for s,w in zip(splits,((15,82,155),(31,34,114))):need(tuple(factors['base',m,s]['oldAdapter'][k] for k in ('tp','fp','fn'))==w,'baseline mismatch')
        return {'repair':[15,82,155],'replication':[31,34,114],'modes':list(modes)}
    check('evidence-baseline-both-modes',baseline)
    def canonical():
        for m in modes:
            for s,w in zip(splits,((13,84,157),(0,65,145))):need(tuple(factors['base',m,s]['canonical'][k] for k in ('tp','fp','fn'))==w,'canonical baseline mismatch')
        z=rows(e,'extraction-baseline-canonical');need(len(z)>=33,'missing strict vs canonical examples')
        return {'canonicalRepair':[13,84,157],'canonicalReplication':[0,65,145],'identityExamples':len(z)}
    check('evidence-canonical-separated', canonical)
    def qcheck():
        expected={r['reviewId'] for r in [json.loads(x) for x in (h/'review-queue.jsonl').read_text().splitlines()]};actual={r['reviewId'] for r in queue}
        need(len(queue)==len(actual)==269 and actual==expected,'queue incomplete')
        need(all(r.get('historicalQueueMatchesActualReplay') and r.get('mechanism') and r.get('counterexample') for r in queue),'missing findings')
        return {'rows':len(queue),'stages':audit['stageCounts']}
    check('evidence-every-M',qcheck)
    def unmatch():
        need(len(unmatched)==len({r['id'] for r in unmatched})==116,'unmatched identities missing')
        need(all(r['presentInBothModes'] and r['category'] and r['semanticFalsePositive']!='true' for r in unmatched),'bad category')
        return {'counts':dict(C.Counter(r['category'] for r in unmatched))}
    check('evidence-unmatched-classification',unmatch)
    def mechanism():
        ranks=audit['rankedMechanisms'];need(sum(x['count'] for x in ranks)==269 and {x['split'] for x in ranks}==set(splits),'rank population mismatch')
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
        b=[r for r in sites if r['modes']['project']['stages']['base-old']['stage']!='matched'];need(len(b)==269,'base misses')
        c=C.Counter(r['modes']['project']['stages']['base-old']['stage'] for r in b);need(sum(c.values())==269,'double-counted stage')
        return dict(c)
    check('evidence-269-earliest-loss',base_missing)
    def disputes():
        d=rows(e,'extraction-prior-disputes');need(len(d)==4 and len({r['pair'] for r in d})==4 and all(r['normalized'] and not r['strict'] and r['negativeFacts']==0 for r in d),'historical disputes not retained')
        return {'pairs':[r['pair'] for r in d]}
    check('evidence-four-prior-disputes',disputes)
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
            need(len(b)==46 and b<=f,'lost historical match')
        return {'baseMatchesEach':46,'lost':0,'finalMisses':{m:sum(not x['modes'][m]['stages']['final-old']['matched'] for x in sites) for m in modes}}
    check('evidence-preserve-46',retained)
    def rawfacts():
        need(len(praw)==124 and len(deltas)==62,'raw mode/file receipts incomplete')
        added=sum(len(x['added']) for x in deltas if x['mode']=='project');removed=sum(len(x['removed']) for x in deltas if x['mode']=='project')
        changed=sum(len(x['changed']) for x in deltas if x['mode']=='project')
        return {'addedProject':added,'removedProject':removed,'changedProject':changed,'scope':'raw source facts, not strict matches'}
    check('evidence-raw-inventory-crosswalk',rawfacts)
    def preservation():
        need(len(prev)==12 and all(x['retainedExact'] for x in prev),'one of six facts lost')
        prior=[r for r in witness if r['kind']=='historical-six-raw-preservation'];need(len(prior)==6 and all(x['witnessPassed'] for x in prior),'historical CLI fact not retained')
        return {'rawReceipts':len(prev),'publicCLI':len(prior)}
    check('evidence-prior-six-cli',preservation)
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
        return {'witnesses':len(witness),'new':sum(r['kind']!='historical-six-raw-preservation' for r in witness)}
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
        r=[x for x in gain if x['mode']=='project' and x['language'] in ('javascript','typescript') and x['gain']=='new-native-operation'];need(len(r)>=5,f'{len(r)} new strict JS/TS operation(s), requires five')
        return {'newStrict':len(r)}
    check('evidence-js-five-strict-target',jsstrict)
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
        a=rows(e,'extraction-coordinate-final');need(len(a)==12 and sum(len(x['files']) for x in a)==62 and all(f['rawSemanticParity'] for x in a for f in x['files']),'coordinate replay missing')
        return {'ordinaryCLICalls':len(a),'fileModes':sum(len(x['files']) for x in a),'points':sum(x['coordinatePoints'] for x in a)}
    check('evidence-coordinate-cli-independent',coordinate)
    def challenge_scope():
        seal=rows(e,'extraction-challenge-seal')[0]
        need(seal['pairedMechanisms']>=100 and seal['sourceBundles']>=200 and seal['cases']==224,'challenge scope')
        return {k:seal[k] for k in ('pairedMechanisms','sourceBundles','cases','sourcePlanSha256')}
    check('evidence-challenge-sealed-scope',challenge_scope)
    def challenge_first():
        out={}
        for m in modes:
            a=rows(e,'extraction-challenge-first-'+m+'-summary')[0]
            neg=[x for x in a['slices'] if x['polarity']=='negative']
            unk=[x for x in a['slices'] if x['polarity']=='unknown']
            need(a['rows']==224 and sum(x['strictPass'] for x in neg)==101 and sum(x['strictPass'] for x in unk)==8,'first safety failure')
            out[m]={'predictionDigest':a['predictionDigest'],'strictPositive':sum(x['strictPass'] for x in a['slices'] if x['polarity']=='positive'),'eligiblePositive':sum(x['eligible'] for x in a['slices'] if x['polarity']=='positive')}
        return out
    check('evidence-challenge-first-safety',challenge_first)
    def chall_post():
        out={}
        for m in modes:
            a=rows(e,'extraction-challenge-post-'+m+'-summary')[0]
            neg=[x for x in a['slices'] if x['polarity']=='negative']
            unk=[x for x in a['slices'] if x['polarity']=='unknown']
            need(a['rows']==224 and sum(x['strictPass'] for x in neg)==101 and sum(x['strictPass'] for x in unk)==8,'post safety failure')
            out[m]={'predictionDigest':a['predictionDigest'],'strictPositive':sum(x['strictPass'] for x in a['slices'] if x['polarity']=='positive'),'eligiblePositive':sum(x['eligible'] for x in a['slices'] if x['polarity']=='positive')}
        return out
    check('evidence-challenge-post-safety',chall_post)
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
        a=rows(e,'extraction-priority-review');need(len(a)>=10 and all(x['actualSourceReview'] and x['disconfirmingBoundary'] for x in a),'missing source review')
        return {'clusters':len(a),'sourceReviewed':True}
    check('evidence-priority-review',priorities)
    def cli_scope():
        a=[x for x in witness if x['kind']!='historical-six-raw-preservation' and x['witnessPassed']]
        need({x['split'] for x in a}==set(splits) and {'python','javascript'}<={x['language'] for x in a},'CLI gains not both languages and splits')
        return {'scope':sorted({(x['split'],x['language']) for x in a}),'rawOrStrictWitnesses':len(a)}
    check('evidence-cli-both-languages-splits',cli_scope)
    def challenge_transforms():
        out={}
        for m in modes:
            z=rows(e,'extraction-challenge-first-'+m+'-summary')[0]
            t=[x for x in z['slices'] if x['polarity']=='transform']
            need(sum(x['eligible'] for x in t)==sum(x['strictPass'] for x in t)==9,'transform safety')
            out[m]=9
        return out
    check('evidence-challenge-move-format',challenge_transforms)
    def challenge_pairs():
        total={}
        for m in modes:
            a=rows(e,'extraction-challenge-first-'+m)
            p={x['pair'] for x in a if x.get('pair')}
            need(len(a)==224 and len(p)==101,'pair universe')
            total[m]=len(p)
        return total
    check('evidence-challenge-101-pairs',challenge_pairs)
    def dispute_review():
        a=[rows(e,'extraction-challenge-dispute-first-'+m+'-summary')[0] for m in modes]
        need(all(x['cases']==x['reproduced'] and x['cases']>=5 for x in a),'dispute replay incomplete')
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
    result={'tests':tests,'observations':facts}
    print(json.dumps(result,sort_keys=True));return int('fail' in tests.values())
if __name__=='__main__':raise SystemExit(main())
