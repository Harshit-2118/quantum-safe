"""Synthetic-only human-study protocol dry run. Never opens source/project files.
Accepts no input/arguments; invented objects below have no relation to real data.
"""
import collections, hashlib, json, math, random, statistics, sys
def require(x,msg='invalid-synthetic-receipt'):
    if not x:raise ValueError(msg)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def unique(rows,key):
    require(type(rows)is list and all(type(r)is dict and isinstance(r.get(key),str) and r[key] for r in rows),'malformed-record')
    out={r[key]:r for r in rows};require(len(out)==len(rows),'duplicate-identity');return out
FIELDS=('sourceDigest','startLine','startUtf16Column','endLine','endUtf16Column','family','provider','role','evidence','context')
DISPOSITIONS={'positive','negative','uncertain','unsupported','unreviewable','disputed'}
def site_key(x):return tuple(x[k] for k in FIELDS)
def validate_review(planned,rows,reviewer):
    p=unique(planned,'siteId');r=unique(rows,'siteId')
    require(set(p)==set(r),'missing-or-unexpected-label')
    for k,x in r.items():
        q=p[k]
        require(set(x)==set(q)|{'reviewer','disposition','confidence','reason'},'label-shape')
        require(x['reviewer']==reviewer and x['projectId']==q['projectId'] and all(x[f]==q[f] for f in FIELDS),'source-or-project-mismatch')
        require(x['disposition'] in DISPOSITIONS-{'disputed'} and x['confidence'] in ('definite','uncertain','unsupported'),'label-value')
        require(x['disposition'] not in ('positive','negative') or x['confidence']=='definite','contradictory-certainty')
    return r
def reconcile(planned,review_a,review_b,adjudications):
    a=validate_review(planned,review_a,'synthetic-reviewer-A');b=validate_review(planned,review_b,'synthetic-reviewer-B')
    ad=unique(adjudications,'siteId') if adjudications else {}
    disagreements={k for k in a if (a[k]['disposition'],a[k]['confidence'])!=(b[k]['disposition'],b[k]['confidence'])}
    require(set(ad)<=disagreements,'adjudication-without-disagreement')
    out=[];log=[]
    for k in sorted(a):
        x,y=a[k],b[k];q={f:x[f] for f in x if f not in ('reviewer','disposition','confidence','reason')}
        if k not in disagreements:disp=x['disposition'];resolved=True
        else:
            row=ad.get(k)
            if row:
                require(set(row)=={'siteId','adjudicator','blind','disposition','reason'} and row['blind'] is True and row['adjudicator']=='synthetic-adjudicator-C' and row['disposition'] in DISPOSITIONS and bool(row['reason']),'invalid-adjudication')
                disp=row['disposition'];resolved=disp!='disputed'
            else:disp='disputed';resolved=False
            log.append({'siteId':k,'projectId':q['projectId'],'reviewerA':{'disposition':x['disposition'],'confidence':x['confidence']},'reviewerB':{'disposition':y['disposition'],'confidence':y['confidence']},'adjudication':row,'finalDisposition':disp,'unresolved':not resolved})
        out.append({**q,'disposition':disp,'disagreement':k in disagreements})
    require(len(log)==len(disagreements),'lost-disagreement')
    return out,log
def canonical_unique_sources(rows):
    # Keep all distinct source occurrences inside a canonical project/file.
    # For duplicated bytes across projects compare the complete reviewed label
    # multiset, not a single matching line. A contradictory duplicate is rejected.
    group=collections.defaultdict(lambda:collections.defaultdict(list))
    for x in rows:group[x['sourceDigest']][x['projectId']].append(x)
    canonical_rows=[];duplicates=[]
    for h,projects in sorted(group.items()):
        ids=sorted(projects);a=projects[ids[0]]
        sig=lambda r:collections.Counter((site_key(x),x['disposition']) for x in r)
        for p in ids[1:]:
            require(sig(a)==sig(projects[p]),'duplicate-source-label-conflict')
            duplicates.append({'sourceDigest':h,'canonicalProject':ids[0],'duplicateProject':p,'sites':len(projects[p])})
        canonical_rows.extend(a)
    return canonical_rows,duplicates
def counts_metric(tp,fp,fn):
    p=tp/(tp+fp) if tp+fp else None;r=tp/(tp+fn) if tp+fn else None
    f=2*p*r/(p+r) if p is not None and r is not None and p+r else (0.0 if p is not None and r is not None else None)
    return {'tp':tp,'fp':fp,'fn':fn,'precision':p,'recall':r,'f1':f}
def project_measure(project,truth,predictions,available):
    expected=unique(truth,'siteId');pred=unique(predictions,'predictionId')
    require(all(x['projectId']==project for x in pred.values()),'wrong-prediction-project')
    eligible=[x for x in truth if x['disposition'] in ('positive','negative')]
    positive=[x for x in eligible if x['disposition']=='positive'];negative=[x for x in eligible if x['disposition']=='negative']
    if not available:
        require(not pred,'predictions-on-unavailable-lane')
        return {'projectId':project,'available':False,'eligiblePositive':len(positive),'eligibleNegative':len(negative),'eligibleAvailable':0,'eligibleTotal':len(eligible),'unavailablePositive':len(positive),'unknownLabels':sum(x['disposition']=='uncertain' for x in truth),'disputedLabels':sum(x['disposition']=='disputed' for x in truth),'unsupportedLabels':sum(x['disposition'] in ('unsupported','unreviewable') for x in truth),'abstentions':0,'explicitPositiveAbstentions':0,'erroneousCertainty':0,'trueNegative':0,'falsePositiveAtKnownNegativeSite':0,**counts_metric(0,0,0)}
    by_key=collections.defaultdict(collections.deque)
    for x in positive:by_key[site_key(x)].append(x['siteId'])
    tp=fp=0;abstentions=err=0;wrong_negative=set();matched=set();abstained_positive=set()
    for k,x in sorted(pred.items()):
        state=x['state'];require(state in ('definite','abstain'),'invalid-prediction-state')
        sid=x.get('siteId');site=expected.get(sid)
        if state=='abstain':
            abstentions+=1
            if site and site['disposition']=='positive':abstained_positive.add(sid)
            continue
        key=site_key(x)
        # Exact one-to-one match; same occurrence cannot satisfy two labels.
        if by_key[key]:
            tp+=1;matched.add(by_key[key].popleft());continue
        if site and site['disposition'] in ('uncertain','unsupported','unreviewable','disputed'):
            err+=1;continue
        fp+=1
        if site and site['disposition']=='negative':wrong_negative.add(sid)
    fn=len(positive)-tp
    return {'projectId':project,'available':True,'eligiblePositive':len(positive),'eligibleNegative':len(negative),'eligibleAvailable':len(eligible),'eligibleTotal':len(eligible),'unavailablePositive':0,'unknownLabels':sum(x['disposition']=='uncertain' for x in truth),'disputedLabels':sum(x['disposition']=='disputed' for x in truth),'unsupportedLabels':sum(x['disposition'] in ('unsupported','unreviewable') for x in truth),'abstentions':abstentions,'explicitPositiveAbstentions':len(abstained_positive-matched),'erroneousCertainty':err,'trueNegative':len(negative)-len(wrong_negative),'falsePositiveAtKnownNegativeSite':len(wrong_negative),**counts_metric(tp,fp,fn)}
def pool(rows):
    keys=('eligiblePositive','eligibleNegative','eligibleAvailable','eligibleTotal','unavailablePositive','unknownLabels','disputedLabels','unsupportedLabels','abstentions','explicitPositiveAbstentions','erroneousCertainty','trueNegative','falsePositiveAtKnownNegativeSite')
    d={k:sum(x[k] for x in rows) for k in keys}
    d.update(counts_metric(sum(x['tp'] for x in rows),sum(x['fp'] for x in rows),sum(x['fn'] for x in rows)))
    d['decidedOnly']=counts_metric(d['tp'],d['fp'],d['fn']-d['explicitPositiveAbstentions'])
    d['labelUnknownOrDisputedRate']=(d['unknownLabels']+d['disputedLabels'])/(d['eligibleTotal']+d['unknownLabels']+d['disputedLabels']+d['unsupportedLabels']) if d['eligibleTotal']+d['unknownLabels']+d['disputedLabels']+d['unsupportedLabels'] else None
    d['projectCount']=len(rows);d['availableProjects']=sum(x['available'] for x in rows)
    d['eligibleCoverage']=d['eligibleAvailable']/d['eligibleTotal'] if d['eligibleTotal'] else None
    d['knownNegativeSpecificity']=d['trueNegative']/(d['trueNegative']+d['falsePositiveAtKnownNegativeSite']) if d['trueNegative']+d['falsePositiveAtKnownNegativeSite'] else None
    d['conservativeRecallLowerBound']=d['tp']/(d['tp']+d['fn']+d['unavailablePositive']) if d['tp']+d['fn']+d['unavailablePositive'] else None
    d['projectBalanced']={k:statistics.mean([x[k] for x in rows if x[k] is not None]) if any(x[k] is not None for x in rows) else None for k in ('precision','recall','f1')}
    d['projectBalancedDefined']={k:sum(x[k] is not None for x in rows) for k in ('precision','recall','f1')}
    return d
def percentile(xs,p):
    xs=sorted(xs);i=(len(xs)-1)*p;lo=math.floor(i);hi=math.ceil(i)
    return xs[lo]+(xs[hi]-xs[lo])*(i-lo)
def bootstrap(rows,seed=314159,reps=2000):
    groups=collections.defaultdict(list)
    for r in rows:groups[r['language']].append(r)
    if any(sum(x['available'] and x['eligibleAvailable']>0 for x in g)<10 for g in groups.values()):return {'state':'insufficient-independent-projects'}
    rng=random.Random(seed);metrics={k:[] for k in ('precision','recall','f1')}
    for _ in range(reps):
        sample=[rng.choice(g) for _,g in sorted(groups.items()) for _ in g]
        m=pool(sample)
        for k in metrics:
            if m[k] is not None:metrics[k].append(m[k])
    return {'state':'synthetic-descriptive-only','seed':seed,'replicates':reps,'cluster':'project','strata':{k:len(g) for k,g in sorted(groups.items())},'metrics':{k:{'valid':len(v),'undefined':reps-len(v),'interval':[round(percentile(v,.025),8),round(percentile(v,.975),8)] if len(v)>=1000 else None} for k,v in metrics.items()}}
def expected_failure(fn):
    try:fn()
    except ValueError:return True
    return False
def generate():
    projects=[];sites=[];a=[];b=[];ad=[]
    for lang,prefix in (('python','py'),('javascript-typescript','js')):
        for i in range(1,21):
            p=f'fictitious-{prefix}-{i:02}';projects.append({'projectId':p,'language':lang,'sourceDigest':digest({'testDouble':p})})
            for j,disp in enumerate(('positive','positive','negative','uncertain','unsupported'),1):
                role='digest' if j%2 else 'mac';site={'siteId':p+f':{j}','projectId':p,'sourceDigest':projects[-1]['sourceDigest'],'startLine':j*2,'startUtf16Column':3,'endLine':j*2,'endUtf16Column':17,'family':'SHA-256' if role=='digest' else 'HMAC-SHA256','provider':'synthetic-test-double','role':role,'evidence':'bound-static' if disp=='positive' else 'source-reviewed','context':'synthetic'}
                sites.append(site)
                for reviewer,target in (('synthetic-reviewer-A',a),('synthetic-reviewer-B',b)):
                    d=disp
                    if reviewer.endswith('B') and i==1 and j==1:d='uncertain'
                    conf='definite' if d in ('positive','negative') else 'unsupported' if d=='unsupported' else 'uncertain'
                    target.append({**site,'reviewer':reviewer,'disposition':d,'confidence':conf,'reason':'synthetic-only'})
            if i==1 and lang=='python':
                ad.append({'siteId':p+':1','adjudicator':'synthetic-adjudicator-C','blind':True,'disposition':'positive','reason':'synthetic-adjudication'})
    return projects,sites,a,b,ad
def main():
    require(len(sys.argv)==1,'synthetic-only-no-input')
    projects,sites,a,b,ad=generate()
    # Explicit seal ordering: plan, independent reviews and reconciled labels
    # are immutable digests before any prediction is generated.
    seals={'plan':digest({'projects':projects,'sites':sites}),'reviewA':digest(a),'reviewB':digest(b)}
    reconciled,log=reconcile(sites,a,b,ad);seals['adjudication']=digest(log);seals['reconciled']=digest(reconciled)
    unique_truth,duplicates=canonical_unique_sources(reconciled)
    require(not duplicates,'unexpected-test-double-duplication')
    predictions=[];availability={}
    for p in projects:
        pid=p['projectId'];i=int(pid[-2:]);available=not (pid.endswith('20') or pid.startswith('fictitious-js') and i==19)
        availability[pid]=available
        if not available:continue
        for x in unique_truth:
            if x['projectId']!=pid:continue
            j=int(x['siteId'].rsplit(':',1)[1]);d=x['disposition']
            # Invented prediction outcomes intentionally exercise misses, unknown,
            # wrong role, known-negative false positive, disagreement and extras.
            if d=='positive':
                if (i+j)%7==0:continue
                state='abstain' if (i+j)%5==0 else 'definite'
            elif d=='negative' and i%6==0:state='definite'
            elif d in ('uncertain','disputed') and i%4==0:state='definite'
            else:continue
            row={**{k:x[k] for k in FIELDS},'projectId':pid,'siteId':x['siteId'],'predictionId':x['siteId']+'/p1','state':state}
            if d=='positive' and i%9==0:row['role']='wrong-role'
            predictions.append(row)
            if d=='positive' and i==3 and j==2:predictions.append({**row,'predictionId':x['siteId']+'/p2'})
    seals['predictions']=digest(predictions)
    require(seals['reviewA']==digest(a) and seals['reviewB']==digest(b) and seals['reconciled']==digest(reconciled),'seal-changed')
    metrics=[]
    for p in projects:
        pid=p['projectId'];m=project_measure(pid,[x for x in unique_truth if x['projectId']==pid],[x for x in predictions if x['projectId']==pid],availability[pid]);m['language']=p['language'];metrics.append(m)
    unresolved=[x for x in log if x['unresolved']]
    # Verify rejection controls independent of the 40 synthetic project metrics.
    control={}
    control['duplicateLabelRejected']=expected_failure(lambda:reconcile(sites,a+[a[0]],b,ad))
    control['missingLabelRejected']=expected_failure(lambda:reconcile(sites,a[:-1],b,ad))
    control['unexpectedLabelRejected']=expected_failure(lambda:reconcile(sites,a+[{**a[0],'siteId':'unplanned'}],b,ad))
    control['staleDigestRejected']=expected_failure(lambda:reconcile(sites,[{**a[0],'sourceDigest':'f'*64}]+a[1:],b,ad))
    control['wrongProjectRejected']=expected_failure(lambda:reconcile(sites,[{**a[0],'projectId':'wrong'}]+a[1:],b,ad))
    control['unblindedAdjudicationRejected']=expected_failure(lambda:reconcile(sites,a,b,[{**ad[0],'blind':False}]))
    control['unexpectedAdjudicationRejected']=expected_failure(lambda:reconcile(sites,a,b,ad+[{'siteId':sites[2]['siteId'],'adjudicator':'synthetic-adjudicator-C','blind':True,'disposition':'negative','reason':'synthetic'}]))
    control['disagreementRetained']=len(log)==2 and len(unresolved)==1 and any(x['disposition']=='disputed' for x in reconciled)
    p0=projects[0]['projectId'];t0=[x for x in unique_truth if x['projectId']==p0];pr0=[x for x in predictions if x['projectId']==p0]
    control['duplicatePredictionRejected']=expected_failure(lambda:project_measure(p0,t0,pr0+[pr0[0]],True))
    control['unavailablePredictionRejected']=expected_failure(lambda:project_measure(p0,t0,pr0,False))
    # Same source, same labels: collapse once; conflicting duplicate is excluded/rejected.
    twin=[{**x,'projectId':'fictitious-duplicate-only','siteId':'dup:'+x['siteId']} for x in t0]
    reduced,dup=canonical_unique_sources(t0+twin)
    control['duplicateSourceDeduplicated']=len(reduced)==len(t0) and len(dup)==1
    control['duplicateSourceConflictRejected']=expected_failure(lambda:canonical_unique_sources(t0+[{**twin[0],'disposition':'negative' if twin[0]['disposition']!='negative' else 'positive'}]+twin[1:]))
    m=pool(metrics);cl=bootstrap(metrics)
    control['bootstrapDeterministic']=cl==bootstrap(metrics)
    control['smallClusterIntervalWithheld']=bootstrap(metrics[:3])['state']=='insufficient-independent-projects'
    control['noUnavailableNegativeCredit']=all(x['trueNegative']==0 and x['eligibleAvailable']==0 for x in metrics if not x['available'])
    control['exactOneToOneCounts']=m['fp']>0 and m['fn']>0 and m['tp']<=m['eligiblePositive']-m['unavailablePositive']
    require(all(control.values()),'synthetic-protocol-control-failure')
    out={'version':1,'mode':'synthetic-test-doubles-only','humanReview':'pending','actualHoldoutAccess':False,'futureAuthorizationRequired':True,'projectSlots':dict(collections.Counter(p['language'] for p in projects)),'reviewerRecords':{'A':len(a),'B':len(b)},'reconciledSites':len(reconciled),'sealOrder':['plan','reviewA','reviewB','adjudication','reconciled','predictions'],'seals':seals,'disagreements':log,'unresolvedDisagreements':len(unresolved),'perProject':metrics,'aggregate':m,'perLanguage':{lang:pool([r for r in metrics if r['language']==lang]) for lang in ('python','javascript-typescript')},'clusteredIntervals':cl,'perLanguageClusteredIntervals':{lang:bootstrap([r for r in metrics if r['language']==lang]) for lang in ('python','javascript-typescript')},'controls':control,'controlCounts':{'pass':len(control),'fail':0},'limits':'No source files, scanners, human labels, repository IDs, real samples or actual holdout connection. Synthetic output validates protocol mechanics only.'}
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
