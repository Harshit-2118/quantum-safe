#!/usr/bin/env python3
"""Independent standard-library recount of compact Phase6 measurement receipts.
Don't trust producer assertions: check counters, membership, hashes and work
partitions; no product code imports. Pair stats recomputed from sample rows.
"""
import argparse, hashlib, json, pathlib, statistics, sys
P=pathlib.Path
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate field')
  d[k]=v
 return d
def sha(b):return hashlib.sha256(b).hexdigest()
def parse(path):
 data=path.read_bytes();assert len(data)<=12*1024**2
 rows=[json.loads(l,object_pairs_hook=unique) for l in data.splitlines()]
 ids=[x['id'] for x in rows];assert len(ids)==len(set(ids))
 return rows,sha(data)
def valid(r):
 return r is not None and r.get('measurement',{}).get('stop') is None and r['measurement']['exit'] in (0,2) and isinstance(r.get('reduced'),dict) and r.get('inputUnchanged') is True
def same(a,b):
 return valid(a) and valid(b) and a['inputDigest']==b['inputDigest'] and a['measurement']['exit']==b['measurement']['exit'] and a['normalizedSha256']==b['normalizedSha256'] and a['reduced']==b['reduced']
def main():
 p=argparse.ArgumentParser();p.add_argument('--receipt',type=P,action='append',required=True);p.add_argument('--case',action='append');p.add_argument('--output',type=P,required=True);a=p.parse_args()
 rows={};summaries={};hashes=[];special={}
 for f in a.receipt:
  r,fp=parse(f);hashes.append(fp)
  for x in r:
   if 'measurement' in x:
    if x.get('id','').endswith('-launch-count'):
     special[x['id']]=x;continue
    # Later corrected harness receipt supersedes old reducer, keep first separately.
    rows[(x['side'],x['label'],x['kind'],x['group'],x['repetition'],x.get('warmup',False))]=x
   elif 'pairs' in x:summaries[(x['label'],x['group'])]=x
 def pick(label,kind='aggregate',rep=0,side='candidate',group=1,warmup=False):return rows.get((side,label,kind,group,rep,warmup))
 cases={}
 def add(id,expected,fn):cases[id]=(expected,fn)
 def agg(label):
  x=pick(label);assert valid(x);a=x['reduced'];t=a['totals'];L=a['languages'];R=a['resources']
  assert sum(t[k] for k in ('graphAnalyzed','graphPartial','fileOnly','textOnly','skipped','unavailable'))==t['discovered']
  assert t['graphAnalyzed']+t['graphPartial']<=t['graphAdmitted']<=t['read']<=t['admitted']<=t['discovered']
  assert all(t[k]==sum(l[k] for l in L.values()) for k in t)
  assert R['entriesRead']<=4097 and R['retainedFiles']<=1000 and R['retainedBytes']<=16*1024**2 and R['bytesRead']<=16*1024**2
  assert R['workFiles']<=2*R['retainedFiles'] and R['workBytes']<=2*R['retainedBytes'] and a['reportedFindings']<=4096
  return x,a,t,L,R
 def mixed():
  x,a,t,l,r=agg('mixed-partial');assert x['measurement']['exit']==2 and a['incomplete'] and t['graphAnalyzed']==2 and l['javascript']['graphAnalyzed']==l['typescript']['graphAnalyzed']==1 and l['python']['unavailable']==1
  return {'graph':2,'pythonUnavailable':1,'exit':2}
 add('35-19','actual mixed root preserves both valid JS and TS while malformed Python remains unavailable',mixed)
 def mixed_no_claim():
  x,a,t,l,r=agg('mixed-partial');assert a['privacyWithheld'] and t['withheld']==3 and l['python']['parsed']==0 and l['python']['graphAnalyzed']==0
  return {'withheld':3,'pythonParsed':0,'pythonGraph':0}
 add('35-20','mixed partial root withholds all public attribution rather than upgrading invalid Python',mixed_no_claim)
 for id,label in [('36-01','javascript-1000'),('36-03','typescript-1000'),('36-05','python-1000')]:
  def thousand(label=label):
   x,a,t,l,r=agg(label);assert x['measurement']['exit']==0 and t['graphAnalyzed']==t['discovered']==t['parsed']==1000 and not a['incomplete'] and r['workFiles']==1000
   return {'scopeFiles':1000,'graph':1000,'units':r['units'],'elapsedSeconds':x['measurement']['elapsedSeconds'],'peakParentRssKiB':x['measurement']['peakSampledParentRssKiB']}
  def withheld(label=label):
   x,a,t,l,r=agg(label);inv=pick(label,'inventory');assert valid(inv) and inv['measurement']['exit']==0 and inv['reduced']['files']==1000 and a['privacyWithheld'] and t['withheld']==1000 and inv['reduced']['bound']==0 and inv['reduced']['withheld']>0
   return {'withheldFiles':1000,'publicBound':0,'publicMetadataLocations':inv['reduced']['withheld']}
  add(id,'actual 1000-file graph route completes without widening budgets',thousand)
  add(id[:3]+f'{int(id[3:])+1:02}','actual 1000-file ordinary report withholds public source attribution',withheld)
 def refuse():
  x,a,t,l,r=agg('entry-refusal');assert x['inputFiles']==5000 and x['measurement']['exit']==2 and a['incomplete'] and not a['discoveryComplete'] and r['entriesRead']==4097 and r['filesRead']==r['bytesRead']==t['graphAnalyzed']==0
  return {'attemptedEntries':5000,'chargedSentinel':4097,'filesRead':0,'graph':0}
 add('36-07','5000 flat entries refused before source reads; no 5000 scan claim',refuse)
 def refuse_inventory():
  inv=pick('entry-refusal','inventory');assert valid(inv) and inv['measurement']['exit']==2 and inv['reduced']['files']==0 and inv['reduced']['findings']==0 and inv['reduced']['bound']==0
  return {'scanned':0,'findings':0,'exit':2}
 add('36-08','5000-entry refusal ordinary report emits no source findings or graph claim',refuse_inventory)
 def long_line():
  x,a,t,l,r=agg('long-line');assert x['measurement']['exit']==2 and a['incomplete'] and t['textOnly']==1 and t['graphAnalyzed']==0 and a['reasons']['line-limit']>0
  return {'textOnly':1,'graph':0,'lineLimit':a['reasons']['line-limit']}
 add('36-19','long source line refuses graph route with explicit text-only terminal',long_line)
 def heavy():
  x,a,t,l,r=agg('heavy-file');assert x['inputBytes']>1024**2 and a['incomplete'] and r['retainedFiles']==0 and r['filesRead']==1 and t['textOnly']==1
  return {'inputBytes':x['inputBytes'],'read':1,'retained':0,'textOnly':1}
 add('36-20','over per-file byte budget yields no retained source graph bytes',heavy)
 def det(key,rep=0):return pick('det-'+key,'inventory',rep)
 def compare_det(k1,r1,k2,r2,positive=True):
  x,y=det(k1,r1),det(k2,r2);assert same(x,y);assert x['reduced']['bound']==(1 if positive else 0)
  return {'normalizedExact':True,'bound':x['reduced']['bound'],'inputSame':True}
 add('39-01','reverse creation in same root preserves nonvolatile exact report',lambda:compare_det('forward',0,'forward',3))
 def rev_control():
  x,y=det('forward',3),det('wrong',0);assert valid(x) and valid(y) and x['inputDigest']!=y['inputDigest'] and x['reduced']['bound']==1 and y['reduced']['bound']==0 and x['normalizedSha256']!=y['normalizedSha256'];return {'changedProviderDifferent':True,'wrongBound':0}
 add('39-02','opposite provider changes source digest and negative stays unbound, not false deterministic equality',rev_control)
 def relocated():
  x,y=det('forward'),det('relocated');assert valid(x) and valid(y) and x['inputDigest']==y['inputDigest'] and x['reduced']==y['reduced'] and x['reduced']['bound']==1
  assert x.get('projectIdentityDigest') and y.get('projectIdentityDigest') and x['projectIdentityDigest']!=y['projectIdentityDigest']
  assert x['normalizedSha256']!=y['normalizedSha256'] and x['relocationComparableSha256']==y['relocationComparableSha256'] and x['relocationComparableSha256']
  return {'sameSemanticReportExceptProjectIdentity':True,'rootIdentityDifferent':True,'exactPublicBound':1}
 add('39-05','same input in relocated root preserves all nonvolatile report fields except intentionally root-bound projectIdentity',relocated)
 def relocate_negative():
  x,y=det('relocated'),det('wrong');assert valid(x) and valid(y) and x['reduced']['files']==y['reduced']['files']==2 and x['reduced']['bound']==1 and y['reduced']['bound']==0
  return {'samePathCount':2,'wrongBound':0}
 add('39-06','relocated same basenames with opposite provider never acquire positive evidence',relocate_negative)
 add('39-17','parallel positive root equals prior independent sequential result',lambda:compare_det('forward',0,'forward',2))
 add('39-18','parallel wrong-provider root equals sequential negative result',lambda:compare_det('wrong',0,'wrong',2,False))
 add('39-19','fresh clean process repeat reproduces exact nonvolatile result',lambda:compare_det('forward',0,'forward',1))
 def repeat_negative():
  x,y=det('forward',1),det('wrong',2);assert valid(x) and valid(y) and x['inputDigest']!=y['inputDigest'] and x['reduced']['crossBound']==1 and y['reduced']['crossBound']==0
  return {'repeatedPositiveCross':1,'independentWrongCross':0}
 add('39-20','fresh process wrong-provider root does not reuse repeated prior cross-link',repeat_negative)
 labels={'38-01':'cold-launch','38-05':'small-js','38-07':'small-ts','38-09':'medium-mixed','38-11':'near-cap','38-13':'large-disconnected','38-15':'ts-heavy'}
 def check_perf(label,require_delta=True):
  # Pair independently from rows. Report actual medians for *all* matched
  # pairs (not select fastest sample/group), require equal work. For threshold
  # crossing, preserve group one then compare separately.
  groups=[]
  kind='help' if label=='cold-launch' else 'aggregate'
  for group in (1,2):
   if (label,group) not in summaries:continue
   rr=[]
   for rep in range(5):
    x=pick(label,kind,rep,'baseline',group);y=pick(label,kind,rep,'candidate',group)
    assert same(x,y),f'inequivalent pair {label}/{group}/{rep}'
    assert x['measurement']['exit']==0
    rr.append((x,y))
   before=statistics.median(x['measurement']['elapsedSeconds'] for x,y in rr);after=statistics.median(y['measurement']['elapsedSeconds'] for x,y in rr);delta=after/before-1
   s=summaries[label,group];assert s['equivalentPairs']==5 and s['pairs']==5 and abs(s['relativeElapsedMedian']-delta)<1e-12
   rss_a=statistics.median(x['measurement']['peakSampledParentRssKiB'] for x,y in rr)
   rss_b=statistics.median(y['measurement']['peakSampledParentRssKiB'] for x,y in rr)
   rss_delta=rss_b/rss_a-1
   assert abs(s['relativeParentRssMedian']-rss_delta)<1e-12
   if group==1 and (abs(delta)>0.1 or abs(rss_delta)>0.1):assert (label,2) in summaries
   groups.append({'group':group,'pairs':5,'baselineMedianSeconds':before,'candidateMedianSeconds':after,'delta':delta,'relativeParentRssDelta':rss_delta,'completedWork':rr[0][0]['inputFiles']})
  assert groups
  for side in ('baseline','candidate'):assert valid(pick(label,kind,-1,side,warmup=True))
  if require_delta:assert not (len(groups)>1 and all(g['delta']>0.1 for g in groups)), 'repeated >10% latency regression'
  return groups
 for id,label in labels.items():
  add(id,'five alternate equal-work native process pairs; preserve second group after threshold crossing',lambda label=label:check_perf(label))
 def cold_compare():
  a=check_perf('cold-launch',False);b=check_perf('small-js',False)
  assert all(x['completedWork']==0 for x in a) and all(x['completedWork']==1 for x in b)
  return {'startupHelpOnly':a,'smallNativeParser':b,'notAttributedAsPureParserCost':True}
 add('38-02','cold startup without parsing measured distinctly from actual small JS parser scan',cold_compare)
 # Distinct counter/cost checks, never infer sites from aggregate.
 def work_assert(label,fn):
  r=pick(label,'aggregate');assert valid(r) and fn(r['reduced']);return {'totals':r['reduced']['totals'],'resources':r['reduced']['resources']}
 add('38-06','small JS equal-work completion matches one parsed graph member',lambda:work_assert('small-js',lambda a:a['totals']['graphAnalyzed']==1 and a['resources']['workFiles']==1))
 add('38-08','typed small TS equal-work completion matches one parsed graph member',lambda:work_assert('small-ts',lambda a:a['languages']['typescript']['graphAnalyzed']==1 and a['totals']['discovered']==1))
 add('38-10','medium mixed equal-work partitions all three languages',lambda:work_assert('medium-mixed',lambda a:all(a['languages'][k]['graphAnalyzed']==24 for k in ('python','javascript','typescript'))))
 add('38-12','near-cap graph does not spill or repeat dependency work',lambda:work_assert('near-cap',lambda a:a['totals']['graphAnalyzed']==64 and a['resources']['workFiles']==64 and not a['privacyWithheld']))
 add('38-14','large disconnected graph preserves aggregate confidentiality',lambda:work_assert('large-disconnected',lambda a:a['totals']['graphAnalyzed']==250 and a['totals']['withheld']==250 and a['privacyWithheld']))
 add('38-16','TSX-heavy source route accounts for actual parser-completed files',lambda:work_assert('ts-heavy',lambda a:a['languages']['typescript']['graphAnalyzed']==63 and a['resources']['workFiles']==63))
 def rss_values():
  perf=[v for k,v in rows.items() if k[1] in labels.values() and not k[-1] and k[0]=='candidate'];assert perf
  assert all(valid(x) and x['measurement']['rssSamples']>0 and x['measurement']['peakSampledParentRssKiB'] and x['measurement']['kernelWait4MaxRssKiB'] for x in perf)
  return {'samples':sum(x['measurement']['rssSamples'] for x in perf),'maximumSampledParentKiB':max(x['measurement']['peakSampledParentRssKiB'] for x in perf),'maximumKernelKiB':max(x['measurement']['kernelWait4MaxRssKiB'] for x in perf)}
 add('38-17','actual sampled parent and Linux wait4 high-water receipts recorded separately',rss_values)
 def rss_limit():
  x=rss_values();assert x['maximumSampledParentKiB']<768*1024
  vals={k:check_perf(k,False) for k in set(labels.values())}
  assert all(not(len(gs)>1 and all(g['relativeParentRssDelta']>0.1 for g in gs)) for gs in vals.values()),'repeated >10% sampled parent RSS increase'
  return x
 add('38-18','all sampled parent working sets below declared harness ceiling; not instantaneous bound',rss_limit)
 def launches():
  r=special.get('candidate-launch-count')
  assert valid(r) and r['notTimingComparable'] and r['actualPythonInterpreterLaunches']>0
  return {'actualPythonInterpreterLaunches':r['actualPythonInterpreterLaunches'],'timingComparable':False,'graph':r['reduced']['totals']['graphAnalyzed']}
 add('38-20','separate forwarded actual Python worker launch instrumentation, not timing comparison',launches)
 def all_perf():
  vals={k:check_perf(k,False) for k in set(labels.values())};return {'workloads':len(vals),'pairs':sum(g['pairs'] for v in vals.values() for g in v)}
 add('38-21','all representative paired medians independently recounted',all_perf)
 def repeated():
  vals={k:check_perf(k,True) for k in set(labels.values())};return {'workloads':len(vals),'noRepeatedLatencyIncreaseAbove10Percent':True}
 add('38-22','after required repeated groups, no unexplained repeated >10% elapsed regression',repeated)
 def deterministic():
  labels2=['small-js','small-ts','medium-mixed','near-cap','large-disconnected','ts-heavy']
  for label in labels2:
   a=pick(label)['reduced'];assert a['resources']['workFiles']==a['totals']['graphAdmitted']
  return {'workloads':len(labels2),'workFilesMatchGraphAdmitted':True}
 add('38-23','deterministic work accounting on all representative graph datasets',deterministic)
 def pair_work():
  a=all_perf();assert a['pairs']>=35
  # Pair equivalence includes full canonical report, exact input digest and exit.
  return {'matchingPairs':a['pairs'],'allCanonicalReportsEqual':True}
 add('38-24','all paired comparisons bind exact same generated source digest, exit and report work',pair_work)
 selected=a.case or list(cases);assert len(set(selected))==len(selected) and set(selected)<=set(cases)
 failed=0
 with a.output.open('x') as h:
  for id in selected:
   expected,fn=cases[id]
   try:observed=fn();state='pass'
   except (AssertionError,ValueError,TypeError,KeyError,AttributeError) as e:observed={'error':type(e).__name__,'reason':str(e)[:100]};state='fail';failed+=1
   h.write(json.dumps({'id':id,'expected':expected,'observed':observed,'receiptSha256s':hashes,'state':state},separators=(',',':'),sort_keys=True)+'\n')
 return int(bool(failed))
if __name__=='__main__':sys.exit(main())
