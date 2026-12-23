"""Adversarial tests for actual workflow receipt consumer; synthetic receipts never credited."""
import copy,json,runpy
from pathlib import Path
L=runpy.run_path(str(Path(__file__).with_name('explain-ledger.py')))
P=L['plan']();C='0'*64;R='1'*32;N='v24.24.0'
def make():
 def E(name,x,code):return L['envelope'](name,dict(runtime=N,**x),code,C,R,N)
 orig=[dict(id=p['id'],lane=p['lane'],status='skip' if p['id'] in L['SUP'] or p['lane'] in ('browser','installed-cli') else 'pass') for p in P]
 def phase(q):
  s=dict(before=1,after=1,mode='aggregate',restricted=q=='restricted',beforeIncomplete=False,afterIncomplete=False,changedFamilies=0,limitedFamilies=9)
  return dict(phase=q,exit=0,summary=s,projectionVerified=True,projection=dict(unequalRows=0,unequalSettings=0,pairedTransitionRows=0,comparableFamilies=0),bytes=[dict(name=n,bytes=1,sha256='a'*64) for n in ('README.md','comparison.json','review.html')])
 mini=[dict(project=p['id'][12:],status='pass',reports=[phase(q) for q in ('forward','reverse','restricted')]) for p in P if p['lane']=='installed-cli']
 br=[dict(id=i,status='pass') for i in list(L['BROWSER'].values())+['generated-restricted']]
 return {'original':E('original',dict(planSha256=L['PLAN_SHA'],results=orig,counts={s:sum(v['status']==s for v in orig) for s in ('pass','fail','skip')}),0),'supplement':E('supplement',dict(results=[dict(id=i,status='pass') for i in L['SUP']]),0),'installed':E('installed',dict(fidelity='installed workflow',results=mini,projectCounts=dict(pass_=18,fail=0,skip=0),reports=54),0),'browser':E('browser',dict(browser='159.0',results=br,zoomMetrics=[dict(width=1260,outer=1280,dpr=1,scale=1,scroll=1260),dict(width=630,outer=1280,dpr=2,scale=1,scroll=630)]),0)}
def valid():
 x=make();x['installed']['receipt']['projectCounts']={'pass':18,'fail':0,'skip':0};return x
def check(x):return L['combine'](x,C,R,N)
base=valid();assert check(base)['counts']=={'pass':101};results=['valid-mapped-101']
def neg(id,edit):
 x=copy.deepcopy(base);edit(x)
 try:check(x)
 except (ValueError,KeyError,TypeError,IndexError):results.append(id);return
 raise AssertionError(id)
neg('wrong-plan',lambda x:x['original'].update(planSha256='4'*64))
neg('stale-candidate',lambda x:x['installed'].update(candidate='2'*64))
neg('wrong-runtime',lambda x:x['browser']['receipt'].update(runtime='v00.0.0'))
neg('wrong-run',lambda x:x['supplement'].update(run='1'))
neg('wrong-command',lambda x:x['browser'].update(command='original'))
neg('duplicate-original',lambda x:x['original']['receipt']['results'].__setitem__(0,x['original']['receipt']['results'][1]))
neg('missing-required',lambda x:x['original']['receipt']['results'].pop())
neg('bad-original-counts',lambda x:x['original']['receipt']['counts'].update(pass_=100))
neg('alt-credited-as-installed',lambda x:x['installed']['receipt'].update(fidelity='alternate'))
neg('swapped-project',lambda x:x['installed']['receipt']['results'][0].update(project='POL-M01'))
neg('duplicate-phase',lambda x:x['installed']['receipt']['results'][0]['reports'][0].update(phase='reverse'))
neg('missing-phase',lambda x:x['installed']['receipt']['results'][0]['reports'].pop())
neg('fake-report-count',lambda x:x['installed']['receipt'].update(reports=55))
neg('false-restricted',lambda x:x['installed']['receipt']['results'][0]['reports'][2]['summary'].update(restricted=False))
neg('contradictory-exit',lambda x:x['installed']['receipt']['results'][0]['reports'][0].update(exit=2))
neg('fake-count-total',lambda x:x['installed']['receipt']['results'][0]['reports'][1]['summary'].update(before=3))
neg('unverified-projection',lambda x:x['installed']['receipt']['results'][0]['reports'][0].update(projectionVerified=False))
neg('impossible-projection',lambda x:x['installed']['receipt']['results'][0]['reports'][2]['projection'].update(unequalRows=1))
neg('empty-browser',lambda x:x['browser']['receipt'].update(results=[]))
neg('browser-restricted-substitute',lambda x:x['browser']['receipt']['results'].__setitem__(0,x['browser']['receipt']['results'][-1]))
neg('browser-false-zoom',lambda x:x['browser']['receipt']['zoomMetrics'][1].update(dpr=1))
neg('browser-cropped',lambda x:x['browser']['receipt']['zoomMetrics'][1].update(scroll=631))
neg('pass-with-failed-browser',lambda x:x['browser']['receipt']['results'][0].update(status='fail'))
neg('duplicate-supplement',lambda x:x['supplement']['receipt']['results'].__setitem__(0,x['supplement']['receipt']['results'][1]))
neg('empty-success',lambda x:x['installed'].update(receipt={}))
neg('false-hash',lambda x:x['installed']['receipt']['results'][0]['reports'][0]['bytes'][0].update(sha256='bad'))
def valid_skip():
 x=valid();b=x['browser'];b['exit']=2;b['receipt']['browser']=None;b['receipt']['results']=[dict(id=i,status='skip',reason='missing') for i in list(L['BROWSER'].values())+['generated-restricted']]
 y=check(x);assert y['counts']=={'pass':93,'skip':8};results.append('genuine-unavailable-not-pass')
valid_skip()
print(json.dumps({'checks':len(results),'passed':results,'fidelity':'synthetic consumer negative controls; no installed credit'}))
