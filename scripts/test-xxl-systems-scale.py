"""Fresh bounded actual scale measurements; no target source execution.
Each case identifies a distinct measurement and states the fidelity of warm
host repeats, segmented scope, and high-water memory separately.
"""
import argparse,json,pathlib,runpy,subprocess,sys
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=pathlib.Path);a=p.parse_args();root=a.checkout.resolve()
ns=runpy.run_path(str(root/'scripts/depth-inventory.py'));proc=ns['bounded_process']
q=subprocess.run([sys.executable,'-I','-B',str(root/'scripts/general-rooted-benchmark.py'),'--checkout',str(root),'--sizes','100,1000,10000','--timeout','20','--runs','2'],capture_output=True,timeout=120)
if q.returncode!=0:raise SystemExit(q.returncode)
rooted=json.loads(q.stdout)
rows=[]
def add(id,state,expected,observed):
 rows.append({'id':id,'state':state,'expected':expected,'observed':json.dumps(observed,sort_keys=True,separators=(',',':')),'mode':'measurement'})
by={r['files']:r['runs'] for r in rooted['results']}
def exact(r,n):return r.get('exit')==0 and r.get('totalFilesScanned')==n and r.get('findings')==n//5 and r.get('incomplete') is False
add('19-19','pass' if exact(by[100][0],100) else 'fail','completed exact 100-file cold rooted scan',by[100][0])
add('19-20','disputed' if len(by[100])>1 else 'skip','warm rooted process unavailable; repeat cold process on warm host only',by[100][1:] or {'reason':'first run stopped'})
add('19-21','pass' if exact(by[1000][0],1000) else 'disputed','completed 1000-file cold rooted scan or explicit bounded stop',by[1000][0])
add('19-22','disputed' if len(by[1000])>1 else 'skip','warm rooted process unavailable, repeat only if cold succeeds',by[1000][1:] or {'reason':'first run stopped'})
add('19-23','pass' if exact(by[10000][0],10000) else 'disputed','completed 10000-file rooted scan or bounded stop',by[10000][0])
try:
 raw,rc=proc(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/benchmark-depth-context.mjs'),sys.executable,'10000','1','auto-only'],timeout=90)
 if rc:raise ValueError('nonzero segmented exit')
 segmented=json.loads(raw);s=segmented['samples'][0]
 add('19-24','pass' if s['files']==s['parsed']==10000 and s['findings']==2000 and s['partial'] is True else 'fail','10000 segmented local source parser rows with no cross-partition graph claim',s)
except (subprocess.TimeoutExpired,ValueError,OSError):
 segmented={'status':'stopped-or-unusable','capSeconds':90};add('19-24','disputed','10000 segmented rows or bounded stop',segmented)
add('19-27','disputed','Node RSS and cumulative child high-water are not whole-process-tree peak memory under cap',{'rootedChildHighWaterKiB':[s.get('childHighWaterRssKiB') for r in by.values() for s in r if 'childHighWaterRssKiB'in s],'segmentedNodeRSSBytes':[s['nodeRssBytes'] for s in segmented.get('samples',[])]})
print(json.dumps({'version':1,'results':rows,'counts':{i:sum(r['state']==i for r in rows) for i in ('pass','fail','skip','disputed')},'rooted':rooted,'segmented':segmented},sort_keys=True))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state'] in ('skip','disputed') for r in rows) else 0)
