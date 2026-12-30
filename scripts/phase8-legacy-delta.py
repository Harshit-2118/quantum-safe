"""Compare two actual frozen V3 and command captures; no change to score rules."""
import argparse,json,runpy
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser()
for k in ('scanner','reference','outer','base-audit','base-ordinary','base-scale','base-v3','final-audit','final-capture','out'):p.add_argument('--'+k,type=Path,required=True)
a=p.parse_args()
m=runpy.run_path(str(a.scanner/'scripts/test-phase7-real-replay.py'))
r=m['Replay'](a.scanner,a.reference,a.outer)
delta=runpy.run_path(str(a.scanner/'scripts/test-phase7-real-delta.py'))
base_tree=r.kit['base']['tree']
before=delta['audit'](a.base_audit,base_tree)
after=delta['audit'](a.final_audit,r.tree)
out=delta['site_delta'](before,after)+delta['command_delta'](a.base_ordinary,a.final_capture/'ordinary')+delta['command_delta'](a.base_scale,a.final_capture/'scale',True)+delta['raw_native_delta'](a.base_v3,a.final_capture/'v3',r.files)
for n,x in enumerate(out,1):
    x.update(id=f'LEGACY-DELTA-{n:04d}',tree=r.tree,baseTree=base_tree)
assert r.digest()==r.tree
m['write_rows'](r.external(a.out),out)
print(json.dumps({'tree':r.tree,'rows':len(out),'strictLosses':sum(x['counts'].get('lost',0) for x in out if x['kind']=='site-delta-aggregate' and x['lane'][0]=='v3-strict' and x['language']=='all'),'opaqueTransitions':sum(x['kind']=='opaque-site-transition' for x in out)},sort_keys=True))
