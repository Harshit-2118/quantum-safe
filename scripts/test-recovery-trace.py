"""Independent count solver controls. Inert handcrafted score records."""
import importlib.util,json,pathlib
spec=importlib.util.spec_from_file_location('trace',pathlib.Path(__file__).with_name('recovery-trace.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def r(start=0,end=5,**kwargs):
    return {'file':'R01','operation':'digest','provider':'hashlib','family':'SHA-256','evidenceTier':'bound-static','start':start,'end':end,'anchorStart':start+1,'anchorEnd':start+2,'inclusion':'eligible',**kwargs}
def check(id,labels,preds,want):
    actual=m.cardinality(labels,preds)
    assert actual==dict(zip(('tp','fp','fn'),want)),(id,actual,want)
    print(json.dumps({'id':id,'status':'pass','counts':actual}))
check('one-use',[r(),r()],[r()],(1,0,1))
check('tight-span-plus-point',[r(end=5),r(end=6)],[r(end=5),r(end=0,locationKind='point')],(2,0,0))
check('tier-separate',[r()],[r(evidenceTier='source-only')],(0,1,1))
check('root-separate',[r()],[r(file='R02')],(0,1,1))
check('point-not-selector',[r()],[r(start=1,end=1,locationKind='point')],(0,1,1))
check('noneligible-excluded',[r(inclusion='excluded')],[r(inclusion='excluded')],(0,0,0))
check('unknown-no-match',[r(family='unknown')],[r(family='unknown')],(0,1,1))
check('multiple-same-start',[r(end=5),r(end=6)],[r(end=5),r(end=5)],(1,1,1))
