"""Native audit contract controls; synthetic assertion receipts, no fabricated gate passes."""
from pathlib import Path
import argparse,hashlib,json,runpy,sys
P=Path
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);a=p.parse_args();root=a.checkout.resolve()
module=root/'scripts/xxl-systems-receipts.py'
ns=runpy.run_path(str(module)) if module.is_file() else {}
validate=ns.get('validate_attempt');sequence=ns.get('validate_attempts')
rows=[]
tree=hashlib.sha256(b'synthetic-tree').hexdigest();suite=hashlib.sha256(b'synthetic-suite').hexdigest()
def rec(states,exit=0,stage='integration',tree1=tree):
 return {'version':1,'stage':stage,'tree':tree1,'suiteSha256':suite,'exit':exit,'tests':states,'counts':{s:sum(v==s for v in states.values()) for s in ['pass','fail','skip']}}
def call(doc,ids,**kw):
 return validate(json.dumps(doc).encode() if doc is not None else None,ids,tree,suite,'integration',**kw)
def reject(f):
 try:f();return False
 except (ValueError,TypeError,KeyError):return True
def row(i,expected,run):
 try:actual=run() if validate is not None else False
 except Exception:actual=False
 rows.append({'id':i,'state':'pass' if actual else 'fail','expected':expected,'observed':'control passed' if actual else 'validation contract absent or assertion failed','mode':'synthetic'})
row('20-20','valid skip exit2 distinct from failed assertion exit1',lambda:call(rec({'A':'pass','B':'skip'},2),['A','B'])['state']=='skip' and call(rec({'A':'fail'},1),['A'])['state']=='fail')
row('20-22','missing receipt never promotes zero exit to successful proof',lambda:reject(lambda:call(None,['A'])))
row('20-23','empty assertion roster never accepted as passing',lambda:reject(lambda:call(rec({},0),[])))
row('20-24','contradictory summary or exit code rejected',lambda:reject(lambda:call({**rec({'A':'fail'},0),'counts':{'pass':1,'fail':0,'skip':0}},['A'])) and reject(lambda:call(rec({'A':'fail'},0),['A'])))
row('20-25','retry evidence retains exact initial failed attempt and final pass',lambda:sequence([json.dumps(rec({'A':'fail'},1)).encode(),json.dumps(rec({'A':'pass'},0)).encode()],['A'],tree,suite,'integration')['states']==['fail','pass'])
row('20-26','stage/tree/suite provenance mismatch rejected; exact stage accepted',lambda:call(rec({'A':'pass'}),['A'])['state']=='pass' and reject(lambda:call(rec({'A':'pass'},stage='preseal'),['A'])) and reject(lambda:call(rec({'A':'pass'},tree1='0'*64),['A'])))
print(json.dumps({'version':1,'results':rows,'counts':{s:sum(r['state']==s for r in rows) for s in ('pass','fail','skip')}},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)
