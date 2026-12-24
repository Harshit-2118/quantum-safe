"""Map actual reviewer proof and optional selected native replay to task IDs."""
import argparse,json,pathlib,re,sys
p=argparse.ArgumentParser();p.add_argument('--proof',required=True,type=pathlib.Path);p.add_argument('--expected-tree',required=True);p.add_argument('--selected-replay',type=pathlib.Path);p.add_argument('--rehearsal',action='store_true');a=p.parse_args();x=json.load(open(a.proof));rows=[]
def add(id,ok,expected,observed,reason=None):
 rows.append({'id':id,'state':'disputed' if a.rehearsal or reason else 'pass' if ok else 'fail','expected':expected,'observed':json.dumps(observed,sort_keys=True,separators=(',',':')),'mode':'review',**({'reason':reason or 'synthetic rehearsal only; not real handoff proof'} if reason or a.rehearsal else {})})
same=x['finalDigest']==a.expected_tree and re.fullmatch('[a-f0-9]{64}',a.expected_tree) is not None
add('42-19',same and x['reconstructedExact'] and x['commands']['review']['exit']==0,'original trusted xxl review clean reconstruction exact final tree',{'candidateCount':x['candidateCount'],'tree':x['finalDigest'],'reviewExit':x['commands']['review']['exit']})
add('42-20',same and x['fileDiffExact'] and x['changedCount']>0,'all original manifest changed path before/after bytes independently checked',{'changedCount':x['changedCount'],'fileDiffExact':x['fileDiffExact'],'archiveSha256':x['archiveSha256']})
add('42-21',same and x['originalCount']==677 and x['commands']['tree']['exit']==0 and x['reconstructedExact'],'all exact scoped base and final file path/hash sets, original xxl tree agrees',{'originalCount':x['originalCount'],'candidateCount':x['candidateCount'],'baseDigest':x['baseDigest'],'finalDigest':x['finalDigest']})
if a.selected_replay:
 r=json.load(open(a.selected_replay));ok=r['tree']==a.expected_tree and r['cleanRootVerified'] is True and r['tests'] and all(v['exit']==0 and v['checks']>0 for v in r['tests'])
 add('42-22',ok,'selected risk tests actually rerun on exact clean reconstructed candidate',{'tree':r['tree'],'tests':r['tests']})
else:add('42-22',False,'selected risk tests actually rerun on exact clean reconstructed candidate',{'status':'not run'},'independent native clean replay pending')
add('42-23',x['reverseExact'] and x['originalRebuildExact'] and x['originalCount']==677 and x['commands']['reverseTree']['exit']==0 and x['commands']['init']['exit']==0,'reverse exact to supplied original base plus independent baseline rebuild',{'baseDigest':x['baseDigest'],'originalCount':x['originalCount'],'reverseExact':x['reverseExact'],'originalRebuildExact':x['originalRebuildExact']})
t=x.get('tamper',{});add('42-24',t.get('counts')=={'pass':13,'fail':0},'13 individually mutated archive controls rejected by actual original intake',t.get('counts'),None if t else 'tamper tests pending')
print(json.dumps({'version':1,'results':rows,'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail','disputed','skip')}},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state'] in ('disputed','skip') for r in rows) else 0)
