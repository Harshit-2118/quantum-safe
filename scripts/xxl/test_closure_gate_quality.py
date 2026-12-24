"""Exact roster, linked receipt and interrupted verification regressions."""
import argparse,collections,copy,json,pathlib,runpy,sys,tempfile
P=pathlib.Path
a=argparse.ArgumentParser();a.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);args=a.parse_args();r=args.root
M=runpy.run_path(str(r/'scripts/xxl-accuracy-integration.py'))
C=runpy.run_path(str(r/'scripts/coverage-identity.py'))
rows=[]
def row(id,want,f):
 try:actual=f()
 except (ValueError,TypeError,KeyError,OSError,AttributeError):actual='rejected'
 rows.append({'id':id,'expected':want,'observed':actual,'state':'pass' if actual==want else 'fail'})
def merge(**x):return {'eligible':['a','b','c'],'matched':['a','b']}|x
def reg(a,b):return M['exact_regression'](a,b)['preserved']
row('71-01',True,lambda:reg(merge(),merge(matched=['a','b','c'])))
row('71-02',False,lambda:reg(merge(),merge(eligible=['a','b','d'])))
# Missing formerly correct result even when another becomes correct.
row('71-03',False,lambda:reg(merge(),merge(matched=['a','c'])))
def ctx(rows):
 return M['context_partition']({'eligibleSourceContextLabels':len(rows),'counts':dict(collections.Counter(x['state'] for x in rows)),'rows':rows,'fullPurposeAccuracy':None})
z={'sourceLabelId':'test-a','expected':'test-body','actual':'test-body','state':'match'}
q={'sourceLabelId':'test-b','expected':'expected-error-test','actual':'unknown','state':'unknown'}
row('71-04',True,lambda:reg(ctx([z,q]),ctx([z,q|{'actual':'expected-error-test','state':'match'}])))
row('71-05','rejected',lambda:ctx([z|{'actual':'unknown'}]))
row('71-06',False,lambda:reg(ctx([z,q]),ctx([z|{'actual':'unknown','state':'unknown'},q|{'actual':'expected-error-test','state':'match'}])))
# Real admitted scope check, including exact seven restored docs.
restored=['EXPLAIN_CLI.md','EXPLAIN_VIEWER.md','EXPLAIN_XL.md','EXPLANATION_CONTRACT.md','REVIEW_DESK.md','REVIEW_EXPLAIN_TOOL.md','REVIEW_PAIR.md']
def actual_scope():
 x=C['scoped_tree'](r)
 return len(x['files'])>=416 and all('docs/'+v in x['files'] for v in restored)
row('71-07',True,actual_scope)
with tempfile.TemporaryDirectory(prefix='qs-gate-control-') as td:
 p=P(td);f=p/'scripts/fixtures';f.mkdir(parents=True);scope=f/'coverage-execution-scope.txt';scope.write_text('a.md\nscripts/fixtures/coverage-execution-scope.txt\n')
 target=p/'a.md';target.write_text('source')
 original=C['scoped_tree'](p)['contentSha256'];target.unlink()
 row('71-08','rejected',lambda:C['scoped_tree'](p))
 target.write_text('source')
 row('71-09',True,lambda:C['scoped_tree'](p)['contentSha256']==original)
def gate(id,state='pass',exit=0,**x):return {'id':id,'state':state,'exit':exit}|x
def doc(*x):return {'results':list(x)}
parent=gate('parent');child=gate('child',sharedExecution='parent')
def valid(d):return bool(M['gate_rows'](d))
row('71-10',True,lambda:valid(doc(parent,child)))
row('71-11','rejected',lambda:valid(doc(parent,child|{'state':'skipped','exit':2})))
row('71-12','rejected',lambda:valid(doc(child)))
digest='a'*64;changed='b'*64
row('71-13',True,lambda:valid(doc(parent|{'candidate':digest},child|{'candidate':digest})))
row('71-14','rejected',lambda:valid(doc(parent|{'candidate':changed},child|{'candidate':digest})))
row('71-15',True,lambda:valid(doc(parent|{'candidate':changed},child|{'candidate':changed})))
def strict(d,code,ids):
 return M['gate_disposition'](d,code,ids)
runtime=gate('runtime','skipped',None,reason='native runtime unavailable')
row('71-16',False,lambda:strict(doc(parent,runtime),2,['parent','runtime'])['allGreen'])
row('71-17','rejected',lambda:strict(doc(parent,runtime),0,['parent','runtime']))
row('71-18',True,lambda:strict(doc(parent,gate('runtime')),0,['parent','runtime'])['allGreen'])
historic=gate('historical','historical-disagreement',1)
row('71-19',False,lambda:strict(doc(parent,historic),0,['parent','historical'])['allGreen'])
row('71-20','rejected',lambda:valid(doc(historic,historic|{'state':'pass','exit':0})))
row('71-21',True,lambda:strict(doc(parent,historic,runtime),2,['parent','historical','runtime'])['counts']=={'pass':1,'historical-disagreement':1,'skipped':1})
row('71-22','rejected',lambda:valid(doc(gate('child','pass',1))))
row('71-23','rejected',lambda:strict(doc(gate('child','fail',1)),0,['child']))
row('71-24',1,lambda:strict(doc(parent|{'state':'fail','exit':1},child),1,['parent','child'])['strictExit'])
row('71-25','rejected',lambda:strict(doc(parent),0,['parent','child']))
row('71-26','rejected',lambda:strict(doc(parent,child,child),0,['parent','child']))
row('71-27',True,lambda:strict(doc(parent,child),0,['parent','child'])['allGreen'])
counts=dict(collections.Counter(v['state'] for v in rows));print(json.dumps({'rows':rows,'counts':counts},sort_keys=True));sys.exit(1 if counts.get('fail') else 0)
