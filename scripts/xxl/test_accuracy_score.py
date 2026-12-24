import pathlib,sys,json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from accuracy_score import score,confusion,aggregate,macro,cluster_readiness,compare_sealed
records=[]
def truth(id,expected,fn):
 try:o=fn();state='pass' if o==expected else 'fail'
 except ValueError as e:o=str(e);state='pass' if o==expected else 'fail'
 except Exception as e:o=type(e).__name__;state='fail'
 records.append({'id':id,'state':state,'expected':str(expected),'observed':str(o)})
def e(id='e',**kw):return dict({'id':id,'case':'c','unit':1,'project':'p','language':'python','line':1,'column':1,'endLine':1,'endColumn':8,'provider':'hashlib','family':'SHA-256','role':'digest','evidence':'bound-static','context':'library','state':'eligible','available':True},**kw)
def p(id='p',**kw):return dict(e(id,state='definite-static'),**kw)
def counts(x):return tuple(x[k] for k in ('tp','fp','fn'))
truth('03-01',(2,0,0),lambda:counts(score([e('a'),e('b',line=2,endLine=2)],[p('x',line=2,endLine=2),p('y')])))
truth('03-02',(2,0,0),lambda:counts(score([e('a'),e('b',column=9,endColumn=17)],[p('x',column=9,endColumn=17),p('y')])))
truth('03-03',(1,1,0),lambda:counts(score([e()],[p('x'),p('y')])))
truth('03-04','duplicate-label-core',lambda:score([e('a'),e('b')],[p()]))
truth('03-05',(0,1,1),lambda:counts(score([e()],[p(role='verification')])))
truth('03-06',(0,1,1),lambda:counts(score([e()],[p(provider='local')])) )
truth('03-07',(0,1,1),lambda:counts(score([e()],[p(endColumn=5)])))
truth('03-08',(0,0,1),lambda:counts(score([e()],[p(state='unknown',family='unknown')])))
truth('03-09',(1,0,0),lambda:counts(score([e()],[p(unit=2)],aliases={('c',2):('c',1)})))
truth('03-10',None,lambda:confusion(0,0,1)['precision'])
truth('03-11',None,lambda:confusion(0,1,0)['recall'])
truth('03-12',(0,1,0),lambda:counts(score([e(state='negative')],[p()])))
truth('03-13',(3,2,1),lambda:counts(aggregate([confusion(2,0,1),confusion(1,2,0)])))
truth('03-14',.5,lambda:macro([confusion(10,0,0),confusion(0,0,1)])['recall'])
truth('03-15',(1,.5),lambda:(lambda x:(x['conditionalParsedRecall'],x['recall']))(score([e('a'),e('b',unit=2,available=False)],[p()])))
truth('03-16',{'wrong':1},lambda:score([e()],[p(context='test')])['context'])
truth('03-17',False,lambda:cluster_readiness(50,False)['validPopulationInterval'])
truth('03-18','too few independent clusters',lambda:cluster_readiness(2,True)['warning'])
truth('03-19',True,lambda:compare_sealed({'phase':'first','labelsSha256':'s','scores':{}},{'phase':'post','labelsSha256':'s','scores':{}},'s')['postExposure'])
truth('03-20','labels-revision-conflict',lambda:compare_sealed({'phase':'first','labelsSha256':'s','scores':{}},{'phase':'post','labelsSha256':'t','scores':{}},'s'))
truth('03-21',['e'],lambda:score([e()],[])['missed'])
truth('03-22',(0,0,1),lambda:counts(score([e(available=False)],[])))
truth('03-23',['p'],lambda:score([e()],[p(recommendation='replace')])['unsupportedAdvice'])
truth('03-24',['p'],lambda:score([e(state='unknown')],[p()])['falseCertainty'])
truth('03-25',None,lambda:score([],[])['f1'])
truth('03-26',(2,3),lambda:(lambda x:(x['tp']+x['fn'],x['tp']+x['fp']))(score([e('a'),e('b',unit=2)],[p('x'),p('y'),p('z',unit=2)])))
truth('03-27',{'expected':'e','prediction':'p'},lambda:score([e()],[p()])['matches'][0])
result={'version':1,'results':records,'summary':{'pass':sum(r['state']=='pass' for r in records),'fail':sum(r['state']=='fail' for r in records)}}
print(json.dumps(result,sort_keys=True));raise SystemExit(bool(result['summary']['fail']))
