"""Independent actual approved V2/strict audit; no fresh private answers.
Do not conflate exposed V2 with unavailable historical V3 or human review.
"""
import argparse,collections,json,pathlib,runpy,sys
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--reference',type=P,required=True);p.add_argument('--before',type=P,required=True);p.add_argument('--after',type=P,required=True);p.add_argument('--strict-before',type=P,required=True);p.add_argument('--strict-after',type=P,required=True);p.add_argument('--strict-before-exit',type=int,required=True);p.add_argument('--strict-after-exit',type=int,required=True);p.add_argument('--depth-after',type=P,required=True);p.add_argument('--expectation-events',type=P,action='append',default=[]);a=p.parse_args()
A=runpy.run_path(str(P(__file__).resolve().parents[1]/'xxl-accuracy-integration.py'))
read=A['read'];ref=a.reference;idx,labs,rub=[read(ref/n) for n in ('source-index.json','labels.json','rubric.json')]
b,f=[A['development_audit'](read(d/'metrics-v2.json'),read(d/'native.json'),idx,labs,rub) for d in (a.before,a.after)]
strict_b,strict_f=read(a.strict_before),read(a.strict_after);gb=A['gate_rows'](strict_b);gf=A['gate_rows'](strict_f)
sig_b=A['gate_disposition'](strict_b,a.strict_before_exit,list(gb));sig_f=A['gate_disposition'](strict_f,a.strict_after_exit,list(gf))
depth=read(a.depth_after);depth_counts=depth['counts'];rows=[]
def row(id,state,expected,observed,reason=None):
 rows.append({'id':id,'state':state,'expected':expected,'observed':observed,**({'reason':reason} if reason else {})})
j=A['exact_regression'](b['anchorMembership']['javascript'],f['anchorMembership']['javascript']);c=A['exact_regression'](b['contextMembership'],f['contextMembership']);py=A['exact_regression'](b['anchorMembership']['python'],f['anchorMembership']['python'])
row('21-02','pass' if py['preserved'] and len(f['anchorMembership']['python']['matched'])==153 else 'fail','153 exact isolated Python anchors and matched IDs retained',py)
row('21-03','pass' if j['preserved'] and len(f['anchorMembership']['javascript']['eligible'])==20 else 'fail','exact prior JS/TS eligible and previously correct IDs retained',j)
row('21-06','pass' if c['preserved'] and len(f['contextMembership']['matched'])>=135 and len(f['contextMembership']['eligible'])==138 else 'fail','all previously matched narrow-context IDs preserved, 138 eligible and >=135 matches',c)
row('21-01','disputed','historical extended192 rubric replay separately from V2','actual exposed V2: '+str(f['combined']['eligible'])+' eligible','V3 label ledger absent; no reconstruction from predictions')
row('21-07','disputed','old raw public prediction receipt replay','new challenge separate','historical exact raw prediction receipt absent')
row('21-09','disputed','historical full installed registry disagreements distinguished from current',{'priorNarrative':{'pass':184,'disputed':2},'currentBaseline':gb.get('development-registry'),'currentFinal':gf.get('development-registry')},'restored scanner scope runs; exact historical registry rows and installed stack absent')
row('21-16','disputed','causal review of every missed operation',{'approvedMissing':f['missing'],'approvedExtra':f['extra']},'approved missed/extra exact IDs retained; independent complete challenge causal adjudication not established')
row('21-23','disputed','second independent human annotator adjudication',{'duplicateLabelDisputes':f['labelConflicts'],'humanReview':'pending'},'no independent human evaluator')
events=[]
for p in a.expectation_events:
 for line in p.read_text().splitlines():
  if line.strip():
   x=json.loads(line)
   if x.get('kind') in ('oracle-correction','harness-retry'):events.append(x)
row('21-24','disputed','complete cross-owner expectation change history',{'eventCount':len(events),'eventKinds':dict(collections.Counter(x.get('kind') for x in events))},'supplied explicit event log, project-wide human adjudication pending')
row('42-12','pass' if set(depth_counts)=={'pass'} and depth_counts['pass']>0 else 'disputed','complete applicable depth gates pass',depth_counts,'depth has unavailable or failing child' if set(depth_counts)!={'pass'} else None)
row('42-13','pass' if sig_f['allGreen'] and set(gb)==set(gf) else 'disputed','strict complete installed gate and stable roster',{'baseline':sig_b,'candidate':sig_f,'sameRoster':set(gb)==set(gf)},'required native stack incomplete or gate nonpass' if not sig_f['allGreen'] else None)
r=gf.get('typecheck',{});row('42-15','pass' if r.get('state')=='pass' else 'disputed','actual full installed semantic typecheck',r,'required full semantic check remains nonpass' if r.get('state')!='pass' else None)
counts=dict(collections.Counter(x['state'] for x in rows));print(json.dumps({'rows':rows,'counts':counts,'receiptHashes':{k:A['sig'](v) for k,v in [('baselineMetrics',a.before/'metrics-v2.json'),('candidateMetrics',a.after/'metrics-v2.json'),('baselineStrict',a.strict_before),('candidateStrict',a.strict_after),('depthFinal',a.depth_after)]}},sort_keys=True));sys.exit(1 if counts.get('fail') else 2 if counts.get('disputed') else 0)
