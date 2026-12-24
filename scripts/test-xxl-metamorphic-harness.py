"""Distinct harness proof controls, all inputs inert synthetic source and labels."""
import argparse,hashlib,json,pathlib,runpy,sys,subprocess
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=pathlib.Path);a=p.parse_args()
f=a.checkout.resolve()/'scripts/xxl-metamorphic-harness.py';m=runpy.run_path(str(f)) if f.is_file() else {};rows=[]
def add(id,expected,run):
 try:r=run() if m else False
 except Exception:r=False
 rows.append({'id':id,'state':'pass' if r else 'fail','expected':expected,'observed':'discriminating control passed' if r else 'contract absent or failed','mode':'synthetic'})
def reject(f):
 try:f();return False
 except (ValueError,TypeError):return True
def seeded():
 a=m['seeded_variants'](42,10);b=m['seeded_variants'](42,10);c=m['seeded_variants'](43,10)
 return a==b and a!=c and len(a)==10 and len({v['source'] for v in a})==10 and all(v['expected']==[['hashlib','SHA-256','digest']] for v in a)
add('18-19','same explicit seed/length exact, different seed changes ordered plan',seeded)
def asts():
 r=m['deduplicate_python'](['x=1\n','x = 1 # comment\n','x=2\n','def broken('])
 return len(r['unique'])==2 and len(r['duplicates'])==1 and len(r['rejected'])==1 and r['duplicates'][0]['sourceDigest']!=r['duplicates'][0]['canonicalSourceDigest']
add('18-20','canonical AST duplicates separately counted with distinct source hash; malformed rejected',asts)
base=[['hashlib','SHA-256','digest']];other=[['hashlib','SHA-512','digest']]
def survivors():
 d=m['mutant_disposition']('mut-01','different',base,other,base,base)
 killed=m['mutant_disposition']('mut-02','different',base,other,base,other)
 return d['state']=='survived' and killed['state']=='killed' and len(d['firstPredictionDigest'])==64
add('18-21','meaning-changing independent oracle equal prediction survives; changed correct prediction killed',survivors)
def minimize():
 s='import hashlib\nnoise=0\n# comment\nhashlib.sha256(data)\nnoise=2\n'
 r=m['minimize_lines'](s,lambda x:'hashlib.sha256(data)' in x and 'import hashlib' in x,budget=12)
 return r['source']=='import hashlib\nhashlib.sha256(data)\n' and not r['budgetExhausted'] and r['attempts']<=12
add('18-22','bounded deterministic line minimizer retains independent predicate and removes unrelated lines',minimize)
def oracle():
 good=m['mutant_disposition']('m','same',base,base,base,base)
 return good['state']=='invariant-held' and reject(lambda:m['mutant_disposition']('m','same',base,other,base,base))
add('18-23','declared invariant that contradicts independent semantic labels rejected',oracle)
def lock():
 p=[{'id':'one','source':'x=1\n'},{'id':'two','source':'x=2\n'}];d=m['seal_plan'](p)
 return m['check_plan'](p,d) and reject(lambda:m['check_plan'](list(reversed(p)),d)) and reject(lambda:m['check_plan']([p[0],{'id':'two','source':'x=3\n'}],d))
add('18-24','ordered fixture lock rejects edit and reordering',lock)
def timeout():
 a=m['classify_process']([sys.executable,'-I','-S','-B','-c','import time;time.sleep(2)'],.1)
 b=m['classify_process']([sys.executable,'-I','-S','-B','-c','raise SystemExit(3)'],1)
 return a['state']=='timeout' and a['exit'] is None and b['state']=='fail' and b['exit']==3
add('18-25','actual trusted timeout distinct from actual child nonzero exit',timeout)
def quarantine():
 q=m['quarantine_invariant']('case','same',base,other)
 return q['state']=='quarantined' and q['declared']=='same' and q['oracle']=='different' and q['eligible'] is False
add('18-26','false invariant quarantined with both original declared and independent oracle, no detection credit',quarantine)
def promote():
 d=m['mutant_disposition']('mut','different',base,other,base,base);q=m['promote_failure']([],d)
 return len(q)==1 and q[0]['firstPredictionDigest']==d['firstPredictionDigest'] and reject(lambda:m['promote_failure'](q,d)) and reject(lambda:m['promote_failure']([],m['mutant_disposition']('good','different',base,other,base,other)))
add('18-27','promote only surviving counterexample, immutable first prediction digest and duplicate refusal',promote)
print(json.dumps({'version':1,'results':rows,'counts':{s:sum(r['state']==s for r in rows) for s in ('pass','fail','skip')}},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)
