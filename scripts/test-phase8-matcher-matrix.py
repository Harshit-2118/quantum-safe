#!/usr/bin/env python3
"""Matcher/error-accounting matrix: independent inert predictions/labels.
No scanner score is used as truth. Cases assert exact row accounting, not
native operation or runtime correctness.
"""
import json,runpy,sys
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name('phase8-field-score.py')))
score=m['compare'];u=m['codepoint_span'];line=m['line_start'];cases={}
def L(i='l1',**kw):
 return dict(dict(labelId=i,fileId='file-a',start=7,end=19,state='positive',origin='call',operation='digest',role='digest',provider='node:crypto',family='SHA-512'),**kw)
def P(i='p1',**kw):
 r=L(**kw);r.pop('labelId');r.pop('state');r['predId']=i;return r
def outcome(l,p,endpoint='exact',cmd='optional',mode='project'):
 r=score(l,p,endpoint,cmd,mode);return (r['labelCounts'],r['predictionCounts'])
def check(l,p,what,endpoint='exact',cmd='optional',mode='project'):
 a,b=outcome(l,p,endpoint,cmd,mode);return all((a if k.startswith('l:') else b).get(k[2:],0)==n for k,n in what.items())
def err(fn):
 try:fn();return False
 except ValueError:return True
def add(i,desc,fn,partial=False):cases[i]=(desc,fn,partial)
# Exact coordinate, collision, role and assignment behavior.
add('05-01','UTF16 astral prefix maps exactly to call start and end',lambda:u('ab🧪f(1)',3,7)==(4,8))
add('05-02','surrogate-splitting position rejected, valid adjacent column remains',lambda:err(lambda:line('a🧪f()',1,3)) and line('a🧪f()',1,4)==3)
add('05-03','CRLF plus non-ASCII second-line receiver has independent exact native-coordinate conversion',lambda:line('α\r\nβ🧪call()',2,4)==6)
add('05-04','missing line and out-of-range columns cannot manufacture geometry',lambda:err(lambda:line('f()',2,1)) and err(lambda:line('f()',1,5)),True)
add('05-05','multiline receiver and final call span meet exact role geometry',lambda:check([L(start=4,end=30)],[P(start=4,end=30)],{'l:tp':1,'p:tp':1}))
add('05-06','shift only second-line call end; wrong geometry does not match',lambda:check([L(start=4,end=30)],[P(start=4,end=29)],{'l:fn':1,'p:unassessed':1}))
add('05-07','distinct ordinary anchor mode does not invent call end',lambda:check([L(start=20,end=40)],[P(start=20,end=None)],{'l:tp':1},cmd='ordinary'))
add('05-08','missing anchor is unassessed, not an exact negative',lambda:check([L(start=4,end=30)],[P(start=None,end=30)],{'l:fn':1,'p:unassessed':1}),True)
add('05-09','same-line separate call geometry one match each',lambda:check([L('a',start=3,end=10),L('b',start=12,end=20)],[P('x',start=3,end=10),P('y',start=12,end=20)],{'l:tp':2}))
add('05-10','duplicate identical predictions cannot earn duplicate truth credit',lambda:check([L()],[P('x'),P('y')],{'l:tp':1,'p:duplicate':1}))
add('05-11','different legitimate lifecycle roles at shared start independently pair',lambda:check([L('a',role='digest-configuration',end=12),L('b',role='update',end=19)],[P('x',role='update',end=19),P('y',role='digest-configuration',end=12)],{'l:tp':2}))
add('05-12','duplicate reviewed roles with same ordinary anchor are ambiguous',lambda:check([L('a',end=10),L('b',end=19)],[P(end=None)],{'l:ambiguous':2,'p:unassessed':1},cmd='ordinary'),True)
add('05-13','same geometry separated by opaque file scope matches each only in its own file',lambda:check([L('a'),L('b',fileId='file-b')],[P('x'),P('y',fileId='file-b')],{'l:tp':2}))
add('05-14','cross-scope collision cannot spend a prediction at an unreviewed wrong file',lambda:check([L()],[P(fileId='file-b')],{'l:fn':1,'p:unassessed':1}))
add('05-15','scope collision at identical start in independent ordinary source file remains separated',lambda:check([L('a'),L('b',fileId='file-b')],[P('x',end=None),P('y',end=None,fileId='file-b')],{'l:tp':2},cmd='ordinary'))
add('05-16','scope missing in an admitted prediction leaves unrelated label unassessed',lambda:check([L()],[P(fileId='unknown-file')],{'l:fn':1,'p:unassessed':1}),True)
add('05-17','canonical alias-resolved source owner matches only explicit provider endpoint',lambda:check([L(provider='jws',operation='signing',role='signing')],[P(provider='jws',operation='signing',role='signing')],{'l:tp':1},'owner'))
add('05-18','wrong alias owner fails exact provider with same geometry/operation',lambda:check([L(provider='node:crypto')],[P(provider='foreign')],{'l:fn':1,'p:fp':1},'owner'))
add('05-19','separate family endpoint cannot spend a match in strict owner endpoint',lambda:check([L(provider='webcrypto')],[P(provider='node:crypto')],{'l:tp':1},'family')and check([L(provider='webcrypto')],[P(provider='node:crypto')],{'l:fn':1},'owner'))
add('05-20','unknown alias provider cannot be exact owner truth',lambda:check([L(provider=None)],[P()],{'l:unknown':1,'p:unassessed':1},'owner'),True)
add('05-21','key import and generation can be distinct parallel roles at same geometry',lambda:check([L('a',operation='key-import',role='private-key-import'),L('b',operation='key-generation',role='key-generation')],[P('x',operation='key-import',role='private-key-import'),P('y',operation='key-generation',role='key-generation')],{'l:tp':2}))
add('05-22','signing and verification roles are not interchangeable',lambda:check([L(operation='verification',role='verification')],[P(operation='signing',role='signing')],{'l:fn':1,'p:unassessed':1}))
add('05-23','MAC configuration and MAC terminal facts independently matched in project mode',lambda:check([L('a',operation='mac',role='mac-configuration',origin='configuration'),L('b',operation='mac',role='mac')],[P('x',operation='mac',role='mac'),P('y',operation='mac',role='mac-configuration',origin='configuration')],{'l:tp':2}))
add('05-24','unknown lifecycle role is not promoted into signature credit',lambda:check([L(role=None)],[P(role='signing')],{'l:unknown':1,'p:unassessed':1}),True)
add('05-25','one-to-one sorted pairing independent of prediction order',lambda:score([L()],[P('z'),P('a')],'exact','optional','project')==score([L()],[P('a'),P('z')],'exact','optional','project'))
add('05-26','duplicate truth identifier rejected before scoring',lambda:err(lambda:outcome([L(),L()],[])))
add('05-27','separate endpoint evaluations independently constrain each one-to-one pair',lambda:check([L()],[P('a'),P('b')],{'l:tp':1,'p:duplicate':1},'operation')and check([L()],[P('a'),P('b')],{'l:tp':1,'p:duplicate':1},'exact'))
add('05-28','contradictory reviewed labels withheld rather than guessed',lambda:check([L('a'),L('b',state='negative')],[P()],{'l:ambiguous':2,'p:unassessed':1}),True)
add('05-29','reference sibling excluded from operation assignment',lambda:check([L('a'),L('b',start=20,end=25,origin='reference',state='excluded')],[P()],{'l:tp':1,'l:excluded':1}))
add('05-30','comment geometry cannot be promoted to a call despite same role text',lambda:check([L(origin='reference',state='excluded')],[P()],{'l:excluded':1,'p:unassessed':1}))
add('05-31','configuration setting geometry uses separate command and role key',lambda:check([L(origin='configuration',category='algorithm-selector',setting='mac-configuration',settingState='explicit',settingStart=9,settingEnd=16)],[P(origin='configuration',category='algorithm-selector',setting='mac-configuration',settingState='explicit',settingStart=9,settingEnd=16)],{'l:tp':1},'configuration','configuration'))
add('05-32','unknown non-operation sibling not counted as clean negative or call',lambda:check([L('a'),L('b',start=28,end=36,state='unknown')],[P(),P('p2',start=28,end=36)],{'l:tp':1,'l:unknown':1,'p:unassessed':1}),True)
# Explicit error taxonomy; role disagreements are not automatically false positives.
add('07-01','explicit negative reviewed claim is false assertion',lambda:check([L(state='negative')],[P()],{'l:negative-violation':1,'p:fp':1}))
add('07-02','negative counterexample with unrelated genuine sibling does not incur FP',lambda:check([L('n',state='negative'),L('p',start=31,end=42)],[P(start=31,end=42)],{'l:tn':1,'l:tp':1,'p:fp':0}))
add('07-03','wrong definite family in separately reviewed config setting creates specific false claim',lambda:check([L(origin='configuration',category='algorithm-selector',setting='digest-configuration',settingState='explicit',settingStart=9,settingEnd=12)],[P(origin='configuration',category='algorithm-selector',setting='digest-configuration',settingState='uncertain',settingStart=9,settingEnd=12)],{'l:fn':1,'p:unassessed':1},'configuration','configuration'))
add('07-04','unreviewed output remains unassessed; no precision claim',lambda:score([],[P()],'exact','optional','project')['precision'] is None,True)
add('07-05','reviewed source positive missing prediction records FN',lambda:check([L()],[],{'l:fn':1}))
add('07-06','same positive exact restored independently eliminates FN',lambda:check([L()],[P()],{'l:fn':0,'l:tp':1}))
add('07-07','separate ordinary anchor role records miss with no matching anchor',lambda:check([L(role='digest-configuration')],[P(start=8,end=None,role='digest-configuration')],{'l:fn':1},cmd='ordinary'))
add('07-08','unsupported review fields retained as unknown instead of fabricated FN',lambda:check([L(family=None)],[],{'l:unknown':1,'l:fn':0}),True)
add('07-09','wrong family known geometry and role flags incompatible reviewed field',lambda:check([L(family='HMAC-SHA384',operation='mac',role='mac')],[P(family='HMAC-SHA256',operation='mac',role='mac')],{'p:fp':1,'l:fn':1}))
add('07-10','actual family correction matches, unrelated sibling remains separate',lambda:check([L('a',family='SHA-384'),L('b',start=30,end=36,family='SHA-512')],[P('x',family='SHA-384'),P('y',start=30,end=36,family='SHA-512')],{'l:tp':2,'p:fp':0}))
add('07-11','family-only endpoint reports match distinct from full strict match',lambda:check([L(provider='webcrypto',family='SHA-384')],[P(provider='node:crypto',family='SHA-384')],{'l:tp':1},'family')and check([L(provider='webcrypto',family='SHA-384')],[P(provider='node:crypto',family='SHA-384')],{'l:fn':1},'exact'))
add('07-12','generic unknown family does not count as exact',lambda:check([L(family=None)],[P(family='HMAC')],{'l:unknown':1,'p:unassessed':1}),True)
add('07-13','proved known but wrong owner at reviewed role flags FP',lambda:check([L(provider='jws',operation='verification',role='verification')],[P(provider='jsonwebtoken',operation='verification',role='verification')],{'l:fn':1,'p:fp':1}))
add('07-14','correct provider retains matching one-to-one and negative twin withheld',lambda:check([L('yes',provider='webcrypto'),L('no',provider='node:crypto',state='negative')],[P(provider='webcrypto')],{'l:tp':1,'l:tn':1}))
add('07-15','owner endpoint independent from unknown family and full exact not established',lambda:check([L(family=None)],[P(family='Digest API')],{'l:tp':1},'owner')and check([L(family=None)],[P(family='Digest API')],{'l:unknown':1},'exact'))
add('07-16','unknown provider remains unassessed despite concrete claimed family',lambda:check([L(provider=None)],[P(provider='jose')],{'l:unknown':1,'p:unassessed':1}),True)
add('07-17','wrong operation misses role-exact endpoint without automatic false-positive attribution',lambda:check([L(operation='mac',role='mac')],[P(operation='signing',role='signing')],{'l:fn':1,'p:unassessed':1}))
add('07-18','explicit forbidden signing role is separately adjudicated',lambda:check([L('mac',operation='mac',role='mac'),L('sig',operation='signing',role='signing',state='negative')],[P(operation='mac',role='mac')],{'l:tp':1,'l:tn':1}))
add('07-19','two different operations at one call geometry retain independent role identity',lambda:check([L('d'),L('k',operation='key-import',role='key-import')],[P('k',operation='key-import',role='key-import'),P('d')],{'l:tp':2}))
add('07-20','configuration-only operation does not receive invocation credit',lambda:check([L(origin='configuration',operation='configuration',role='configuration')],[P()],{'l:fn':1,'p:unassessed':1}),True)
# Caller proof is deliberately outside this scorer's frozen endpoint. Do not
# invent caller match from geometry or owner; matrix caller native covered by
# separate control-flow/qualified caller tests.
add('07-21','caller field outside endpoint cannot be inferred from exact lexical match',lambda:'caller' not in m['read'](m['POLICY'])['endpoints'],True)
add('07-24','absent caller-specific truth remains explicit, not inferred from owner',lambda:check([L(provider=None)],[P()],{'l:unknown':1}),True)
# Scope exclusion is explicit even if an unexpected prediction appears.
add('07-29','declaration-only negative control excluded rather than invocation FN',lambda:check([L(state='excluded',origin='declaration')],[],{'l:excluded':1,'l:fn':0}))
add('07-30','unexpected prediction on excluded control remains unassessed',lambda:check([L(state='excluded',origin='declaration')],[P()],{'l:excluded':1,'p:unassessed':1}))
add('07-31','excluded scope and reviewed sibling kept distinct under project mode',lambda:check([L('a',state='excluded',fileId='declaration'),L('b')],[P()],{'l:excluded':1,'l:tp':1}))
add('07-32','unknown scope is withheld, independent source digest label still counts',lambda:check([L('a',state='unknown',fileId='opaque'),L('b')],[P()],{'l:unknown':1,'l:tp':1}),True)
if __name__=='__main__':
 sel=set(sys.argv[1:]);out=[]
 for id,(expect,fn,partial) in cases.items():
  if sel and id not in sel:continue
  try:ok=bool(fn())
  except Exception:ok=False
  out.append(dict(id=id,expected=expect,observed='assertion held' if ok else 'assertion failed',state='partial' if ok and partial else 'pass' if ok else 'fail',**({'reason':'required evidence absent or outside endpoint; safe withholding only'}if partial else {})))
 if not out or sel and len(out)!=len(sel):raise SystemExit('unknown case')
 print(json.dumps(dict(rows=out,counts={k:sum(r['state']==k for r in out) for k in ('pass','partial','fail')})))
 raise SystemExit(any(r['state']=='fail' for r in out))
