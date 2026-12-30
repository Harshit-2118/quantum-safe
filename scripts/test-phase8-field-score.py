#!/usr/bin/env python3
"""Predeclared scorer controls, independent of production scanner."""
import json, runpy, sys
from pathlib import Path
s=runpy.run_path(str(Path(__file__).with_name('phase8-field-score.py')))
compare=s['compare']; span=s['codepoint_span']; line=s['line_start']
policy=s['read'](Path(__file__).with_name('phase8-field-policy.json'))
cases={}
def add(id,fn):cases[id]=fn
def L(id='L',**kw):return dict(labelId=id,fileId='f',state='positive',start=10,end=20,origin='call',operation='digest',role='digest',provider='node:crypto',family='SHA-256',**kw) if not kw else dict(dict(labelId=id,fileId='f',state='positive',start=10,end=20,origin='call',operation='digest',role='digest',provider='node:crypto',family='SHA-256'),**kw)
def P(id='P',**kw):
 r=L(**kw);r.pop('labelId');r.pop('state');r['predId']=id;return r
def c(l,p,endpoint='exact',command='optional',mode='project'):return compare(l,p,endpoint,command,mode,policy)
def lc(r,k):return r['labelCounts'].get(k,0)
def pc(r,k):return r['predictionCounts'].get(k,0)
def err(fn):
 try:fn();return False
 except ValueError:return True
add('utf16-astral',lambda:span('a🧪f()',2,5)==(3,6))
add('utf16-no-normalize',lambda:span('e\u0301crypto()',2,10)==(2,10))
add('crlf-line',lambda:line('a\r\n🧪f()\r\n',2,3)==5)
add('bare-cr-line',lambda:line('a\rxy',2,2)==3)
add('unicode-separator',lambda:line('a\u2028x',2,1)==2)
add('split-surrogate-rejected',lambda:err(lambda:line('🧪x',1,2)))
add('column-overrun-rejected',lambda:err(lambda:line('a\n',1,3)))
add('span-overrun-rejected',lambda:err(lambda:span('abc',0,4)))
add('exact-pair',lambda:lc(c([L()],[P()]),'tp')==1)
add('same-line-collision',lambda:lc(c([L(),L('L2',start=22,end=29)],[P()]),'fn')==1)
add('different-end',lambda:lc(c([L()],[P(end=21)]),'fn')==1)
add('ordinary-exact-anchor',lambda:lc(c([L()],[P(end=None)],command='ordinary'),'tp')==1)
add('ordinary-double-start-ambiguity',lambda:lc(c([L(),L('L2',end=25)],[P(end=None)],command='ordinary'),'ambiguous')==2)
add('multiline-prefix',lambda:line('let x=\r\n crypto\r\n .hash()',2,2)==9)
add('comment-not-role',lambda:lc(c([L(origin='reference')],[P()]),'fn')==1 and pc(c([L(origin='reference')],[P()]),'unassessed')==1)
add('template-offset',lambda:span('const s=`🧪`; f()',13,16)==(14,17))
add('sibling-role',lambda:lc(c([L(),L('L2',operation='mac',role='mac')],[P(),P('P2',operation='mac',role='mac')]),'tp')==2)
add('duplicate-prediction',lambda:pc(c([L()],[P(),P('P2')]),'duplicate')==1 and lc(c([L()],[P(),P('P2')]),'tp')==1)
add('duplicate-label',lambda:lc(c([L(),L('L2')],[P()]),'ambiguous')==2 and pc(c([L(),L('L2')],[P()]),'unassessed')==1)
add('duplicate-id-rejected',lambda:err(lambda:c([L(),L()],[P()])))
add('duplicate-pred-id-rejected',lambda:err(lambda:c([L()],[P(),P()])))
add('unknown-owner',lambda:lc(c([L(provider=None)],[P()]),'unknown')==1 and pc(c([L(provider=None)],[P()]),'unassessed')==1)
add('owner-endpoint',lambda:lc(c([L()],[P(family='SHA-512')],endpoint='owner'),'tp')==1)
add('wrong-family',lambda:pc(c([L()],[P(family='SHA-512')]),'fp')==1 and lc(c([L()],[P(family='SHA-512')]),'fn')==1)
add('wrong-provider',lambda:pc(c([L()],[P(provider='foreign')]),'fp')==1)
add('different-role-unassessed',lambda:pc(c([L()],[P(role='digest-configuration')]),'unassessed')==1)
add('explicit-negative',lambda:pc(c([L(state='negative')],[P()]),'fp')==1)
add('negative-withheld',lambda:lc(c([L(state='negative')],[]),'tn')==1)
add('unknown-no-fp',lambda:pc(c([L(state='unknown')],[P()]),'unassessed')==1)
add('excluded-control',lambda:lc(c([L(state='excluded')],[P()]),'excluded')==1 and pc(c([L(state='excluded')],[P()]),'unassessed')==1)
add('unreviewed-prediction',lambda:pc(c([],[P()]),'unassessed')==1 and c([],[P()])['precision'] is None)
add('missing-prediction-geometry',lambda:pc(c([L()],[P(start=None)]),'unassessed')==1)
add('no-cross-file-spend',lambda:lc(c([L()],[P(fileId='other')]),'fn')==1)
add('competing-family-labels',lambda:pc(c([L(),L('L2',family='SHA-512')],[P(family='SHA-384')]),'unassessed')==1)
add('conflicting-negative-positive',lambda:lc(c([L(),L('N',state='negative')],[P()]),'ambiguous')==2)
add('independent-geometry-and-family',lambda:lc(c([L()],[P(family='SHA-512')],endpoint='operation'),'tp')==1 and lc(c([L()],[P(family='SHA-512')]),'fn')==1)
add('config-separate-command',lambda:err(lambda:c([L()],[P()],endpoint='configuration')))
add('setting-coordinate',lambda:lc(c([L(origin='configuration',category='digest',setting='algorithm',settingState='explicit',settingStart=11,settingEnd=15)],[P(origin='configuration',category='digest',setting='algorithm',settingState='explicit',settingStart=11,settingEnd=16)],'configuration','configuration'),'fn')==1)
add('purpose-no-inference',lambda:lc(c([L(purpose=None)],[P(purpose='authentication')],'purpose'),'unknown')==1)
add('recommendation-no-inference',lambda:pc(c([L(recommendation='none')],[P(recommendation='purpose-supported')],'recommendation'),'fp')==1)
add('source-v-runtime-tier-separate',lambda:lc(c([L(origin='configuration')],[P(origin='call')]),'fn')==1)
add('ordered-one-to-one',lambda:c([L()],[P('B'),P('A')])['outcomes']==c([L()],[P('A'),P('B')])['outcomes'])
selected=set(sys.argv[1:]);rows=[]
for id,fn in cases.items():
 if selected and id not in selected:continue
 try:passed=bool(fn());reason=None if passed else 'assertion-false'
 except Exception as e:passed=False;reason=type(e).__name__
 rows.append(dict(id=id,state='pass' if passed else 'fail',reason=reason))
if not rows or selected and len(rows)!=len(selected):raise SystemExit('unknown case')
print(json.dumps(dict(suite='phase8-field-score',tests=rows,passed=sum(r['state']=='pass' for r in rows),failed=sum(r['state']=='fail' for r in rows))))
raise SystemExit(any(r['state']=='fail' for r in rows))
