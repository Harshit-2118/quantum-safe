#!/usr/bin/env python3
"""Independent result archive challenge. No modification to candidate checkout."""
import argparse,collections,copy,hashlib,json,os,pathlib,subprocess,tempfile,time,zipfile
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
def js(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf8')
def ld(b):return json.loads(b)
def rows(b):return [ld(s) for s in b.splitlines() if s.strip()]
def enc(v):return b''.join(js(x)+b'\n' for x in v)
def name(v):return 'detail-configproof-'+v+'.jsonl'
def edit(d,v,fn):
 k=name(v);r=rows(d[k]);fn(r);d[k]=enc(r)
def inner(d):
 k=name('manifest');m=rows(d[k])[0]
 # When we re-sign inner facts, also re-sign acquisition seals to exercise
 # semantic capacity/coverage guards rather than mere nested checksum mismatch.
 ac_key=name('acquisition')
 if ac_key in d:
  ac=rows(d[ac_key]);rc=rows(d[name('receipts')])
  for seal in ac:
   old=seal['old']
   seal['factsSha256']=H(b'' if old else d[name('raw')])
   seal['filesSha256']=H(b'' if old else d[name('files')])
   group=[x for x in rc if x['product']==('old' if old else 'new')]
   seal['receiptsSha256']=H(enc(group));seal['calls']=len(group)
   seal['rawFacts']=0 if old else len(rows(d[name('raw')]))
   m['oldAcquisitionSeal' if old else 'newAcquisitionSeal']=H(js(seal)+b'\n')
  d[ac_key]=enc(ac)
 m['files']={n:H(d[n]) for n in m['files'] if n in d}
 for kk,vv in [('projection','projection'),('sourceA','source-a-sealed'),('sourceB','skeptic-source')]:
  if name(vv) in d:m[kk]=H(d[name(vv)])
 d[k]=enc([m])
def outer(d):
 m=ld(d['manifest.json']);m['hashes']={n:H(b) for n,b in d.items() if n!='manifest.json'};d['manifest.json']=js(m)
def pick(r,fn):
 for x in r:
  if fn(x):return x
 raise ValueError('unable to select row')
def mutate_claim_which(d,field,val):
 edit(d,'claims',lambda r:r[0].__setitem__(field,val))
def changed_schema(d):
 m=ld(d['manifest.json'])
 r=pick(m['files'],lambda x:x['path'].startswith('schemas/') and 'configproof' in x['path'])
 p=r['path'];k='changes/'+p
 # Preserve valid JSON while weakening a required field.
 content=ld(d[k]);content['additionalProperties']=True
 b=js(content)+b'\n';d[k]=b;r['after']=H(b)
 base=ld((ARGS.handoff/'base.json').read_bytes())['files'];last=dict(base)
 for rr in m['files']:
  if rr['after'] is None:last.pop(rr['path'])
  else:last[rr['path']]=rr['after']
 m['after']=H(js(last));d['manifest.json']=js(m)
 # Re-sign tree-linked structural receipt metadata; intentionally no new actual tests.
 for name_ in ('batches.jsonl','gates.jsonl'):
  q=rows(d[name_])
  for z in q:
   z['tree']=m['after']
   if z.get('suite')==p:z['suiteSha256']=H(b)
  d[name_]=enc(q)
def opkind_forgery(d):
 rr=rows(d[name('raw')]);pp=rows(d[name('projection')]);cc=rows(d[name('claims')])
 # Choose withheld row so assignment can't accidentally change capacity.
 key=lambda z:(z['mode'],z['file'],z['id'])
 withheld={(z['mode'],z['file'],z['prediction']) for z in cc if z['disposition']=='withheld'}
 x=pick(rr,lambda z:key(z) in withheld);old=key(x)
 ad={z['id']:z for z in ld((ARGS.handoff/'expansion.json').read_bytes())}
 f=ad[x['file']]
 x['operationKind']='not-a-vocabulary-operation'
 # recompute native identity exactly as implementation would
 order=('start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','relation','category','basis','completeness')
 ordered=lambda v:json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
 fid='cfgfile-'+H(ordered([f['path'],f['sha256']]))[:40]
 x['id']='cfg1-'+H(ordered([fid]+[x[k] for k in order]))[:40]
 for c in cc:
  if (c['mode'],c['file'],c['prediction'])==old:c['prediction']=x['id']
 for p in pp:
  if key(p)==old: p.update(x)
 d[name('raw')]=enc(rr);d[name('claims')]=enc(cc);d[name('projection')]=enc(pp)
 edit(d,'sites',lambda rs:[z.__setitem__('nativeAtSite',[x['id'] if v==old[2] and z['mode']==old[0] and z['file']==old[1] else v for v in z['nativeAtSite']]) for z in rs])
def reassign_reviewer(d):
 # Alter a source-only sealed review while maintaining a valid queue location.
 edit(d,'source-a-sealed',lambda r:r[0].__setitem__('reason','replaced-source-first-observation'))
def change_ref_tier(d):
 def f(r):r[0]['tier']='authenticated'
 edit(d,'references',f)
def unknown_ref_promotion(d):
 def f(r):
  x=pick(r,lambda x:not x['evaluable']);x['evaluable']=True;x['category']='jwt-algorithm-allowlist';x['relation']='declaration';x['reason']=None
 edit(d,'references',f)
def change_matrix(d,field,value):
 edit(d,'matrix',lambda r:pick(r,lambda x:x['product']==x['projection']=='new').__setitem__(field,value))
def split_swap(d):
 edit(d,'raw',lambda r:r[0].__setitem__('split','repair' if r[0]['split']=='replication' else 'replication'))
def altered_claim_pair(d):
 edit(d,'claims',lambda r:r[0].__setitem__('disposition','paired' if r[0]['disposition']!='paired' else 'unassessed'))
def missing_matrix(d):edit(d,'matrix',lambda r:r.pop())
def changed_reference_language(d):edit(d,'references',lambda r:r[0].__setitem__('language','python'))
def ref_historical_category(d):edit(d,'references',lambda r:r[0].__setitem__('legacyConfiguration','fake-historical'))
def wrong_site_residual(d):edit(d,'sites',lambda r:r[0].__setitem__('residual','invented'))
def bad_batch(d):
 r=rows(d['batches.jsonl']);r[0]['tree']='0'*64;d['batches.jsonl']=enc(r)
def duplicate_task(d):
 r=rows(d['tasks.jsonl']);r.append(copy.deepcopy(r[0]));d['tasks.jsonl']=enc(r)
def drop_file_status(d):edit(d,'files',lambda r:r.pop())
def file_count(d):edit(d,'files',lambda r:r[0].__setitem__('count',r[0]['count']+100))
def remove_receipt(d):edit(d,'receipts',lambda r:r.pop())
def delete_change(d):
 m=ld(d['manifest.json']);r=pick(m['files'],lambda x:x['after'] is not None);d.pop('changes/'+r['path'])
def raw_dup(d):edit(d,'raw',lambda r:r.append(copy.deepcopy(r[0])))
def dupe_claim(d):edit(d,'claims',lambda r:r.append(copy.deepcopy(r[0])))
def remove_assignment(d):edit(d,'transition',lambda r:r.pop(0))
def stale_sha(d):edit(d,'raw',lambda r:r[0].__setitem__('sourceSha256','0'*64))
def legacy_label(d):
 r=rows(d['detail-v3-labels.jsonl']);r[0]['evidenceTier']='authenticated';d['detail-v3-labels.jsonl']=enc(r)
def stale_manifest_reference(d):
 k=name('manifest');r=rows(d[k]);r[0]['configQueue']='0'*64;d[k]=enc(r)
def missing_inner_digest(d):
 k=name('manifest');r=rows(d[k]);r[0]['files'].pop(name('matrix'));d[k]=enc(r)
def rewrite_inner_projection(d):
 edit(d,'projection',lambda r:r.pop(0))
def invalid_basis(d):edit(d,'raw',lambda r:r[0].__setitem__('basis','authenticated-instantiated'))
def extra_private_field(d):edit(d,'claims',lambda r:r[0].__setitem__('extra','SYNTHETIC_CANARY'))
def change_schema_hash(d):
 r=ld(d['manifest.json']);r['files'][0]['before']='0'*64;d['manifest.json']=js(r)
def wrong_base(d):
 r=ld(d['manifest.json']);r['before']='0'*64;d['manifest.json']=js(r)
def wrong_base_name(d):
 r=ld(d['manifest.json']);r['base']='different-snapshot';d['manifest.json']=js(r)
def wrong_inner_version(d):
 k=name('manifest');r=rows(d[k]);r[0]['version']=999;d[k]=enc(r)
def duplicate_site_at(d):
 def f(r):
  x=pick(r,lambda x:bool(x['nativeAtSite']));x['nativeAtSite'].append(x['nativeAtSite'][0])
 edit(d,'sites',f)
def bool_count(d):
 edit(d,'matrix',lambda r:pick(r,lambda x:x['matched']==0).__setitem__('matched',False))
def receipt_extra(d):edit(d,'receipts',lambda r:r[0].__setitem__('private','SYNTHETIC_CANARY'))
def unexpected_member(d):d['unapproved.txt']=b'SYNTHETIC_NO_DATA'
def wrong_transition(d):edit(d,'transition',lambda r:r[0].__setitem__('classification','extractor-only'))
def unknown_scope(d):edit(d,'raw',lambda r:r[0].__setitem__('mode','foreign'))
def edit_projection_key(d):edit(d,'projection',lambda r:r[0].__setitem__('relation','forwarded' if r[0]['relation']!='forwarded' else 'declaration'))
def bad_raw_fact_count(d):change_matrix(d,'rawFacts',999999)
def remove_claim(d):edit(d,'claims',lambda r:r.pop(0))
def faulty_member(d):d['REVIEW.md']+=b'\nmutated\n'
CASES=[
 ('outer-member-change',faulty_member,False,False,'quick'),
 ('outer-before-change',wrong_base,False,True,'quick'),
 ('outer-base-identity-change',wrong_base_name,False,True,'quick'),
 ('outer-unexpected-member',unexpected_member,False,True,'structural'),
 ('wrong-before-path-digest',change_schema_hash,False,True,'quick'),
 ('outer-missing-patch',delete_change,False,True,'quick'),
 ('old-original-tool-stale-batch',bad_batch,False,True,'structural'),
 ('old-original-tool-duplicate-task',duplicate_task,False,True,'structural'),
 ('deep-ref-tier',change_ref_tier,True,True,'quick'),
 ('deep-unsupported-ref-promotion',unknown_ref_promotion,True,True,'quick'),
 ('deep-conditional-count',lambda d:change_matrix(d,'matched',999999),True,True,'quick'),
 ('deep-fabricated-precision',lambda d:change_matrix(d,'precision',1.0),True,True,'quick'),
 ('deep-raw-split-swap',split_swap,True,True,'quick'),
 ('deep-matrix-missing-group',missing_matrix,True,True,'quick'),
 ('deep-fabricated-disposition',altered_claim_pair,True,True,'quick'),
 ('deep-duplicates-raw',raw_dup,True,True,'quick'),
 ('deep-duplicates-claim',dupe_claim,True,True,'quick'),
 ('deep-missing-claim',remove_claim,True,True,'quick'),
 ('deep-missing-transition',remove_assignment,True,True,'quick'),
 ('deep-transition-promote',wrong_transition,True,True,'quick'),
 ('deep-stale-source-digest',stale_sha,True,True,'quick'),
 ('deep-raw-basis-promotion',invalid_basis,True,True,'quick'),
 ('deep-raw-scope-mutation',unknown_scope,True,True,'quick'),
 ('deep-projection-relation',edit_projection_key,True,True,'quick'),
 ('deep-missing-projection',rewrite_inner_projection,True,True,'quick'),
 ('deep-matrix-raw-count',bad_raw_fact_count,True,True,'quick'),
 ('deep-reviewer-re-signing',reassign_reviewer,True,True,'quick'),
 ('deep-ref-language-change',changed_reference_language,True,True,'quick'),
 ('deep-ref-legacy-category',ref_historical_category,True,True,'quick'),
 ('deep-residual-reason',wrong_site_residual,True,True,'quick'),
 ('deep-missing-file-status',drop_file_status,True,True,'quick'),
 ('deep-false-file-count',file_count,True,True,'quick'),
 ('deep-missing-receipt',remove_receipt,True,True,'quick'),
 ('deep-invented-opkind-rehashed',opkind_forgery,True,True,'quick'),
 ('deep-unapproved-private-field',extra_private_field,True,True,'quick'),
 ('deep-stale-manifest-reference',stale_manifest_reference,False,True,'quick'),
 ('deep-missing-inner-digest',missing_inner_digest,False,True,'quick'),
 ('deep-inner-unknown-version',wrong_inner_version,False,True,'quick'),
 ('deep-duplicate-site-native-id',duplicate_site_at,True,True,'quick'),
 ('deep-boolean-counter',bool_count,True,True,'quick'),
 ('deep-extra-receipt-field',receipt_extra,True,True,'quick'),
 ('deep-schema-rehashed-weaken',changed_schema,False,True,'quick'),
 ('deep-legacy-label-tier',legacy_label,False,True,'quick'),
]
def run(args):
 t=time.monotonic()
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,cwd=ARGS.handoff)
 return {'exit':p.returncode,'durationMs':round((time.monotonic()-t)*1000,2),'stdoutSha256':H(p.stdout),'stderrSha256':H(p.stderr)}
def main():
 global ARGS
 p=argparse.ArgumentParser();p.add_argument('--archive',type=Path,required=True);p.add_argument('--handoff',type=Path,required=True);p.add_argument('--verifier',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--python',default='/usr/bin/python3');a=p.parse_args();ARGS=a
 with zipfile.ZipFile(a.archive) as z:d={n:z.read(n) for n in z.namelist()}
 result=[]
 with tempfile.TemporaryDirectory(prefix='configproof-mutations-',dir=a.out.parent) as tmp:
  tmp=Path(tmp)
  for case,mut,innersign,outersign,lane in CASES:
   q=dict(d) # immutable byte values
   try:
    mut(q)
    if innersign:inner(q)
    if outersign:outer(q)
    arc=tmp/(case+'.zip')
    with zipfile.ZipFile(arc,'w',zipfile.ZIP_DEFLATED) as z:
     for k,b in q.items():z.writestr(k,b)
    if lane=='quick':args=[a.python,'-I','-B',str(a.verifier),'--handoff',str(a.handoff),'--archive',str(arc)]
    else:args=[a.python,'-I','-B',str(a.handoff/'tools/xxl.py'),'review',str(arc)]
    r=run(args);r.update(id=case,status='pass' if r['exit']!=0 else 'fail',lane=lane,innerResigned=innersign,outerResigned=outersign)
    result.append(r);arc.unlink()
   except (ValueError,KeyError,IndexError,subprocess.TimeoutExpired) as e:
    result.append({'id':case,'status':'blocked','reason':type(e).__name__,'lane':lane})
 a.out.write_bytes(enc(result))
 print(json.dumps({'byStatus':dict(collections.Counter(r['status'] for r in result)),'failed':[r['id'] for r in result if r['status']!='pass'],'total':len(result)}))
if __name__=='__main__':main()
