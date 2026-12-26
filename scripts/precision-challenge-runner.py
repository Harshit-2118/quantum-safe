"""Replay sealed synthetic challenge with actual offline product command."""
import argparse,hashlib,json,pathlib,subprocess,sys,time,collections,os
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
def norm(v):
    f=v['family'];o=v['operation'];p=v['provider']
    fam={'constant-time-comparison':'constant-time-compare','constant-time comparison':'constant-time-compare','PBKDF2 API':'PBKDF2','scrypt API':'scrypt','HMAC-SHA-256':'HMAC-SHA256','HMAC-SHA-512':'HMAC-SHA512'}.get(f,f)
    op='constant-time-compare' if o=='comparison' and fam=='constant-time-compare' else o
    pro='node:crypto' if p=='crypto' else p
    return fam,op,pro
def exact(v):return tuple(v[k] for k in ('family','operation','provider'))
def inside(f,c):return f['start']>=c['start'] and f['end']<=c['end'] or f['start']<=c['start'] and f['end']>=c['end']
def at(f,c):return f['start']==c['start'] and f['end']==c['end']
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--checkout',type=P,required=True);p.add_argument('--mode',choices=['isolated','project'],required=True);p.add_argument('--phase',required=True);p.add_argument('--output-dir',type=P,required=True);p.add_argument('--plan',type=P,default=P(__file__).with_name('precision-recovery-xxl-challenge-plan.json'));a=p.parse_args()
 a.checkout=a.checkout.resolve();a.output_dir=a.output_dir.resolve();a.output_dir.mkdir(parents=True,exist_ok=False)
 raw=a.plan.read_bytes();plan=json.loads(raw);cases=plan['cases'];assert len(cases)==125 and len({r['id'] for r in cases})==125
 assert len({x['pair'] for x in cases if x['pair']})==60
 root=a.output_dir/'inert-source';root.mkdir();args=[]
 paths=[]
 for c in cases:
  ext={'python':'py','javascript':'js','typescript':'ts'}[c['language']]
  path=c['id']+'.'+ext; b=c['source'].encode();assert sha(b)==c['sha256'];(root/path).write_bytes(b)
  args+=['--file',path];paths.append(path)
 cli=a.checkout/'scripts/recovery-inventory.mjs'
 cmd=['node',str(cli),'--root',str(root),'--python',str(P(sys.executable).resolve()),'--mode',a.mode,*args]
 start=time.monotonic();r=subprocess.run(cmd,capture_output=True,timeout=480);ms=(time.monotonic()-start)*1000
 (a.output_dir/'native-report.json').write_bytes(r.stdout);(a.output_dir/'native-stderr.txt').write_bytes(r.stderr)
 doc=json.loads(r.stdout);assert doc['scope']=='local-source-only' and len(doc['files'])==len(cases)
 # Resolve by exact admitted relative path, not report ordinal.
 by={f['path']:f for f in doc['files']};assert set(by)==set(paths)
 rows=[]
 allowed_generic={'unknown','HMAC','Digest API','Signature API','Key API','Cipher API','KDF API','Crypto API'}
 for c,path in zip(cases,paths):
  file=by[path];assert file['sha256']==c['sha256'];facts=file['facts']
  relevant=[f for f in facts if inside(f,c)]
  strict=normp=None
  if c['polarity']=='positive':
   strict=any(at(f,c) and exact(f)==exact(c['expected']) for f in facts)
   normp=any(at(f,c) and norm(f)==norm(c['expected']) for f in facts)
  elif c['polarity']=='negative':
   # For unknown/unsupported controls, a semantic source-only fact isn't
   # necessarily false in general, but expected unsupported/opaque site is
   # deliberately a conservative challenge. Keep any observation visible.
   strict=normp=not relevant
  else:
   strict=normp=all(f['family'] in allowed_generic and f['evidenceTier']=='source-only' for f in relevant)
  out=dict(id=c['id'],pair=c['pair'],language=c['language'],polarity=c['polarity'],variant=c['variant'],phase=a.phase,mode=a.mode,sourceSha256=c['sha256'],start=c['start'],end=c['end'],expected=c['expected'],status=file['status'],reasons=file['reasons'],factCount=len(facts),observed=[{k:f[k] for k in ('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty')} for f in relevant],strict=bool(strict),normalized=bool(normp))
  rows.append(out)
 (a.output_dir/'rows.jsonl').write_text(''.join(json.dumps(x,ensure_ascii=False,sort_keys=True)+'\n' for x in rows),encoding='utf8')
 report={'phase':a.phase,'mode':a.mode,'exit':r.returncode,'elapsedMs':round(ms,3),'planSha256':sha(raw),'predictionSha256':sha(r.stdout),'cliSha256':sha(cli.read_bytes()),'cases':len(rows),'uniqueSourceBytes':len({x['sourceSha256'] for x in rows}),'statusCounts':dict(collections.Counter(x['status'] for x in rows)),'slices':[]}
 for lang in ['python','javascript','typescript']:
  for pol in ['positive','negative','unknown']:
   z=[x for x in rows if x['language']==lang and x['polarity']==pol]
   report['slices'].append(dict(language=lang,polarity=pol,count=len(z),strict=sum(x['strict'] for x in z),normalized=sum(x['normalized'] for x in z),missedIds=[x['id'] for x in z if not x['normalized']]))
 (a.output_dir/'summary.json').write_text(json.dumps(report,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
