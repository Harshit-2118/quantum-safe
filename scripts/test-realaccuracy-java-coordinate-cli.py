"""Native actual CLI multi-file coordinate and repeated-site controls.

Generated inert source only, no target execution. Display coordinates refer
to full invocation starts; canonical anchors to selected member spellings.
"""
import argparse,hashlib,json,pathlib,re,subprocess,sys,tempfile,time
P=pathlib.Path
def pos(s,n):
 p=re.split(r'\r\n|\r|\n',s[:n]);return {'line':len(p),'column':len(p[-1].encode('utf-16-le'))//2+1}
def scope(s,site,member,occurrence):
 idx=-1
 for _ in range(occurrence):idx=s.index(site,idx+1)
 return [pos(s,idx),pos(s,idx+len(site)),pos(s,idx+site.rfind(member))]
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=P,default=P(__file__).resolve().parents[1]);p.add_argument('--output',type=P,required=True);a=p.parse_args()
 call='MessageDigest.getInstance("SHA-256")';chain=call+'.digest()'
 s1='import java.security.MessageDigest;\r\nclass Repeated { void f()throws Exception {\tString t="é😀"; '+call+'; '+call+'; } }'
 s2='import java.security.MessageDigest;\nclass Chained { void f()throws Exception{\n\t'+chain+';\n} }'
 sources=[s1,s2];wanted=[[scope(s1,call,'getInstance',1),scope(s1,call,'getInstance',2)],[scope(s2,call,'getInstance',1),scope(s2,chain,'digest',1)]]
 rows=[];start=time.monotonic()
 with tempfile.TemporaryDirectory(prefix='qs-realaccuracy-java-cli-') as td:
  root=P(td);data=root/'data';data.mkdir();files=[]
  for i,s in enumerate(sources,1):
   b=s.encode('utf8');name=f'generated{i}.java';(data/name).write_bytes(b);files.append({'path':name,'sha256':hashlib.sha256(b).hexdigest()})
  manifest=root/'approved.json';manifest.write_text(json.dumps({'version':1,'files':files}))
  out=root/'result.json';q=subprocess.run([sys.executable,'-I','-S','-B',str(a.scanner/'scripts/java-depth-scan.py'),'--enable-java-source','--canonical-anchors','--manifest',str(manifest),'--data-root',str(data),'--output',str(out)],capture_output=True,timeout=30)
  content=out.read_bytes() if out.is_file() else b'';obj=json.loads(content) if content else {}
  rr=obj.get('files',[])
  eq=lambda xs,ys:sorted(xs,key=lambda x:json.dumps(x,sort_keys=True))==sorted(ys,key=lambda x:json.dumps(x,sort_keys=True))
  for i,w in enumerate(wanted):
   r=rr[i] if len(rr)==len(wanted) else {};obs=r.get('observations',[])
   projections=[[x['start'],x['end'],x['canonicalAnchor']] for x in obs]
   ok=q.returncode==0 and obj.get('version')==2 and r.get('status')=='parsed' and r.get('sha256')==files[i]['sha256'] and eq(w,projections) and all(x['evidence']=='source-only' for x in obs)
   rows.append({'id':['JCLI-REPEATED-UNICODE-CRLF','JCLI-CHAINED-UTF16'][i],'state':'pass' if ok else 'fail','expected':w,'observed':{'receiptStatus':r.get('status'),'exit':q.returncode,'positions':projections,'sourceSha256':r.get('sha256')}})
  private=all(k not in content for k in [b'generated1.java', b'generated2.java', 'é😀'.encode()])
  rows.append({'id':'JCLI-SERIALIZED-PRIVACY','state':'pass' if q.returncode==0 and private else 'fail','expected':'actual v2 CLI omits source names and harmless Unicode literal','observed':{'exit':q.returncode,'absent':private}})
 receipt={'version':1,'mode':'native actual Java CLI consumer','duration':round(time.monotonic()-start,3),'results':rows,'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)}
 a.output.write_text(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n');print(json.dumps({k:v for k,v in receipt.items() if k!='results'}|{'failIds':[r['id'] for r in rows if r['state']=='fail']}))
 return bool(receipt['fail'])
if __name__=='__main__':raise SystemExit(main())
