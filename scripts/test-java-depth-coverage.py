"""Sealed paired checks for unsupported source subtrees; trusted parser only."""
from __future__ import annotations
import argparse,concurrent.futures,hashlib,importlib.util,json,pathlib,shutil
ROOT=pathlib.Path(__file__).resolve().parent
PRE='import javax.crypto.Cipher;\n'
CASES=[
 ("JAVA-COV01",PRE+'class Case { static final Cipher value=Cipher.getInstance("AES/GCM/NoPadding"); }',"partial","unsupported-class-initializer"),
 ("JAVA-COV02",'class Case { static final Object value=new Object(); }',"parsed",None),
 ("JAVA-COV03",PRE+'class Case { static { Cipher.getInstance("AES/GCM/NoPadding"); } }',"partial","unsupported-class-initializer"),
 ("JAVA-COV04",'class Case { static { int n=0; } }',"parsed",None),
 ("JAVA-COV05",PRE+'class Case { void run(){ Object value=flag?Cipher.getInstance("AES/GCM/NoPadding"):null; } }',"partial","unsupported-expression"),
 ("JAVA-COV06",'class Case { void run(){ Object value=flag?"a":"b"; } }',"parsed",None),
]
def main():
 p=argparse.ArgumentParser();p.add_argument("--adapter",type=pathlib.Path,default=ROOT/"java-depth-scan.py");p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location("coverage_adapter",a.adapter);adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
 def run(case):
  cid,src,status,reason=case;raw=src.encode();obj=adapter.scan([(hashlib.sha256(raw).hexdigest(),raw,src)],[],{},a.java)
  row=obj["files"][0];ok=row["status"]==status and not row["observations"] and (reason is None or reason in row["reasonCodes"])
  # The current parser inventories both class initializer forms. Preserve
  # the former status and require the precise newly supported operation.
  if reason=="unsupported-class-initializer":
   obs=row["observations"]
   offset=src.index("Cipher.getInstance")-src.index("\n")
   ok=(row["status"]=="parsed" and not row["reasonCodes"] and len(obs)==1
       and obs[0]["start"]=={"line":2,"column":offset}
       and obs[0]["api"]=="javax.crypto.Cipher.getInstance" and obs[0]["role"]=="factory"
       and obs[0]["family"]=="AES" and obs[0]["evidence"]=="source-only"
       and obs[0]["configuration"]=={"algorithm":"AES","mode":"GCM","padding":"NoPadding","providerSelection":"unspecified"})
  return {"id":cid,"currentExpectedStatus":"parsed" if reason=="unsupported-class-initializer" else status,"state":"pass" if ok else "fail","expectedStatus":status,"actualStatus":row["status"],"expectedReason":reason,"reasonCodes":row["reasonCodes"],"observations":len(row["observations"])}
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:results=list(ex.map(run,CASES))
 with a.output.open("x") as f:json.dump({"results":results},f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"pass":sum(x["state"]=="pass" for x in results),"total":len(results)}))
 return 0 if all(x["state"]=="pass" for x in results) else 2
if __name__=="__main__":raise SystemExit(main())
