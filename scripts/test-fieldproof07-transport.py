"""FieldProof07 host-transport and parser-only controls, no target execution."""
from __future__ import annotations
import argparse,hashlib,importlib.util,inspect,json,pathlib,shlex,shutil,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parent
def load(path):
 spec=importlib.util.spec_from_file_location("fieldproof07_transport_adapter",path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def rawfile(source):
 raw=source.encode();return hashlib.sha256(raw).hexdigest(),raw,source
def main():
 p=argparse.ArgumentParser();p.add_argument("--adapter",type=pathlib.Path,default=ROOT/"java-depth-scan.py");p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True);p.add_argument("--host-only",action="store_true");a=p.parse_args()
 adapter=load(a.adapter);files=[rawfile('class Case {}')];rows=[]
 def record(id,mode,fn):
  try:ok,detail=fn();rows.append({"id":id,"mode":mode,"state":"pass" if ok else "fail","detail":detail})
  except (Exception,KeyboardInterrupt):rows.append({"id":id,"mode":mode,"state":"fail","detail":"unexpected-error"})
 def audit():
  source=adapter.WORKER.read_text()
  ok=all(x in source for x in ('task.parse()','"-proc:none"','"-implicit:none"','SimpleJavaFileObject','mem:///Unit-')) and all(x not in source for x in ('task.analyze(','task.generate(','task.call(','Class.forName(','Runtime.getRuntime().exec('))
  return ok,"trusted worker fixed parse-only API and in-memory source"
 record("F07-T01","static-source-audit",audit)
 def cap(code):
  from unittest.mock import patch
  launch=adapter.subprocess.Popen
  # Exercise the real supervisor and pipes without requiring a POSIX shell.
  def trusted_child(argv,**kwargs):
   return launch([sys.executable,"-I","-S","-B","-c",code],**kwargs)
  with patch.object(adapter.subprocess,"Popen",trusted_child):
   obj=adapter.scan(files,[],{},sys.executable)
  return obj["status"]=="invalid-response" and obj["coverage"]["observations"]==0,obj["status"]
 record("F07-T02","trusted-supervisor-test-double",lambda:cap('import sys;sys.stdout.buffer.write(b"x"*(2*1024*1024+8192))'))
 record("F07-T03","trusted-supervisor-test-double",lambda:cap('print("["*2000+"]"*2000)'))
 def identity():
  sha=files[0][0];other=rawfile('class Other {}')
  obj={"version":1,"status":"parsed","files":[{"ordinal":1,"sha256":sha,"status":"parsed","reasonCodes":[],"observations":[]}]}
  duplicate={**obj,"files":[obj["files"][0],obj["files"][0]]}
  checks=[]
  for x,expected in ((obj,[other]),(duplicate,files)):
   try:adapter.validate_response(x,expected);checks.append(False)
   except (ValueError,TypeError,KeyError):checks.append(True)
  return all(checks),"cross-request digest and duplicate ordinal rejected"
 record("F07-T04","host-validator",identity)
 def conf():
  s='class Case {void f(){x();}}';f=rawfile(s)
  obj={"version":1,"status":"parsed","files":[{"ordinal":1,"sha256":f[0],"status":"parsed","reasonCodes":[],"observations":[
   {"start":{"line":1,"column":22},"end":{"line":1,"column":25},"family":"AES","api":"javax.crypto.Cipher.getInstance","role":"factory","certainty":"definite","evidence":"source-only","context":"application-or-unknown","configuration":{"endpointIdentification":"HTTPS"}}]}]}
  try:adapter.validate_response(obj,[f]);return False,"cross-api config accepted"
  except (ValueError,TypeError,KeyError):return True,"cross-api configuration rejected"
 record("F07-T05","host-validator",conf)
 def timeout_cap():
  calls=[];old=adapter.run_worker
  def fake(*args,**kwargs):calls.append(1);return "parser-unavailable",None
  adapter.run_worker=fake
  try:
   try:adapter.scan(files,[],{},a.java,timeout=16);rejected=False
   except ValueError:rejected=True
  finally:adapter.run_worker=old
  return rejected and not calls,{"rejected":rejected,"attempts":len(calls)}
 record("F07-T06","synthetic-supervisor",timeout_cap)
 def failed_restart():
  calls=[];old=adapter.run_worker
  def fake(*args,**kwargs):calls.append(1);return ("timeout" if len(calls)==1 else "invalid-response"),None
  adapter.run_worker=fake
  try:
   supported="recover" in inspect.signature(adapter.scan).parameters
   obj=adapter.scan(files,[],{},a.java,**({"recover":True} if supported else {}))
  finally:adapter.run_worker=old
  row=obj["files"][0]
  return obj["status"]=="invalid-response" and len(calls)==2 and set(row["reasonCodes"])=={"invalid-response","worker-restart-after-timeout","worker-restart-failed"} and not row["observations"],{"status":obj["status"],"reasons":row["reasonCodes"],"attempts":len(calls)}
 record("F07-T07","synthetic-supervisor",failed_restart)
 def unavailable():
  calls=[];old=adapter.run_worker
  def fake(*args,**kwargs):calls.append(1);return "parser-unavailable",None
  adapter.run_worker=fake
  try:
   supported="recover" in inspect.signature(adapter.scan).parameters
   obj=adapter.scan(files,[],{},a.java,**({"recover":True} if supported else {}))
  finally:adapter.run_worker=old
  return obj["status"]=="parser-unavailable" and len(calls)==1 and obj["coverage"]["unavailableFiles"]==1,{"status":obj["status"],"attempts":len(calls)}
 record("F07-T08","synthetic-supervisor",unavailable)
 if not a.host_only:
  def processor():
   source='''import javax.annotation.processing.*;
import javax.lang.model.element.TypeElement;
import java.util.Set;
@SupportedAnnotationTypes("*") class Probe extends AbstractProcessor {
 static { System.out.println("QS_PROCESSOR_NEVER_RUN"); }
 public boolean process(Set<? extends TypeElement> types,RoundEnvironment env){ throw new AssertionError("QS_PROCESSOR_NEVER_RUN"); }
}
class Target { @Deprecated void f(){} }
'''
   obj=adapter.scan([rawfile(source)],[],{},a.java)
   return obj["status"] in {"parsed","partial"} and obj["coverage"]["observations"]==0 and "QS_PROCESSOR_NEVER_RUN" not in json.dumps(obj),{"status":obj["status"],"observations":obj["coverage"]["observations"]}
  record("F07-T09","native-java-parse-source-only+sentinel",processor)
 with a.output.open("x") as f:json.dump({"results":rows},f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"pass":sum(x["state"]=="pass" for x in rows),"total":len(rows),"failed":[x["id"] for x in rows if x["state"]!="pass"]}))
 return 0 if all(x["state"]=="pass" for x in rows) else 2
if __name__=="__main__":raise SystemExit(main())
