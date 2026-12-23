"""Protocol-double checks by default; optional future actual compiler replay only with explicit trusted GOROOT."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,pathlib,shlex,subprocess,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("go_scaffold",ROOT/"go-depth-scan.py");adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
PLAN=ROOT/"fixtures/fieldproof07-go-labels.json"
def files_for(case):
 raw=case["source"].encode();assert hashlib.sha256(raw).hexdigest()==case["sha256"];return [(case["sha256"],raw,case["platformHint"])]
def response(case):
 return {"version":1,"status":"parsed","files":[{"ordinal":1,"sha256":case["sha256"],"status":"parsed","reasonCodes":[],"observations":case["expected"]}]}
def main():
 p=argparse.ArgumentParser();p.add_argument("--output",type=pathlib.Path,required=True);p.add_argument("--native-go-root",type=pathlib.Path);p.add_argument("--case");a=p.parse_args()
 plan=json.loads(PLAN.read_bytes());cases=plan["cases"];rows=[]
 def record(id,mode,fn):
  try:ok,detail=fn();rows.append({"id":id,"mode":mode,"state":"pass" if ok else "fail","detail":detail})
  except Exception:rows.append({"id":id,"mode":mode,"state":"fail","detail":"unexpected-error"})
 files=files_for(cases[0])
 def unavailable():
  obj=adapter.scan(files,None);return obj["status"]=="parser-unavailable" and obj["coverage"]["requestedFiles"]==1 and obj["coverage"]["unavailableFiles"]==1 and obj["coverage"]["observations"]==0,obj["coverage"]
 record("F07-GT01","actual-host-missing-compiler-no-native",unavailable)
 def not_board_game():
  calls=[];old=adapter.run
  def fake(*args,**kwargs):calls.append(1);return "nonzero",None
  adapter.run=fake
  try:obj=adapter.scan(files,pathlib.Path("/usr"))
  finally:adapter.run=old
  return obj["status"]=="parser-unavailable" and len(calls)==0,{"status":obj["status"],"executedProbeCommands":len(calls)}
 record("F07-GT02","host-genuine-layout-preflight-no-native",not_board_game)
 def fake_status(status):
  old=adapter.native
  adapter.native=lambda *args,**kw:(status,None)
  try:obj=adapter.scan(files,None)
  finally:adapter.native=old
  return obj["status"]==status and obj["coverage"]["partialFiles"]==1 and not obj["files"][0]["observations"],obj["status"]
 record("F07-GT03","protocol-double",lambda:fake_status("timeout"))
 record("F07-GT04","protocol-double",lambda:fake_status("invalid-response"))
 def valid_and_privacy():
  case=cases[2];files=files_for(case);good=response(case);adapter.validate(good,files)
  bad=json.loads(json.dumps(good));bad["files"][0]["observations"][0]["configuration"]["ServerName"]="SYNTHETIC_SERVER"
  forged=json.loads(json.dumps(good));forged["files"][0]["rawPath"]="private"
  for obj in (bad,forged):
   try:adapter.validate(obj,files);return False,"unsafe response accepted"
   except (ValueError,KeyError,TypeError):pass
  return True,"only closed configuration/source-safe schema"
 record("F07-GT05","protocol-double-validator",valid_and_privacy)
 def identity_span():
  case=cases[10];files=files_for(case);good=response(case);adapter.validate(good,files)
  wrong=json.loads(json.dumps(good));wrong["files"][0]["sha256"]="a"*64
  duplicate=json.loads(json.dumps(good));duplicate["files"].append(duplicate["files"][0])
  span=json.loads(json.dumps(good));span["files"][0]["observations"][0]["start"]["column"]+=1
  for obj in (wrong,duplicate,span):
   try:adapter.validate(obj,files);return False,"forged identity/span accepted"
   except (ValueError,KeyError,TypeError):pass
  return True,"cross-request digest, duplicate ordinal and UTF16 mismatch rejected"
 record("F07-GT06","protocol-double-validator",identity_span)
 def filename_hint():
  case=cases[8];old=adapter.native;adapter.native=lambda *args,**kw:("response",response(case))
  try:obj=adapter.scan(files_for(case),None)
  finally:adapter.native=old
  return obj["status"]=="partial" and "platform-filename-unknown" in obj["files"][0]["reasonCodes"],obj["status"]
 record("F07-GT07","protocol-double",filename_hint)
 def cli():
  case=cases[0]
  with tempfile.TemporaryDirectory(prefix="qs-go-scaffold-test-") as td:
   d=pathlib.Path(td);root=d/"input";root.mkdir();source=root/"Case.go";source.write_bytes(case["source"].encode())
   manifest=d/"approved.json";manifest.write_text(json.dumps({"version":1,"files":[{"path":"Case.go","sha256":case["sha256"]}]}))
   output=d/"result.json";argv=[sys.executable,"-I","-S","-B",str(ROOT/"go-depth-scan.py"),"--manifest",str(manifest),"--data-root",str(root),"--output",str(output)]
   disabled=subprocess.run(argv,capture_output=True,timeout=5)
   if disabled.returncode==0 or output.exists():return False,"opt-in failed"
   enabled=subprocess.run(argv+["--enable-go-source"],capture_output=True,timeout=5)
   if enabled.returncode!=2 or not output.exists():return False,"unavailable report missing"
   result=json.loads(output.read_text())
   if result["status"]!="parser-unavailable" or "Case.go" in output.read_text():return False,"coverage/privacy mismatch"
   manifest.write_text(json.dumps({"version":1,"files":[{"path":"../Case.go","sha256":case["sha256"]}]}))
   other=d/"bad.json";bad=subprocess.run(argv[:-1]+[str(other),"--enable-go-source"],capture_output=True,timeout=5)
   return bad.returncode==1 and not other.exists(),{"disabledExit":disabled.returncode,"unavailableExit":enabled.returncode,"traversalExit":bad.returncode}
 record("F07-GT08","actual-host-cli-unavailable-no-native",cli)
 def deadline():
  with tempfile.TemporaryDirectory(prefix="qs-go-host-") as td:
   status,_=adapter.run([sys.executable,"-I","-S","-B","-c","import time;time.sleep(2)"],td,{"LANG":"C.UTF-8"},b"",.02)
  return status=="timeout",status
 record("F07-GT09","trusted-host-process-double",deadline)
 def frame():
  payload=adapter.encode(files)
  return payload.startswith(b"QSGO/1\t1\nF\t1\t") and payload.endswith(b"\nEND\n") and len(payload)<512,"versioned bounded framing"
 record("F07-GT10","host-encoder",frame)
 native=[]
 if a.native_go_root:
  for case in cases:
   if a.case and case["id"]!=a.case:continue
   obj=adapter.scan(files_for(case),a.native_go_root);row=obj["files"][0]
   ok=row["status"]==case["status"] and row["reasonCodes"]==case["reasonCodes"] and row["observations"]==case["expected"]
   native.append({"id":case["id"],"state":"pass" if ok else "skip" if obj["status"]=="parser-unavailable" else "fail","status":obj["status"],"observations":len(row["observations"])})
 else:
  native=[{"id":case["id"],"state":"skip","reason":"genuine Go compiler unavailable; uncompiled source scaffold, no native credit"} for case in cases]
 body={"version":1,"scope":"Go host protocol doubles, actual unavailable-tool CLI; no compiled Go adapter in this environment","labelPlanSha256":hashlib.sha256(PLAN.read_bytes()).hexdigest(),"hostResults":rows,"nativeResults":native}
 with a.output.open("x") as f:json.dump(body,f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"hostPass":sum(x["state"]=="pass" for x in rows),"hostTotal":len(rows),"nativePass":sum(x["state"]=="pass" for x in native),"nativeSkipped":sum(x["state"]=="skip" for x in native)}))
 return 0 if all(x["state"]=="pass" for x in rows) and not any(x["state"]=="fail" for x in native) else 2
if __name__=="__main__":raise SystemExit(main())
