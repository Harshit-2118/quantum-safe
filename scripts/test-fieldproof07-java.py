"""FieldProof07 paired source-only Java challenge. Only trusted adapter executes."""
from __future__ import annotations
import argparse,base64,hashlib,importlib.util,inspect,json,pathlib,shlex,shutil,sys,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parent
C="javax.crypto.Cipher";TLS="javax.net.ssl.SSLContext";PARAM="javax.net.ssl.SSLParameters";ENGINE="javax.net.ssl.SSLEngine"
IMPORT='import javax.crypto.Cipher;\n'
JSSE='import javax.net.ssl.SSLContext;\nimport javax.net.ssl.SSLParameters;\nimport javax.net.ssl.SSLEngine;\n'
AES={"algorithm":"AES","mode":"GCM","padding":"NoPadding","providerSelection":"unspecified"}
def e(marker,api,family,role,certainty="definite",cfg=None,occ=1):
 return (marker,api,family,role,certainty,cfg or {},occ)
def c(id,source,expected,status="parsed",reason=None):
 return {"id":id,"source":source,"expected":expected,"status":status,"reason":reason}
CASES=[
 c("F07-J01",IMPORT+'class Case { static final String T="AES/GCM/NoPadding"; static final Cipher c=Cipher.getInstance(T); static { c.doFinal(data); } void run(){ c.doFinal(data); } }',
   [e('Cipher.getInstance(T)',C+".getInstance","AES","factory",cfg=AES),e('c.doFinal(data)',C+".doFinal","AES","operation",occ=1),e('c.doFinal(data)',C+".doFinal","AES","operation",occ=2)]),
 c("F07-J02",IMPORT+'class Case { static final Cipher c=Cipher.getInstance(T); static final String T="AES/GCM/NoPadding"; void run(){c.doFinal(data);} }',
   [e('Cipher.getInstance(T)',C+".getInstance","unknown","factory","unknown",{"algorithmStatus":"forward-reference"}),e('c.doFinal(data)',C+".doFinal","unknown","operation","unknown")]),
 c("F07-J03",IMPORT+'class Case { Cipher mutable=Cipher.getInstance("AES/GCM/NoPadding"); void run(){mutable.doFinal(data);} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=AES),e('mutable.doFinal(data)',"unknown","unknown","operation","unknown")]),
 c("F07-J04",IMPORT+'class Case { private final Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); void run(){c.doFinal(data);} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=AES),e('c.doFinal(data)',C+".doFinal","AES","operation")]),
 c("F07-J05",IMPORT+'class Case { static { Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); c.doFinal(data); } }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=AES),e('c.doFinal(data)',C+".doFinal","AES","operation")]),
 c("F07-J06",IMPORT+'class Case { Object c=flag?Cipher.getInstance("AES/GCM/NoPadding"):null; }',
   [],"partial","unsupported-class-initializer"),
 c("F07-J07",IMPORT+'class Outer { static class Cipher {static Object getInstance(String s){return null;}} void run(){Cipher.getInstance("AES/GCM/NoPadding");} } class Other {void run(){Cipher.getInstance("AES/GCM/NoPadding");}}',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=AES,occ=2)]),
 c("F07-J08",IMPORT+'class Outer { static final String T="AES/GCM/NoPadding"; static class Inner { void run(){Cipher.getInstance(T);} } }',
   [e('Cipher.getInstance(T)',C+".getInstance","AES","factory",cfg=AES)]),
 c("F07-J09",IMPORT+'class Case { void run(){ { class Cipher { static Object getInstance(String s){return null;} } Cipher.getInstance("AES/GCM/NoPadding"); } Cipher.getInstance("AES/GCM/NoPadding"); } }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=AES,occ=2)]),
 c("F07-J10",IMPORT+'class Case { void run(){new Object(){void f(){Cipher.getInstance("AES/GCM/NoPadding");}};} }',
   [],"partial","anonymous-class-unsupported"),
 c("F07-J11",IMPORT+'class Case { void run(){Cipher.getInstance("AES/GCM/NoPadding",7); Cipher.getInstance("AES/GCM/NoPadding",null);} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding",7)',C+".getInstance","unknown","factory","unknown",{"algorithmStatus":"unresolved-overload"}),
    e('Cipher.getInstance("AES/GCM/NoPadding",null)',C+".getInstance","unknown","factory","unknown",{"algorithmStatus":"unresolved-overload"})]),
 c("F07-J12",IMPORT+'class Case { void run(){Cipher.getInstance("AES/GCM/NoPadding",provider); Cipher.getInstance("AES/GCM/NoPadding","SYNTHETIC_PROVIDER");} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding",provider)',C+".getInstance","AES","factory","possible",{**AES,"providerSelection":"specified-unverified","providerOverload":"unknown"}),
    e('Cipher.getInstance("AES/GCM/NoPadding","SYNTHETIC_PROVIDER")',C+".getInstance","AES","factory",cfg={**AES,"providerSelection":"specified-unverified"})]),
 c("F07-J13",JSSE+'class Case { void run(){SSLContext ctx=SSLContext.getInstance("TLSv1.3"); SSLEngine engine=ctx.createSSLEngine("SYNTHETIC_HOST",443); SSLParameters p=engine.getSSLParameters(); p.setEndpointIdentificationAlgorithm("HTTPS"); p.setCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"}); p.setNeedClientAuth(true); engine.setSSLParameters(p); engine.setUseClientMode(true);} }',
   [e('SSLContext.getInstance("TLSv1.3")',TLS+".getInstance","TLS","factory",cfg={"protocol":"TLSv1.3"}),
    e('ctx.createSSLEngine("SYNTHETIC_HOST",443)',TLS+".createSSLEngine","TLS","factory-reference"),
    e('engine.getSSLParameters()',ENGINE+".getSSLParameters","TLS","factory-reference"),
    e('p.setEndpointIdentificationAlgorithm("HTTPS")',PARAM+".setEndpointIdentificationAlgorithm","TLS","configure",cfg={"endpointIdentification":"HTTPS"}),
    e('p.setCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"})',PARAM+".setCipherSuites","TLS","configure",cfg={"cipherSuites":["TLS_AES_128_GCM_SHA256"]}),
    e('p.setNeedClientAuth(true)',PARAM+".setNeedClientAuth","TLS","configure",cfg={"needClientAuth":True}),
    e('engine.setSSLParameters(p)',ENGINE+".setSSLParameters","TLS","configure",cfg={"parametersStatus":"bound-source"}),
    e('engine.setUseClientMode(true)',ENGINE+".setUseClientMode","TLS","configure",cfg={"clientMode":True})]),
 c("F07-J14",JSSE+'class Case { void run(){SSLParameters p=new SSLParameters(); p.setEndpointIdentificationAlgorithm(value); p.setEndpointIdentificationAlgorithm(""); p.setCipherSuites(new String[]{"SYNTHETIC_SUITE"}); p.setWantClientAuth(flag);} }',
   [e('new SSLParameters()',PARAM,"TLS","constructor"),
    e('p.setEndpointIdentificationAlgorithm(value)',PARAM+".setEndpointIdentificationAlgorithm","TLS","configure",cfg={"endpointIdentification":"unknown"}),
    e('p.setEndpointIdentificationAlgorithm("")',PARAM+".setEndpointIdentificationAlgorithm","TLS","configure",cfg={"endpointIdentification":"disabled"}),
    e('p.setCipherSuites(new String[]{"SYNTHETIC_SUITE"})',PARAM+".setCipherSuites","TLS","configure",cfg={"cipherSuitesStatus":"unknown"}),
    e('p.setWantClientAuth(flag)',PARAM+".setWantClientAuth","TLS","configure",cfg={"wantClientAuth":"unknown"})]),
 c("F07-J15",JSSE+'class Case { void run(){SSLContext ctx=SSLContext.getDefault(); SSLParameters p=ctx.getDefaultSSLParameters(); p.setProtocols(new String[]{"TLSv1.3"}); p=other(); p.setEndpointIdentificationAlgorithm("HTTPS");} }',
   [e('SSLContext.getDefault()',TLS+".getDefault","TLS","factory",cfg={"protocolStatus":"unknown"}),
    e('ctx.getDefaultSSLParameters()',TLS+".getDefaultSSLParameters","TLS","factory-reference"),
    e('p.setProtocols(new String[]{"TLSv1.3"})',PARAM+".setProtocols","TLS","configure",cfg={"protocols":["TLSv1.3"]}),
    e('p.setEndpointIdentificationAlgorithm("HTTPS")',"unknown","unknown","operation","unknown")]),
 c("F07-J16",'class SSLParameters {void setEndpointIdentificationAlgorithm(String v){}} class Case {void run(){SSLParameters p=new SSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");}}',[]),
 c("F07-J17",'import javax.annotation.processing.SupportedAnnotationTypes;\n@SupportedAnnotationTypes("*") class Probe { static { System.out.println("QS_NEVER_EXECUTE_SENTINEL"); } }',[]),
]
def rawfile(source):
 raw=source.encode();return hashlib.sha256(raw).hexdigest(),raw,source
def coordinate(source,idx):
 prefix=source[:idx];line=prefix.count("\n")+1;tail=prefix.rsplit("\n",1)[-1];return {"line":line,"column":len(tail.encode("utf-16-le"))//2+1}
def expected_rows(case):
 source=case["source"];rows=[]
 for marker,api,family,role,certainty,cfg,occ in case["expected"]:
  idx=-1
  for _ in range(occ):idx=source.index(marker,idx+1)
  rows.append({"start":coordinate(source,idx),"end":coordinate(source,idx+len(marker)),"api":api,"family":family,"role":role,"certainty":certainty,"configuration":cfg})
 return rows
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"))
def run_case(adapter,java,case):
 from collections import Counter
 result=adapter.scan([rawfile(case["source"])],[],{},java)
 file=result["files"][0];actual=[{k:r[k] for k in ("start","end","api","family","role","certainty","configuration")} for r in file["observations"]]
 expected=expected_rows(case);A=Counter(map(canonical,actual));E=Counter(map(canonical,expected))
 status_ok=file["status"]==case["status"] and (case["reason"] is None or case["reason"] in file["reasonCodes"])
 privacy=all(s not in canonical(result) for s in ("QS_NEVER_EXECUTE_SENTINEL","SYNTHETIC_PROVIDER","SYNTHETIC_HOST","SYNTHETIC_SUITE"))
 return {"id":case["id"],"state":"pass" if status_ok and A==E and privacy else "fail","status":file["status"],"expectedStatus":case["status"],"reasonCodes":file["reasonCodes"],
         "matchedCount":sum((A&E).values()),"expectedCount":sum(E.values()),"actualCount":sum(A.values()),"missing":[json.loads(x) for x,n in (E-A).items() for _ in range(n)],"extra":[json.loads(x) for x,n in (A-E).items() for _ in range(n)],"privacy":privacy}
def recovery(adapter,java):
 files=[rawfile(IMPORT+'class Case {void run(){Cipher.getInstance("AES/GCM/NoPadding");}}')]
 from unittest.mock import patch
 launch=adapter.subprocess.Popen
 attempts=[]
 def fail_once(argv,**kwargs):
  attempts.append(1)
  if len(attempts)==1:
   return launch([sys.executable,"-I","-S","-B","-c","raise SystemExit(7)"],**kwargs)
  return launch(argv,**kwargs)
 with patch.object(adapter.subprocess,"Popen",fail_once):
  supported="recover" in inspect.signature(adapter.scan).parameters
  obj=adapter.scan(files,[],{},java,**({"recover":True} if supported else {}))
  assert len(attempts)==2
  row=obj["files"][0];ok=obj["status"]=="partial" and row["status"]=="partial" and "worker-restart-after-invalid-response" in row["reasonCodes"] and len(row["observations"])==1
  return {"id":"F07-R01","state":"pass" if ok else "fail","status":obj["status"],"reasonCodes":row["reasonCodes"],"observations":len(row["observations"]),"mode":"native-jdk-second-attempt+trusted-failure-launcher","recoverySupported":supported}
def cancellation(adapter,java):
 files=[rawfile(IMPORT+'class Case {}')];calls=[];old=adapter.run_worker
 def fake(*a,**kw):calls.append(1);return "canceled",None
 adapter.run_worker=fake
 try:
  supported="recover" in inspect.signature(adapter.scan).parameters
  obj=adapter.scan(files,[],{},java,**({"recover":True} if supported else {}))
 finally:adapter.run_worker=old
 return {"id":"F07-R02","state":"pass" if obj["status"]=="canceled" and len(calls)==1 else "fail","status":obj["status"],"attempts":len(calls),"mode":"synthetic-supervisor"}
def partial(adapter,java):
 files=[rawfile(IMPORT+'class Case {void run(){Cipher.getInstance("AES/GCM/NoPadding");}}'),rawfile('class Broken { void run( }')]
 supported="recover" in inspect.signature(adapter.scan).parameters
 obj=adapter.scan(files,[],{},java,**({"recover":True} if supported else {}))
 rows=obj["files"];ok=obj["status"]=="partial" and rows[0]["status"]=="parsed" and len(rows[0]["observations"])==1 and rows[1]["status"]=="parse-error" and rows[1]["reasonCodes"]==["parse-error"]
 return {"id":"F07-R03","state":"pass" if ok else "fail","status":obj["status"],"fileStatuses":[r["status"] for r in rows],"reasonCodes":[r["reasonCodes"] for r in rows],"mode":"native-java"}
def main():
 p=argparse.ArgumentParser();p.add_argument("--adapter",type=pathlib.Path,default=ROOT/"java-depth-scan.py");p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location("fieldproof07_adapter",a.adapter);adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
 start=time.monotonic();results=[run_case(adapter,a.java,c) for c in CASES]+[recovery(adapter,a.java),cancellation(adapter,a.java),partial(adapter,a.java)]
 with a.output.open("x") as f:json.dump({"version":1,"results":results,"elapsedMs":round((time.monotonic()-start)*1000,1)},f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"pass":sum(x["state"]=="pass" for x in results),"total":len(results),"failed":[x["id"] for x in results if x["state"]!="pass"]}))
 return 0 if all(x["state"]=="pass" for x in results) else 2
if __name__=="__main__":raise SystemExit(main())
