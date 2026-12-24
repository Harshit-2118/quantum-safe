"""Fresh, source-first JVM parser and canonical-coordinate checks; no target execution."""
from __future__ import annotations
import hashlib,importlib.util,json,pathlib,re,shutil,sys,time,argparse
ROOT=pathlib.Path(__file__).resolve().parent
def load(path):
 s=importlib.util.spec_from_file_location("scanner",path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def coord(s,index):
 p=s[:index];parts=re.split(r"\r\n|\r|\n",p);return {"line":len(parts),"column":len(parts[-1].encode("utf-16-le"))//2+1}
MD="java.security.MessageDigest";C="javax.crypto.Cipher";SG="java.security.Signature";MAC="javax.crypto.Mac";TLS="javax.net.ssl.SSLContext";KP="java.security.KeyPairGenerator"
CASES=[]
def f(span,api,family,role="factory",certainty="definite",anchor=None,occ=1,config=None):
 return dict(span=span,api=api,family=family,role=role,certainty=certainty,anchor=anchor if anchor is not None else api.rsplit(".",1)[-1],occ=occ,config=config or {})
def add(id,src,rows,status="parsed",reason=None,group="all"):
 # Unique class names avoid false graph overlap, source coordinates explicitly recomputed.
 # No package prefix because leading BOM and line-break tests need original byte offsets.
 src=src.replace("class Case","class Case"+id.replace("-",""))
 CASES.append(dict(id=id,source=src,rows=rows,status=status,reason=reason,group=group))
def m(expr,imp="import java.security.MessageDigest; ",head="",args=""):
 return imp+"class Case {void f("+args+")throws Exception{"+head+expr+";}}"
def md(s,alg="SHA-256",certainty="definite",**kw):return f(s,MD+".getInstance",alg,certainty=certainty,**kw)
def unk(s):return md(s,"unknown","unknown")
add("59-01",m('MessageDigest.getInstance("SHA-256")',head='String s="𝄞"; '),[md('MessageDigest.getInstance("SHA-256")')])
add("59-02",m('MessageDigest.getInstance("SHA-256")',head='String s="é"; '),[md('MessageDigest.getInstance("SHA-256")')])
add("59-03",m('MessageDigest.getInstance(s)',head='String astral="𝄞"; ',args='String s'),[unk('MessageDigest.getInstance(s)')])
add("59-04","\ufeff"+m('MessageDigest.getInstance("SHA-256")'),[md('MessageDigest.getInstance("SHA-256")')],"partial","leading-bom-normalized")
add("59-05",m('MessageDigest.getInstance("SHA-256")',head='String s="\ufeff"; '),[md('MessageDigest.getInstance("SHA-256")')])
add("59-06","\ufeff\ufeff"+m('MessageDigest.getInstance("SHA-256")'),[],"parse-error","parse-error")
add("59-07",m('MessageDigest.\r\ngetInstance("SHA-256")'),[md('MessageDigest.\r\ngetInstance("SHA-256")')])
add("59-08",m('MessageDigest.\ngetInstance("SHA-512")'),[md('MessageDigest.\ngetInstance("SHA-512")',"SHA-512")])
add("59-09",m('MessageDigest.\r\ngetInstance(opaque)',args="String opaque"),[unk('MessageDigest.\r\ngetInstance(opaque)')])
add("59-10",m('java.security.\n MessageDigest.\n getInstance("SHA-256")',imp=""),[md('java.security.\n MessageDigest.\n getInstance("SHA-256")')])
add("59-11",m('other.\n MessageDigest.getInstance("SHA-256")',imp="",args="Object other"),[])
add("59-12",m('java.security.\n MessageDigest.\n getInstance("SHA-256")',imp="",args="Object java"),[])
add("59-13",m('getInstance("SHA-256")',imp="import static java.security.MessageDigest.getInstance; "),[md('getInstance("SHA-256")')])
add("59-14",'import static java.security.MessageDigest.getInstance; class Case {static Object getInstance(String x){return null;} void f(){getInstance("SHA-256");}}',[])
add("59-15",m('getInstance(x)',imp="import static java.security.MessageDigest.getInstance; import static javax.crypto.Mac.getInstance; ",args="String x"),[f("getInstance(x)","unknown","unknown",certainty="unknown",anchor="getInstance")])
expr='MessageDigest.getInstance("SHA-256")'
add("59-16",m(expr+"; "+expr),[md(expr),md(expr,occ=2)])
add("59-17",m(expr+'; MessageDigest.getInstance("SHA-512")'),[md(expr),md('MessageDigest.getInstance("SHA-512")',"SHA-512")])
add("59-18",m(expr+'; MessageDigest.getInstance(opaque)',args="String opaque"),[md(expr),unk("MessageDigest.getInstance(opaque)")])
add("59-19",m(expr+".digest()"),[md(expr),f(expr+".digest()",MD+".digest","SHA-256","digest")])
# The original first-run expected parsed. Unknown receiver invocation is
# intentionally partial, not complete; preserve that first receipt separately.
add("59-20",m(expr+".notADigest()"),[md(expr)],"partial","receiver-escape")
add("59-21",m("MessageDigest.getInstance(sel).digest()",args="String sel"),[unk("MessageDigest.getInstance(sel)"),f("MessageDigest.getInstance(sel).digest()",MD+".digest","unknown","digest","unknown")])
add("59-22",m('MessageDigest.getInstance("SHA-256","SYNTHETIC_PROVIDER")'),[md('MessageDigest.getInstance("SHA-256","SYNTHETIC_PROVIDER")',config={"providerSelection":"specified-unverified"})])
add("59-23",m("MessageDigest.getInstance(7)"),[unk("MessageDigest.getInstance(7)")])
add("59-24",m('MessageDigest.getInstance("SHA-256",p)',args='java.security.Provider p'),[md('MessageDigest.getInstance("SHA-256",p)',certainty="possible",config={"providerOverload":"unknown"})])
add("59-25",m("consume("+expr+")"),[md(expr)])
add("59-26",m("consume(\"MessageDigest.getInstance(\\\"SHA-256\\\")\")"),[])
add("59-27",m("consume(MessageDigest.getInstance(selector))",args="String selector"),[unk("MessageDigest.getInstance(selector)")])
# Distinct native source authority controls; authority never equals deployed provider.
add("60-01",m('MessageDigest.getInstance("SHA-384")'),[md('MessageDigest.getInstance("SHA-384")',"SHA-384")])
add("60-02",m('MessageDigest.getInstance("SHA-384")',imp="import sample.MessageDigest; "),[])
add("60-03",m('MessageDigest.getInstance(alg)',args="String alg"),[unk('MessageDigest.getInstance(alg)')])
def ciph(expr,imp="",head="",args=""):return m(expr,imp,head,args)
cipher='javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")'
add("60-04",ciph(cipher),[f(cipher,C+".getInstance","AES",config={"mode":"GCM","padding":"NoPadding"})])
add("60-05",ciph(cipher,args="Object javax"),[])
add("60-06",ciph("javax.crypto.Cipher.getInstance(x)",args="String x"),[f("javax.crypto.Cipher.getInstance(x)",C+".getInstance","unknown",certainty="unknown")])
add("60-07",m('MessageDigest.getInstance("SHA-384","SyntheticProvider")'),[md('MessageDigest.getInstance("SHA-384","SyntheticProvider")',"SHA-384",config={"providerSelection":"specified-unverified"})])
add("60-08",m('MessageDigest.getInstance("SHA-384",false)'),[unk('MessageDigest.getInstance("SHA-384",false)')])
add("60-09",m('MessageDigest.getInstance("SHA-384",p)',args="java.security.Provider p"),[md('MessageDigest.getInstance("SHA-384",p)',"SHA-384","possible",config={"providerOverload":"unknown","providerSelection":"specified-unverified"})])
# 60-10..12 are advanced KeyStore lane; use separate actual adapter later.
sg='Signature.getInstance("Ed25519")'; si="import java.security.Signature; "
add("60-13",m('s.initSign(key)',si,'Signature s='+sg+';',args="java.security.PrivateKey key"),[f(sg,SG+".getInstance","Ed25519"),f('s.initSign(key)',SG+".initSign","Ed25519","initialize",config={"purpose":"sign"})])
add("60-14",m('s.initVerify(key)',si,'Signature s='+sg+';',args="java.security.PublicKey key"),[f(sg,SG+".getInstance","Ed25519"),f('s.initVerify(key)',SG+".initVerify","Ed25519","initialize",config={"purpose":"verify"})])
add("60-15",m('s.initSign()',si,'Signature s='+sg+';'),[f(sg,SG+".getInstance","Ed25519"),f('s.initSign()',SG+".initSign","Ed25519","initialize","unknown",config={"operationStatus":"unresolved-overload"})])
mi="import javax.crypto.Mac; "; ma='Mac.getInstance("HmacSHA512")'
add("60-16",m("b.doFinal(data)",mi,"Mac a="+ma+"; Mac b=a;",args="byte[] data"),[f(ma,MAC+".getInstance","HMAC-SHA512"),f("b.doFinal(data)",MAC+".doFinal","HMAC-SHA512","mac")])
add("60-17",m("b.doFinal(data)",mi,"Mac a="+ma+"; Object b=new Object();",args="byte[] data"),[f(ma,MAC+".getInstance","HMAC-SHA512")])
add("60-18",m("b.doFinal(data)",mi,"Mac a="+ma+"; Mac b=a; opaque(b);",args="byte[] data"),[f(ma,MAC+".getInstance","HMAC-SHA512"),f("b.doFinal(data)","unknown","unknown","operation","unknown",anchor="doFinal")],"partial","receiver-escape")
ti="import javax.net.ssl.SSLContext; ";t='SSLContext.getInstance("TLSv1.2")'
add("60-19",m("c.init(null,null,null)",ti,"SSLContext c="+t+";"),[f(t,TLS+".getInstance","TLS",config={"protocol":"TLSv1.2"}),f("c.init(null,null,null)",TLS+".init","TLS","initialize")])
add("60-20",m("c.init(null,null)",ti,"SSLContext c="+t+";"),[f(t,TLS+".getInstance","TLS",config={"protocol":"TLSv1.2"}),f("c.init(null,null)",TLS+".init","TLS","initialize","unknown",config={"operationStatus":"unresolved-overload"})])
add("60-21",m("c.init(null,null,null)",ti,"SSLContext c=SSLContext.getInstance(proto);",args="String proto"),[f("SSLContext.getInstance(proto)",TLS+".getInstance","unknown",certainty="unknown"),f("c.init(null,null,null)",TLS+".init","unknown","initialize","unknown")])
# 60-22..24 trust manager initialization not supported as exact lifecycle in current parser.
ki="import java.security.KeyPairGenerator; ";k='KeyPairGenerator.getInstance("RSA")'
add("60-25",m("g.generateKeyPair()",ki,"KeyPairGenerator g="+k+";"),[f(k,KP+".getInstance","RSA"),f("g.generateKeyPair()",KP+".generateKeyPair","RSA","key-generation")])
add("60-26",m("g.generateKeyPair(1)",ki,"KeyPairGenerator g="+k+";"),[f(k,KP+".getInstance","RSA"),f("g.generateKeyPair(1)",KP+".generateKeyPair","RSA","key-generation","unknown",config={"operationStatus":"unresolved-overload"})])
add("60-27",m("g.generateKeyPair()",ki,"KeyPairGenerator g=KeyPairGenerator.getInstance(alg);",args="String alg"),[f("KeyPairGenerator.getInstance(alg)",KP+".getInstance","unknown",certainty="unknown"),f("g.generateKeyPair()",KP+".generateKeyPair","unknown","key-generation","unknown")])
# Generic factory only binds an exact declared return type and selected static implementation.
gc='import javax.crypto.Cipher; class Case {static <T> Cipher make(T unused)throws Exception{return Cipher.getInstance("AES/GCM/NoPadding");} void f()throws Exception{make("ignored").doFinal(new byte[0]);}}'
gp='Cipher.getInstance("AES/GCM/NoPadding")';go='make("ignored").doFinal(new byte[0])'
add("13-05",gc,[f(gp,C+".getInstance","AES"),f(go,C+".doFinal","AES","operation","possible")])
add("JV-GENERIC-TWIN",gc.replace("Cipher make","Object make"),[f(gp,C+".getInstance","AES"),f(go,"unknown","unknown","operation","unknown",anchor="doFinal")])
add("JV-SHADOW-HELPER",gc.replace("T unused","T Cipher"),[f(go,"unknown","unknown","operation","unknown",anchor="doFinal")])
add("JV-METHOD-TYPE-SHADOW", "import java.security.MessageDigest; class Case {<MessageDigest> void f(){MessageDigest.getInstance(\"SHA-256\");}}",[])
add("JV-CLASS-TYPE-SHADOW", "import java.security.MessageDigest; class Case<MessageDigest> {void f(){MessageDigest.getInstance(\"SHA-256\");}}",[])
add("JV-ESCAPED-RECEIVER", m("d.opaque()",head="MessageDigest d="+expr+";"), [md(expr)],"partial","receiver-escape")
add("JV-GENERIC-CONFLICT",gc.replace("void f()", 'static Cipher make(String unused)throws Exception{return Cipher.getInstance("AES/GCM/NoPadding");} void f()'),[f(gp,C+".getInstance","AES"),f(gp,C+".getInstance","AES",occ=2),f(go,"unknown","unknown","operation","unknown",anchor="doFinal")])
# Unicode-translated method token lacks an exact raw token; anchor must be null rather than invented.
add("JV-ESCAPED-NAME",m('MessageDigest.getInst\\u0061nce("SHA-256")'),[md('MessageDigest.getInst\\u0061nce("SHA-256")',anchor="")])
def locate(src,expected):
 i=-1
 for _ in range(expected["occ"]):i=src.index(expected["span"],i+1)
 # AST canonical callee ends at exact member token before invocation paren.
 # For chained invocations choose last matching method token in span.
 a=expected["anchor"]; span=expected["span"]
 off=span.rfind(a+"(") if a else -1
 return coord(src,i),coord(src,i+len(span)),coord(src,i+off) if off>=0 else None
def check(case,row,canonical):
 if row["status"]!=case["status"] or (case["reason"] and case["reason"] not in row["reasonCodes"]):return False
 obs=row["observations"];remaining=list(obs)
 if len(obs)!=len(case["rows"]):return False
 for e in case["rows"]:
  a,b,anchor=locate(case["source"],e)
  match=next((r for r in remaining if all(r.get(k)==e[k] for k in ("api","family","role","certainty")) and r["start"]==a and r["end"]==b and (not canonical or "canonicalAnchor" in r and r["canonicalAnchor"]==anchor) and all(r.get("configuration",{}).get(k)==v for k,v in e["config"].items())),None)
  if match is None:return False
  remaining.remove(match)
 return not remaining and "SYNTHETIC_PROVIDER" not in json.dumps(row) and "SyntheticProvider" not in json.dumps(row)
def main():
 p=argparse.ArgumentParser();p.add_argument("--scanner",type=pathlib.Path,default=ROOT.parent);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
 J=load(a.scanner/"scripts/java-depth-scan.py");java=shutil.which("java")
 files=[(hashlib.sha256(c["source"].encode()).hexdigest(),c["source"].encode(),c["source"]) for c in CASES]
 import inspect
 supported="canonical_anchors" in inspect.signature(J.scan).parameters
 begin=time.monotonic()
 obj=J.scan(files,[],{},java,**({"canonical_anchors":True} if supported else {}))
 results=[]
 for c,r in zip(CASES,obj["files"]):
  canonical=c["id"].startswith("59-") or c["id"]=="JV-ESCAPED-NAME"
  ok=check(c,r,canonical)
  results.append({"id":c["id"],"state":"pass" if ok else "fail","status":r["status"],"expectedStatus":c["status"],"reasonCodes":r["reasonCodes"],"observations":r["observations"],"sourceSha256":r["sha256"],"anchorMode":supported})
 result={"version":1,"mode":"native JDK source-only parser","duration":time.monotonic()-begin,"passed":sum(r["state"]=="pass" for r in results),"failed":sum(r["state"]=="fail" for r in results),"results":results}
 a.output.write_text(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n")
 print(json.dumps({k:v for k,v in result.items() if k!="results"}|{"failIds":[r["id"] for r in results if r["state"]=="fail"]},sort_keys=True))
 return int(result["failed"]>0)
if __name__=="__main__":raise SystemExit(main())
