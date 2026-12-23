"""Pure additive receipt projection controls, no parser credit."""
import json,runpy
from pathlib import Path
project=runpy.run_path(str(Path(__file__).resolve().with_name("precision-js-taxonomy.py")))["exact_projection"]
rows=[]
def test(id,callee,rule,operation,marker,algorithm_status,want,evidence="bound"):
 row={"callee":callee,"rule":rule,"operation":operation,"webcryptoHmac":marker,"algorithmStatus":algorithm_status,"evidence":evidence}
 got=project(row);actual=(got["exactFamily"],got["exactRole"],got["exactProvider"])
 good=actual==want
 rows.append({"id":"FP04-WEB-TAX-"+id,"state":"pass" if good else "fail","expected":want,"actual":actual,"mode":"pure-taxonomy"})
test("GENERATE","webcrypto.subtle.generateKey","SHA-256","symmetric-key-generation",True,"known-family",("HMAC-SHA256","symmetric-key-generation","webcrypto.subtle"))
test("SIGN","webcrypto.subtle.sign","SHA-256","signing",True,"known-family",("HMAC-SHA256","mac-signing","webcrypto.subtle"))
test("VERIFY","webcrypto.subtle.verify","SHA-512","verification",True,"known-family",("HMAC-SHA512","mac-verification","webcrypto.subtle"))
test("DIGEST","webcrypto.subtle.digest","SHA-256",None,False,"known-family",("SHA-256","digest","webcrypto.subtle"))
test("NO-MARKER","webcrypto.subtle.sign","SHA-256","signing",False,"known-family",(None,None,None))
test("WRONG-ROLE","webcrypto.subtle.sign","SHA-256","verification",True,"known-family",(None,None,None))
test("UNKNOWN-FAMILY","webcrypto.subtle.verify","SHA-256","verification",True,"unresolved-key-type",(None,None,None))
test("TEXT","webcrypto.subtle.sign","SHA-256","signing",True,"known-family",(None,None,None),"text")
test("MARKER-ON-DIGEST","webcrypto.subtle.digest","SHA-256",None,True,"known-family",(None,None,None))
summary={s:sum(r["state"]==s for r in rows) for s in ("pass","fail","skip")}
print(json.dumps({"summary":summary,"rows":rows,"nativeParserCredit":0},sort_keys=True))
raise SystemExit(1 if summary["fail"] else 0)
