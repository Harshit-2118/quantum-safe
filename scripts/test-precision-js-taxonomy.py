"""Pure role projection and negative controls; no parser credit."""
import json,runpy
from pathlib import Path
module=runpy.run_path(str(Path(__file__).resolve().with_name("precision-js-taxonomy.py")))
mapping=module["map_row"]
project=module["exact_projection"]
rows=[]
def check(id,callee,rule,op,family,role,status="mapped",evidence="bound"):
 out=mapping(dict(callee=callee,rule=rule,operation=op,evidence=evidence))
 assert (out["status"],out["family"],out["role"])==(status,family,role),id
 rows.append({"id":"PRECISION-TAX-"+id,"state":"pass","fidelity":"pure-taxonomy"})
check("HMAC-sha256","node:crypto.createHmac","SHA-256",None,"hmac","mac")
check("HMAC-sha1","node:crypto.createHmac","HMAC-SHA1",None,"hmac","mac")
check("wrong-HMAC-rule-on-hash","node:crypto.createHash","HMAC-SHA1",None,None,None,"unresolved")
check("wrong-hash-rule-on-HMAC","node:crypto.createHmac","SHA-1",None,None,None,"unresolved")
check("hash-sha256","node:crypto.createHash","SHA-256",None,"hash","digest")
check("verify-setup","node:crypto.createVerify","Signature API","verification-configuration","signature","initialize-verify")
check("verify-terminal","node:crypto.verify","Signature API","verification","signature","verify")
check("verify-role-conflict","node:crypto.createVerify","Signature API","verification",None,None,"unresolved")
check("Node-AES-init","node:crypto.createCipheriv","AES-GCM","aead-configuration","cipher","initialize-encrypt")
check("Node-AES-update","node:crypto.Cipheriv.update","AES-GCM","encryption","cipher","update")
check("Node-AES-final","node:crypto.Cipheriv.final","AES-GCM","aead-configuration","cipher","finalize")
check("Node-AES-tag-supply","node:crypto.Decipheriv.setAuthTag","AES-GCM","aead-configuration","cipher","tag-supply")
check("WebCrypto-keygen","webcrypto.subtle.generateKey","AES-GCM","symmetric-key-generation","key-generation","key-generation")
check("WebCrypto-encrypt","webcrypto.subtle.encrypt","AES-GCM","encryption","cipher","encrypt")
check("WebCrypto-decrypt","webcrypto.subtle.decrypt","AES-GCM","decryption","cipher","decrypt")
check("WebCrypto-role-conflict","webcrypto.subtle.generateKey","AES-GCM","encryption",None,None,"unresolved")
check("text-only","node:crypto.createHmac","SHA-256",None,None,None,"text-only","text")
check("foreign-lookalike","foreign.createVerify","Signature API","verification-configuration",None,None,"unresolved")
check("missing-role","node:crypto.createVerify","Signature API",None,None,None,"unresolved")
for id,row,want in [
 ("extended-HMAC",dict(callee="node:crypto.createHmac",rule="SHA-256",operation=None,evidence="bound"),("HMAC-SHA256","mac","node:crypto","mapped")),
 ("qualified-HMAC",dict(callee="node:crypto.createHmac",rule="HMAC-SHA1",operation=None,evidence="bound",conditional=True,callChains=[[{"line":8}]]),("HMAC-SHA1","mac","node:crypto","caller-qualified-alternative")),
 ("extended-verify",dict(callee="node:crypto.createVerify",rule="Signature API",operation="verification-configuration",evidence="bound"),("Signature API","verification-configuration","node:crypto","mapped")),
 ("extended-WebCrypto",dict(callee="webcrypto.subtle.generateKey",rule="AES-GCM",operation="symmetric-key-generation",evidence="bound"),("AES-GCM","symmetric-key-generation","webcrypto.subtle","mapped")),
 ("no-callee-receipt",dict(callee=None,rule="SHA-256",operation=None,evidence="bound"),(None,None,None,"unresolved")),
]:
 out=project(row);assert (out["exactFamily"],out["exactRole"],out["exactProvider"],out["status"])==want,id
 rows.append({"id":"PRECISION-TAX-"+id,"state":"pass","fidelity":"pure-taxonomy"})
print(json.dumps({"rows":rows,"summary":{"pass":len(rows),"fail":0,"skip":0},"nativeParserCredit":0},sort_keys=True))
