"""Native CPython source-only consumer flow; never executes fixture text."""
import ast, hashlib, json, pathlib, runpy, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
H="import hmac as hm\n"
K="import hashlib as hd\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM as cipher\n"
MAC="hm.digest(key,msg,'sha256')"
KDF="hd.pbkdf2_hmac('sha256',password,salt,200000)"
cases=[]
def add(id,s,callee="hmac.digest",marker=None):
    cases.append((id,s,callee,marker))
add("MAC-ADJ-P",H+f"tag={MAC}\nvalid=hm.compare_digest(tag,expected)\n",marker="consumer-mac-comparison")
add("MAC-ADJ-MUT",H+f"proof={MAC}\nvalid=hm.compare_digest(expected,proof)\n",marker="consumer-mac-comparison")
add("MAC-COPY-P",H+f"tag={MAC}\nproof=tag\nvalid=hm.compare_digest(expected,proof)\n",marker="consumer-mac-comparison")
add("MAC-OWNER-N",H+f"tag={MAC}\nvalid=unbound.compare_digest(tag,expected)\n")
add("MAC-SHADOW-N",H+f"hm={MAC}\nvalid=hm.compare_digest(hm,expected)\n")
add("MAC-REPLACE-N",H+f"tag={MAC}\ntag=other\nvalid=hm.compare_digest(tag,expected)\n")
add("MAC-DYNAMIC-U",H+f"tag={MAC}\nvalid=hm.compare_digest(tag,*args)\n")
add("MAC-DELAY-U",H+f"tag={MAC}\ndef later():return hm.compare_digest(tag,expected)\n")
add("MAC-CALL-U",H+f"tag={MAC}\nopaque(hm)\nvalid=hm.compare_digest(tag,expected)\n")
add("MAC-BRANCH-U",H+f"tag={MAC}\nif flag:valid=hm.compare_digest(tag,expected)\n")
add("MAC-INLINE-P",H+f"valid=hm.compare_digest({MAC},expected)\n",marker="consumer-mac-comparison")
add("MAC-DUP-N",H+f"tag={MAC}\nvalid=hm.compare_digest(tag,tag)\n")
add("MAC-SIBLING-N",H+f"tag={MAC}\nvalid=hm.compare_digest(tag,other())\n")
add("MAC-COPY-SHADOW-N",H+f"tag={MAC}\nhm=tag\nvalid=hm.compare_digest(hm,expected)\n")
add("MAC-LOCAL-P",H+f"def check():\n tag={MAC}\n return hm.compare_digest(tag,expected)\ncheck()\n",marker="consumer-mac-comparison")
add("MAC-LOCAL-SHADOW-N",H+f"def check(verify):\n tag={MAC}\n return verify(tag,expected)\ncheck(opaque)\n")
add("KDF-ADJ-P",K+f"derived={KDF}\nobj=cipher(derived)\n","hashlib.pbkdf2_hmac","consumer-aead-key")
add("KDF-COPY-P",K+f"derived={KDF}\nmaterial=derived\nobj=cipher(material)\n","hashlib.pbkdf2_hmac","consumer-aead-key")
add("KDF-OWNER-N",K+f"derived={KDF}\nobj=fake.AESGCM(derived)\n","hashlib.pbkdf2_hmac")
add("KDF-OPAQUE-U",K+f"derived={KDF}\nobj=cipher(derived,**extra)\n","hashlib.pbkdf2_hmac")
add("KDF-SHADOW-N",K+f"cipher={KDF}\nobj=cipher(cipher)\n","hashlib.pbkdf2_hmac")
add("KDF-REPLACE-N",K+f"derived={KDF}\nderived=other\nobj=cipher(derived)\n","hashlib.pbkdf2_hmac")
add("KDF-INLINE-P",K+f"obj=cipher({KDF})\n","hashlib.pbkdf2_hmac","consumer-aead-key")
add("KDF-KEYWORD-P",K+"derived=hd.pbkdf2_hmac(hash_name='sha256',password=password,salt=salt,iterations=200000)\nobj=cipher(derived)\n","hashlib.pbkdf2_hmac","consumer-aead-key")
add("KDF-INVALID-U",K+"derived=hd.pbkdf2_hmac('sha256',password)\nobj=cipher(derived)\n","hashlib.pbkdf2_hmac")
add("KDF-PROVIDER-SHADOW-N","from fake import pbkdf2_hmac as derive\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk=derive('sha256',p,s,1000)\nobj=AESGCM(k)\n",None,None)
def _rows(worker):
    scan=runpy.run_path(str(worker))["analyze_flow"];out=[]
    for id,source,callee,marker in cases:
        a=scan(ast.parse(source),source,"fixture.py")
        selected=[r for r in a["calls"] if r["resolvedCallee"]==callee] if callee else []
        hits=[(r["algorithm"],r.get("operation"),sorted({e["kind"] for e in r["evidence"] if e["kind"].startswith("consumer-")})) for r in selected]
        # Non-provider twin may still contain legitimate AES initialization.
        if callee is None:ok=not any(r["resolvedCallee"] in ("hashlib.pbkdf2_hmac","hmac.digest") for r in a["calls"])
        else:
            ok=len(selected)==1 and hits[0][2]==([marker] if marker else [])
            if callee=="hashlib.pbkdf2_hmac":ok=ok and hits[0][:2]==("PBKDF2 API","key-derivation")
        out.append(dict(id=id,state="pass" if ok and not a["limitReached"] else "fail",expected=marker,actual=hits))
    return out
def main():
    worker=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"src/lib/python-flow.py"
    rows=_rows(worker)
    print(json.dumps({"version":1,"counts":{s:sum(r["state"]==s for r in rows) for s in ("pass","fail")},"results":rows,"workerSha256":hashlib.sha256(worker.read_bytes()).hexdigest()},sort_keys=True))
    return int(any(r["state"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())
