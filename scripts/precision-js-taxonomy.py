"""Precision v1 role crosswalk for GENERAL JS static receipts.

Never a parser or cryptographic operation recognizer. Requires a bound row
from the scanner; old display/rule/operation remain visible. Unknown provider,
role or digest combinations are unresolved, not positives or exclusions.
"""
VERSION="precision-js-taxonomy-1"
_DIGESTS={"MD5":"MD5","HMAC-MD5":"MD5","SHA-1":"SHA-1","HMAC-SHA1":"SHA-1",
          "SHA-224":"SHA-224","SHA-256":"SHA-256","SHA-384":"SHA-384","SHA-512":"SHA-512",
          "SHA3-224":"SHA3-224","RIPEMD-160":"RIPEMD-160"}
_SIGNATURE={"createSign":("signature-configuration","initialize-sign"),"createVerify":("verification-configuration","initialize-verify"),
            "sign":("signing","sign"),"verify":("verification","verify")}
_AES_NODE={
 "createCipheriv":("aead-configuration","initialize-encrypt"),
 "createDecipheriv":("aead-configuration","initialize-decrypt"),
 "Cipheriv.update":("encryption","update"),"Decipheriv.update":("decryption","update"),
 "Cipheriv.final":("aead-configuration","finalize"),"Decipheriv.final":("aead-configuration","finalize"),
 "Cipheriv.getAuthTag":("aead-configuration","tag-generate"),"Decipheriv.setAuthTag":("aead-configuration","tag-supply"),
 "Cipheriv.setAAD":("aead-configuration","aad"),"Decipheriv.setAAD":("aead-configuration","aad"),
}
_AES_WEB={"generateKey":("symmetric-key-generation","key-generation"),"importKey":("aead-configuration","key-import"),
          "encrypt":("encryption","encrypt"),"decrypt":("decryption","decrypt")}
def map_row(row):
    if not isinstance(row,dict):raise ValueError("receipt row required")
    legacy={k:row.get(k) for k in ("rule","callee","operation","algorithmStatus")}
    out={"version":VERSION,"legacy":legacy,"family":None,"role":None,"provider":None,"digest":None,"status":"unresolved"}
    if row.get("evidence")!="bound":return {**out,"status":"text-only"}
    c=row.get("callee");rule=row.get("rule");op=row.get("operation")
    if not isinstance(c,str) or not isinstance(rule,str):return out
    if c.startswith("node:crypto."):
        name=c.removeprefix("node:crypto.")
        out["provider"]="node:crypto"
        if op is None and ((name in ("createHash","hash") and rule in _DIGESTS and not rule.startswith("HMAC-")) or
                          (name=="createHmac" and rule in {"HMAC-MD5","HMAC-SHA1","SHA-256","SHA-512"})):
            return {**out,"family":"hash" if name!="createHmac" else "hmac","role":"digest" if name!="createHmac" else "mac","digest":_DIGESTS[rule],"status":"mapped"}
        if name in _SIGNATURE and rule=="Signature API" and op==_SIGNATURE[name][0]:
            return {**out,"family":"signature","role":_SIGNATURE[name][1],"status":"mapped"}
        if name in _AES_NODE and rule in ("AES API","AES-GCM") and op==_AES_NODE[name][0]:
            return {**out,"family":"cipher","role":_AES_NODE[name][1],"status":"mapped"}
    elif c.startswith("webcrypto.subtle."):
        out["provider"]="WebCrypto"
        name=c.removeprefix("webcrypto.subtle.")
        if name in _AES_WEB and rule in ("AES API","AES-GCM") and op==_AES_WEB[name][0]:
            return {**out,"family":"key-generation" if name=="generateKey" else "cipher","role":_AES_WEB[name][1],"status":"mapped"}
    return out

def exact_projection(row):
    """Extended endpoint vocabulary, distinct from legacy and from broad roles.
    Dynamic caller-qualified MAC alternatives are retained separately; never
    convert an unknown exact-family source into a singular positive."""
    broad=map_row(row)
    # Additive FieldProof projection: only a trusted receipt's closed HMAC
    # provenance marker plus exact provider operation and digest family can
    # map this legacy SHA rule to an authentication-specific role.
    c=row.get("callee");rule=row.get("rule");op=row.get("operation")
    if row.get("evidence")=="bound" and row.get("algorithmStatus")=="known-family" and rule in ("SHA-256","SHA-384","SHA-512"):
        web_roles={"webcrypto.subtle.generateKey":("symmetric-key-generation","symmetric-key-generation"),
                   "webcrypto.subtle.sign":("signing","mac-signing"),"webcrypto.subtle.verify":("verification","mac-verification")}
        if rule in ("SHA-256","SHA-512") and type(c) is str and c in web_roles and row.get("webcryptoHmac") is True and op==web_roles[c][0]:
            return {**broad,"version":"precision-js-taxonomy-2","family":"hmac","role":web_roles[c][1],
                    "provider":"WebCrypto","digest":rule,"status":"mapped","exactFamily":"HMAC-"+rule.replace("SHA-","SHA"),
                    "exactRole":web_roles[c][1],"exactProvider":"webcrypto.subtle"}
        if c=="webcrypto.subtle.digest" and op is None and row.get("webcryptoHmac") is not True:
            return {**broad,"version":"precision-js-taxonomy-2","family":"hash","role":"digest","provider":"WebCrypto","digest":rule,
                    "status":"mapped","exactFamily":rule,"exactRole":"digest","exactProvider":"webcrypto.subtle"}
    if broad["status"]!="mapped":return {**broad,"exactFamily":None,"exactRole":None,"exactProvider":None}
    c=row["callee"];rule=row["rule"]
    if broad["family"]=="hmac":
        family="HMAC-"+broad["digest"].replace("SHA-","SHA")
        if row.get("conditional") is True and (row.get("callerSites") or row.get("callChains")):
            return {**broad,"status":"caller-qualified-alternative","exactFamily":family,"exactRole":"mac","exactProvider":"node:crypto"}
        return {**broad,"exactFamily":family,"exactRole":"mac","exactProvider":"node:crypto"}
    if broad["family"]=="hash":
        return {**broad,"exactFamily":broad["digest"],"exactRole":"digest","exactProvider":"node:crypto"}
    if c.startswith("webcrypto.subtle."):
        return {**broad,"exactFamily":rule,"exactRole":row["operation"],"exactProvider":"webcrypto.subtle"}
    return {**broad,"exactFamily":rule,"exactRole":row["operation"],"exactProvider":"node:crypto"}
