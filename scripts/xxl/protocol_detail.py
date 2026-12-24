"""Closed advanced declaration detail validator, with no source/host/ref values."""
GROUPS=("X25519MLKEM768","X25519","X448","secp256r1","secp384r1","secp521r1","ffdhe2048","ffdhe3072","unknown")
VERSIONS=("TLS1.2","TLS1.3","default","unknown")
ROLES=("client","server","unknown")
VERTICES=("browser","ingress","application","database","mesh","cdn","origin","third-party","unknown")
TRANSPORTS=("TLS","HTTP","redirect","unknown")
CERT_ROLES=("leaf","issuer","intermediate","root","request","unknown")
CERT_FAMILIES=("RSA","EC","ECDSA","Ed25519","Ed448","DSA","ML-DSA","SLH-DSA","unknown")
USAGE=("digital-signature","key-encipherment","key-agreement","certificate-sign","crl-sign","unknown")
EKU=("server-auth","client-auth","unknown")
VALIDATION={
 "hostname":("required","disabled","unknown"),"chain":("required","disabled","unknown"),
 "customTrust":("configured","default","unknown"),"callback":("custom","default","unknown"),
 "pins":("configured","disabled","unknown"),"clientAuth":("required","optional","disabled","unknown"),
 "revocation":("configured","disabled","unknown")
}
def exact(x,keys):return type(x)is dict and set(x)==set(keys)
def enum(x,keys):return type(x)is str and x in keys
def listing(x,values,maxnum):return type(x)is list and len(x)<=maxnum and all(enum(t,values) for t in x)
def chainindex(x):return x is None or type(x)is int and 1<=x<=32
def ordered_set(x,values):
 return listing(x,values,len(values)) and x==sorted(set(x))
def valid_protocol_detail(x):
 try:
  if type(x)is not dict:return False
  kind=x.get("kind")
  if kind=="policy-declaration":
   if not exact(x,("kind","role","groupMode","configuredGroups","disabledGroups","minVersion","maxVersion","override","scope","state","negotiatedGroup","observed")):return False
   if not (enum(x["role"],ROLES) and enum(x["groupMode"],("explicit","provider-default","unknown")) and
           listing(x["configuredGroups"],GROUPS,16) and listing(x["disabledGroups"],GROUPS,16) and
           enum(x["minVersion"],VERSIONS) and enum(x["maxVersion"],VERSIONS) and
           enum(x["override"],("none","environment-reference","unknown")) and enum(x["scope"],("service-default","client-specific","unknown")) and
           x["negotiatedGroup"] is None and x["observed"] is False):return False
   a,b=x["configuredGroups"],x["disabledGroups"]
   if x["groupMode"]!="explicit" and (a or b):return False
   for values in (a,b):
    known=[v for v in values if v!="unknown"]
    if len(set(known))!=len(known):return False
   conflict=any(v!="unknown" and v in b for v in a) or x["minVersion"]=="TLS1.3" and x["maxVersion"]=="TLS1.2" or "X25519MLKEM768" in a and x["maxVersion"]=="TLS1.2"
   incomplete=(conflict or x["groupMode"]=="explicit" and not a and not b or "unknown" in a or "unknown" in b or
               x["groupMode"]=="unknown" or x["override"]!="none" or x["scope"]=="unknown" or x["role"]=="unknown" or "unknown" in (x["minVersion"],x["maxVersion"]))
   return x["state"]==("conflicting" if conflict else "partial" if incomplete else "declared")
  if kind=="hop-declaration":
   if not exact(x,("kind","from","to","transport","state","observed")):return False
   if not (enum(x["from"],VERTICES) and enum(x["to"],VERTICES) and enum(x["transport"],TRANSPORTS) and x["observed"] is False):return False
   incomplete=x["from"]=="unknown" or x["to"]=="unknown" or x["transport"] in ("unknown","redirect")
   return x["state"]==("partial" if incomplete else "declared")
  if kind=="certificate-declaration":
   if not exact(x,("kind","role","publicKeyFamily","signatureFamily","usage","extendedUsage","chainIndex","issuerIndex","validity","validation","referencePresent","hostReferenceCount","hostnameValidation","chainValidation")):return False
   return (enum(x["role"],CERT_ROLES) and enum(x["publicKeyFamily"],CERT_FAMILIES) and enum(x["signatureFamily"],CERT_FAMILIES) and
           ordered_set(x["usage"],USAGE) and ordered_set(x["extendedUsage"],EKU) and chainindex(x["chainIndex"]) and chainindex(x["issuerIndex"]) and
           (x["issuerIndex"] is None or x["issuerIndex"]!=x["chainIndex"] or x["role"]=="root") and
           enum(x["validity"],("declared-window","expired","future","unknown")) and exact(x["validation"],VALIDATION) and
           all(enum(x["validation"][k],values) for k,values in VALIDATION.items()) and type(x["referencePresent"])is bool and
           type(x["hostReferenceCount"])is int and 0<=x["hostReferenceCount"]<=16 and
           x["hostnameValidation"]==x["chainValidation"]=="not-observed")
 except (TypeError,KeyError,ValueError):return False
 return False
