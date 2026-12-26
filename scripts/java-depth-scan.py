"""Opt-in, source-only Java inventory sidecar. No target compilation or execution."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
import threading

ROOT=Path(__file__).resolve().parent
WORKER=ROOT/"JavaSourceInventory.java"
MAX_FILE=256*1024
MAX_TOTAL=2*1024*1024
MAX_OUTPUT=2*1024*1024
MAX_STDERR=64*1024
MAX_FILES=64
FILE_STATUS={"parsed","partial","parse-error","parser-unavailable","timeout","canceled","invalid-response","worker-error"}
REASONS={"compiler-unavailable","parser-failure","parse-error","analysis-limit","invalid-span","missing-parser-unit","unsupported-control-flow",
         "anonymous-class-unsupported","unsupported-assignment","reflection-unsupported","receiver-escape","size-limit","invalid-request",
         "leading-bom-normalized","unsupported-protocol","invalid-parser-response","worker-error","timeout","canceled","invalid-response","ambiguous-injection","unsupported-class-initializer","unsupported-expression","unsupported-local-class","static-context-instance-field"}
FAMILIES={"AES","RSA","EC","ECDSA","Ed25519","Ed448","X25519","X448","DSA","ECDH","DH","SHA-224","SHA-256","SHA-512","SHA-384","SHA-1","MD5","SHA3-256",
          "HMAC-SHA256","HMAC-SHA512","HMAC-SHA1","PBKDF2","SecureRandom","TLS","bcrypt","PasswordEncoder","JWT","unknown"}
API_MEMBERS={
 "javax.crypto.Cipher":{"getInstance","init","doFinal","update"},
 "java.security.Signature":{"getInstance","initSign","initVerify","sign","verify","update"},
 "java.security.KeyPairGenerator":{"getInstance","initialize","generateKeyPair"},
 "javax.crypto.KeyAgreement":{"getInstance","init","doPhase","generateSecret"},
 "java.security.MessageDigest":{"getInstance","update","digest"},
 "javax.crypto.Mac":{"getInstance","init","update","doFinal"},
 "javax.crypto.SecretKeyFactory":{"getInstance","generateSecret"},
 "java.security.SecureRandom":{"","getInstance","nextBytes","setSeed"},
 "javax.net.ssl.SSLContext":{"getInstance","getDefault","init","getSocketFactory","getDefaultSSLParameters","getSupportedSSLParameters","createSSLEngine"},
 "javax.net.ssl.SSLSocketFactory":{"createSocket"},
 "javax.net.ssl.SSLParameters":{"","setProtocols","setEndpointIdentificationAlgorithm","setCipherSuites","setNeedClientAuth","setWantClientAuth"},
 "javax.net.ssl.SSLEngine":{"getSSLParameters","setSSLParameters","setUseClientMode"},
 "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder":{""},
 "org.springframework.security.crypto.factory.PasswordEncoderFactories":{"createDelegatingPasswordEncoder"},
 "org.springframework.security.oauth2.jwt.NimbusJwtDecoder":{"withJwkSetUri","build"},
 "org.springframework.security.crypto.password.PasswordEncoder":{"encode","matches"},
}
APIS={"unknown"}|{owner+("."+member if member else "") for owner, members in API_MEMBERS.items() for member in members}
ROLES={"factory","constructor","initialize","operation","signing","verification","key-generation","key-agreement-phase","key-agreement","update","digest","mac","key-derivation","random-bytes","configure","factory-reference","bean-declaration","builder","configuration","password-encoding","password-verification"}
CONTEXTS={"application-or-unknown","test-only","framework-configuration","framework-injection"}
CERTAINTIES={"definite","possible","unknown","unsupported"}
ENUM_CONFIG={
 "algorithm":{"AES","DRBG","SHA1PRNG","NativePRNG"},
 "mode":{"GCM","CBC","ECB","CTR","unknown"},
 "padding":{"NoPadding","PKCS5Padding"},
 "providerSelection":{"specified-unverified","unspecified"},
 "algorithmStatus":{"unrecognized","unresolved-overload","conflict","dynamic","unspecified","delegating-unknown","unresolved-property","unresolved-property-mapping","forward-reference"},
 "direction":{"encrypt","decrypt"},"directionStatus":{"unknown"},"digest":{"SHA-256","SHA-384"},"purpose":{"sign","verify"},
 "protocol":{"TLS","TLSv1.3","TLSv1.2","TLSv1.1","TLSv1"},"protocolStatus":{"unknown"},
 "selection":{"single-static-candidate","qualified-static-candidate","primary-static-candidate","synthetic-profile-candidate","competing","profile-unknown","conditional-unknown","missing","graph-incomplete","qualifier-unknown"},
 "endpointStatus":{"dynamic","specified-unverified"},"activation":{"unknown"},"operationStatus":{"unresolved-overload"},
 "providerOverload":{"unknown"},"endpointIdentification":{"HTTPS","LDAPS","disabled","unknown"},
 "cipherSuitesStatus":{"unknown"},"protocolsStatus":{"unknown"},"parametersStatus":{"bound-source","unknown"},
}
PROTOCOLS={"TLSv1.3","TLSv1.2","TLSv1.1","TLSv1"}
CIPHER_SUITES={"TLS_AES_128_GCM_SHA256","TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256"}
BOOL_CONFIG={"needClientAuth","wantClientAuth","clientMode"}
# Closed role and family consistency (not only independent enum membership).
OWNER_FAMILIES={
 "javax.crypto.Cipher":{"AES"}, "java.security.Signature":{"RSA","ECDSA","Ed25519","Ed448"},
 "java.security.KeyPairGenerator":{"RSA","EC","Ed25519","Ed448","X25519","X448","DSA"},
 "javax.crypto.KeyAgreement":{"X25519","X448","ECDH","DH"},
 "java.security.MessageDigest":{"SHA-224","SHA-256","SHA-512","SHA-384","SHA-1","MD5","SHA3-256"},
 "javax.crypto.Mac":{"HMAC-SHA256","HMAC-SHA512","HMAC-SHA1"}, "javax.crypto.SecretKeyFactory":{"PBKDF2"},
 "java.security.SecureRandom":{"SecureRandom"}, "javax.net.ssl.SSLContext":{"TLS"},"javax.net.ssl.SSLSocketFactory":{"TLS"},"javax.net.ssl.SSLParameters":{"TLS"},"javax.net.ssl.SSLEngine":{"TLS"},
 "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder":{"bcrypt"},
 "org.springframework.security.crypto.factory.PasswordEncoderFactories":{"PasswordEncoder"},
 "org.springframework.security.oauth2.jwt.NimbusJwtDecoder":{"JWT"},
 "org.springframework.security.crypto.password.PasswordEncoder":{"bcrypt","PasswordEncoder"},
}
API_ROLES={}
for owner,members in API_MEMBERS.items():
    for member in members:
        key=owner+("."+member if member else "")
        if member=="getInstance" or member=="getDefault":allowed={"factory"}
        elif member in {"init","initSign","initVerify","initialize"}:allowed={"initialize"}
        elif member in {"sign","verify"}:allowed={"signing" if member=="sign" else "verification"}
        elif member=="generateKeyPair":allowed={"key-generation"}
        elif member=="doPhase":allowed={"key-agreement-phase"}
        elif member=="generateSecret":allowed={"key-agreement" if owner.endswith("KeyAgreement") else "key-derivation"}
        elif member=="update":allowed={"update"}
        elif member=="digest":allowed={"digest"}
        elif member=="doFinal":allowed={"mac" if owner.endswith(".Mac") else "operation"}
        elif member=="nextBytes":allowed={"random-bytes"}
        elif member in {"setSeed","setProtocols","setEndpointIdentificationAlgorithm","setCipherSuites","setNeedClientAuth","setWantClientAuth","setSSLParameters","setUseClientMode"}:allowed={"configure"}
        elif member in {"getSocketFactory","getDefaultSSLParameters","getSupportedSSLParameters","createSSLEngine","getSSLParameters","createSocket"}:allowed={"factory-reference"}
        elif member=="createDelegatingPasswordEncoder":allowed={"factory","bean-declaration"}
        elif member=="withJwkSetUri":allowed={"builder"}
        elif member=="build":allowed={"bean-declaration","configuration"}
        elif member=="encode":allowed={"password-encoding"}
        elif member=="matches":allowed={"password-verification"}
        elif not member:allowed={"constructor","bean-declaration"} if owner.endswith("BCryptPasswordEncoder") else {"constructor"}
        else:raise RuntimeError("incomplete trusted mapping")
        API_ROLES[key]=(owner,allowed)
API_ROLES["unknown"]=None

class Invalid(ValueError):pass

def need(ok):
    if not ok:raise Invalid("invalid-request")

def unique(pairs):
    x={}
    for k,v in pairs:
        if k in x:raise Invalid("duplicate-field")
        x[k]=v
    return x

def load_json(raw):
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Invalid("invalid-number")))

def bounded_read(path,maximum):
    # Explicit allowed path only; no directory enumeration. Read capped bytes.
    with path.open("rb") as f:
        data=f.read(maximum+1)
    need(len(data)<=maximum)
    return data

def allowed_path(path):
    return all("holdout" not in x.lower() and "reservation" not in x.lower() and x.lower() not in {".git","evaluation","freeze"} for x in path.parts)

def safe_source(root,path):
    need(isinstance(path,str) and 0<len(path)<=512 and "\\" not in path and ":" not in path and all(ord(c)>=32 for c in path))
    p=PurePosixPath(path)
    need(not p.is_absolute() and p.as_posix()==path and all(part not in ("",".","..") for part in p.parts))
    need(p.suffix==".java")
    # Do not admit reserved material or evaluation roots.
    need(all("holdout" not in part.lower() and "reservation" not in part.lower() and part.lower() not in {".git","evaluation","freeze"} for part in p.parts))
    current=root
    for part in p.parts:
        current=current/part
        need(not current.is_symlink())
    need(current.is_file() and current.resolve().is_relative_to(root))
    return current

def read_source_nofollow(root,path):
    if os.name!="posix" or not hasattr(os,"O_NOFOLLOW"):
        return bounded_read(path,MAX_FILE)
    components=path.relative_to(root).parts
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in components[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        source=os.open(components[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            import stat
            need(stat.S_ISREG(os.fstat(source).st_mode))
            with os.fdopen(source,"rb") as f:
                source=None
                raw=f.read(MAX_FILE+1)
            need(len(raw)<=MAX_FILE)
            return raw
        finally:
            if source is not None:os.close(source)
    finally:os.close(fd)

def read_manifest(manifest,root):
    need(allowed_path(root.absolute()) and allowed_path(manifest.absolute()))
    need(root.is_dir() and not root.is_symlink() and manifest.is_file() and not manifest.is_symlink())
    root=root.resolve(strict=True)
    need(allowed_path(root) and allowed_path(manifest.resolve(strict=True)))
    obj=load_json(bounded_read(manifest,128*1024))
    need(type(obj) is dict and set(obj) in ({"version","files"},{"version","files","syntheticProfile"}) and obj["version"]==1)
    rows=obj["files"];need(type(rows) is list and 0<len(rows)<=MAX_FILES)
    result=[];seen=set();total=0
    for row in rows:
        need(type(row) is dict and set(row)=={"path","sha256"} and isinstance(row["sha256"],str) and re.fullmatch("[a-f0-9]{64}",row["sha256"]) is not None)
        path=safe_source(root,row["path"]);identity=str(path.resolve()).casefold();need(identity not in seen);seen.add(identity)
        raw=read_source_nofollow(root,path);total+=len(raw);need(total<=MAX_TOTAL)
        need(hashlib.sha256(raw).hexdigest()==row["sha256"])
        text=raw.decode("utf-8","strict");result.append((row["sha256"],raw,text))
    profile=obj.get("syntheticProfile",{})
    need(type(profile) is dict and (not profile or profile.get("explicitSynthetic") is True and set(profile)<={"explicitSynthetic","activeProfiles","properties"}))
    profiles=profile.get("activeProfiles",[]);properties=profile.get("properties",{})
    def item(x):return isinstance(x,str) and 0<len(x.encode("utf-8"))<=256
    need(type(profiles) is list and len(profiles)<=32 and all(item(x) for x in profiles) and len(set(profiles))==len(profiles))
    need(type(properties) is dict and len(properties)<=32 and all(item(k) and item(v) for k,v in properties.items()))
    return result,sorted(profiles),dict(sorted(properties.items()))

def encode_request(files,profiles,properties,canonical_anchors=False):
    def b(s):return base64.b64encode(s if isinstance(s,bytes) else s.encode("utf-8")).decode("ascii")
    rows=[f"QSJAVA/{2 if canonical_anchors else 1}\t{len(files)}\t{len(profiles)}\t{len(properties)}"]
    rows += [f"F\t{i}\t{digest}\t{b(raw)}" for i,(digest,raw,_) in enumerate(files,1)]
    rows += [f"P\t{b(x)}" for x in profiles]
    rows += [f"V\t{b(k)}\t{b(v)}" for k,v in properties.items()]
    return ("\n".join(rows+["END"])+"\n").encode("ascii")

def run_worker(payload,java,timeout=15.0):
    if not java or not Path(java).is_absolute() or not Path(java).is_file():
        return "parser-unavailable",None
    env={"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
    if os.name=="nt" and "SystemRoot" in os.environ:env["SystemRoot"]=os.environ["SystemRoot"]
    # Only trusted Java launcher+worker, no target file/path/option in arguments.
    with tempfile.TemporaryDirectory(prefix="qs-java-worker-") as d:
        try:
            p=subprocess.Popen([str(java),"-Xmx256m",str(WORKER.resolve())],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                               cwd=d,env=env,start_new_session=(os.name!="nt"))
        except OSError:return "parser-unavailable",None
        stdout=bytearray();stderr=bytearray();over=threading.Event()
        def drain(stream,buf,limit):
            try:
                while True:
                    data=stream.read(8192)
                    if not data:break
                    if len(buf)+len(data)>limit:
                        over.set();p.kill();break
                    buf.extend(data)
            except (OSError,ValueError):pass
            finally:stream.close()
        def feed():
            try:p.stdin.write(payload);p.stdin.close()
            except (OSError,ValueError):pass
        threads=[threading.Thread(target=feed,daemon=True),
                 threading.Thread(target=drain,args=(p.stdout,stdout,MAX_OUTPUT),daemon=True),
                 threading.Thread(target=drain,args=(p.stderr,stderr,MAX_STDERR),daemon=True)]
        for t in threads:t.start()
        status=None
        try:p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:status="timeout";p.kill();p.wait()
        except KeyboardInterrupt:status="canceled";p.kill();p.wait()
        for t in threads:t.join(timeout=2)
        if status:return status,None
        if over.is_set() or any(t.is_alive() for t in threads):return "invalid-response",None
        if p.returncode!=0:return "invalid-response",None
        try:return "response",load_json(bytes(stdout))
        except (UnicodeError,ValueError,RecursionError):return "invalid-response",None

def validate_config(c):
    need(type(c) is dict and set(c)<=set(ENUM_CONFIG)|{"literalKeySizeBits","protocols","cipherSuites"}|BOOL_CONFIG)
    for k,v in c.items():
        if k=="literalKeySizeBits":need(type(v) is int and 512<=v<=65536)
        elif k=="protocols":need(type(v) is list and len(v)<=32 and all(isinstance(x,str) and x in PROTOCOLS for x in v))
        elif k=="cipherSuites":need(type(v) is list and len(v)<=32 and all(isinstance(x,str) and x in CIPHER_SUITES for x in v))
        elif k in BOOL_CONFIG:need(type(v) is bool or v=="unknown")
        else:need(isinstance(v,str) and v in ENUM_CONFIG[k])

def line_boundaries(text):
    result=[]
    for line in re.split(r"\r\n|\r|\n",text):
        width=0;inside=set()
        for cp in line:
            if ord(cp)>0xffff:inside.add(width+2);width+=2
            else:width+=1
        result.append((width+1,inside))
    return result

def coordinates(lines,pos):
    need(type(pos) is dict and set(pos)=={"line","column"} and type(pos["line"]) is int and type(pos["column"]) is int)
    line,col=pos["line"],pos["column"]
    need(1<=line<=len(lines) and 1<=col<=lines[line-1][0] and col not in lines[line-1][1])
    return line,col

_JAVA_ESCAPE = re.compile(r"\\u+([0-9a-fA-F]{4})")


def invocation_selectors(text):
    """Map a call's exclusive end to the identifier before its opening paren.

    Walk raw source once. Locations use javac UTF-16 columns. A token in
    trivia, a literal, or a nested call cannot stand in for the selector.
    """
    # Java translates eligible Unicode escapes before lexing, including
    # escaped line breaks inside // comments. Keep raw UTF-16 positions.
    raw = text
    chars, positions = [], []
    line = column = 1
    i = slashes = 0
    escaped = False
    while i < len(raw):
        positions.append((line, column))
        c = raw[i]
        if c == chr(92) and (escaped or slashes % 2 == 0):
            match = _JAVA_ESCAPE.match(raw, i)
            if match:
                c = chr(int(match.group(1), 16))
                chars.append(c)
                column += match.end()-i
                i = match.end()
                slashes = slashes+1 if c == chr(92) else 0
                escaped = True
                continue
        escaped = False
        slashes = slashes+1 if c == chr(92) else 0
        chars.append(c)
        if c == '\r' or (c == '\n' and (i == 0 or raw[i-1] != '\r')):
            line += 1
            column = 1
        elif c != '\n':
            column += 2 if ord(c) > 0xffff else 1
        i += 1
    positions.append((line, column))
    text = ''.join(chars)
    stack, result = [], {}
    previous = None
    i = 0

    while i < len(text):
        c = text[i]
        if text.startswith('//', i):
            while i < len(text) and text[i] not in '\r\n':
                i += 1
        elif text.startswith('/*', i):
            close = text.find('*/', i+2)
            i = len(text) if close < 0 else close+2
        elif c in ' \t\f\r\n':
            i += 1
        elif c in ('"', "'"):
            delim = '"""' if text.startswith('"""', i) else c
            i += len(delim)
            while i < len(text) and not text.startswith(delim, i):
                i = min(len(text), i+(2 if text[i]=='\\' else 1))
            i = min(len(text), i+len(delim))
            previous = None
        elif c.isalnum() or c in '_$':
            start = i
            pos = positions[i]
            while i < len(text) and (text[i].isalnum() or text[i] in '_$'):
                i += 1
            # The producer withholds anchors for escaped selector names.
            previous = (pos, text[start:i]) if positions[i] == (pos[0], pos[1]+i-start) else None
        else:
            if c == '(':
                stack.append(previous)
            i += 1
            if c == ')' and stack:
                selector = stack.pop()
                if selector is not None:
                    result[positions[i]] = selector
            previous = None
    return result



def validate_response(obj,files,*,canonical_anchors=False):
    need(type(obj) is dict and set(obj)=={"version","status","files"} and type(obj["version"]) is int and obj["version"]==(2 if canonical_anchors else 1) and obj["status"] in {"parsed","partial","parser-unavailable"})
    arr=obj["files"];need(type(arr) is list and len(arr)==len(files))
    for i,(row,source) in enumerate(zip(arr,files),1):
        digest,_,text=source
        need(type(row) is dict and set(row)=={"ordinal","sha256","status","reasonCodes","observations"} and type(row["ordinal"]) is int and row["ordinal"]==i and row["sha256"]==digest and row["status"] in FILE_STATUS)
        reasons=row["reasonCodes"];need(type(reasons) is list and len(reasons)<=64 and all(isinstance(r,str) and r in REASONS for r in reasons) and len(reasons)==len(set(reasons)))
        obs=row["observations"];need(type(obs) is list and len(obs)<=2048)
        if row["status"] not in {"parsed","partial"}:need(not obs)
        if "leading-bom-normalized" in reasons:need(canonical_anchors and text.startswith("\ufeff") and row["status"]=="partial")
        if row["status"]=="parsed":need(not reasons)
        else:need(bool(reasons))
        seen=set();lines=line_boundaries(text)
        selectors = invocation_selectors(text) if canonical_anchors and obs else {}
        for x in obs:
            need(type(x) is dict and set(x)==({"start","end","family","api","role","certainty","evidence","context","configuration"}|({"canonicalAnchor"} if canonical_anchors else set())))
            start,end=coordinates(lines,x["start"]),coordinates(lines,x["end"]);need(start<end)
            if canonical_anchors and x["canonicalAnchor"] is not None:
                anchor=coordinates(lines,x["canonicalAnchor"]);need(start<=anchor<end)
                if x["api"]!="unknown":
                    need(isinstance(x["api"],str))
                    token=x["api"].rsplit(".",1)[-1]
                    need(selectors.get(end)==(anchor,token))
            need(x["family"] in FAMILIES and x["api"] in APIS and x["role"] in ROLES and x["certainty"] in CERTAINTIES and x["evidence"]=="source-only" and x["context"] in CONTEXTS)
            need(x["certainty"]!="definite" or (x["family"]!="unknown" and x["api"]!="unknown"))
            if x["api"]=="javax.net.ssl.SSLSocketFactory.createSocket":need(canonical_anchors)
            if x["api"]=="unknown":need(x["family"]=="unknown" and x["role"] in {"factory","operation"} and x["certainty"] in {"unknown","unsupported"})
            else:
                owner,roles=API_ROLES[x["api"]]
                need(x["role"] in roles and (x["family"] in OWNER_FAMILIES[owner] or x["family"]=="unknown" and x["certainty"]=="unknown"))
            validate_config(x["configuration"])
            if x["configuration"].get("operationStatus")=="unresolved-overload":need(x["certainty"]=="unknown")
            config=x["configuration"]
            if "digest" in config:
                # Digest selector is a property of the exact bound factory,
                # not a generic family label or transferable configuration.
                need((x["api"]=="java.security.Signature.getInstance" and
                      (x["family"]=="ECDSA" and config["digest"] in {"SHA-256","SHA-384"} or
                       x["family"]=="RSA" and config["digest"]=="SHA-256")) or
                     (x["api"]=="javax.crypto.SecretKeyFactory.getInstance" and x["family"]=="PBKDF2" and config["digest"]=="SHA-256"))
            if "direction" in config or "directionStatus" in config:
                need(x["api"]=="javax.crypto.Cipher.init" and not ("direction" in config and "directionStatus" in config))
            if "directionStatus" in config:need(x["certainty"]=="unknown")
            if "providerOverload" in config:need(x["api"].endswith(".getInstance") and x["certainty"] in {"possible","unknown"})
            config_apis={
                "endpointIdentification":"javax.net.ssl.SSLParameters.setEndpointIdentificationAlgorithm",
                "cipherSuites":"javax.net.ssl.SSLParameters.setCipherSuites",
                "cipherSuitesStatus":"javax.net.ssl.SSLParameters.setCipherSuites",
                "protocolsStatus":"javax.net.ssl.SSLParameters.setProtocols",
                "needClientAuth":"javax.net.ssl.SSLParameters.setNeedClientAuth",
                "wantClientAuth":"javax.net.ssl.SSLParameters.setWantClientAuth",
                "clientMode":"javax.net.ssl.SSLEngine.setUseClientMode",
                "parametersStatus":"javax.net.ssl.SSLEngine.setSSLParameters",
            }
            need(all(key not in config or x["api"]==api for key,api in config_apis.items()))
            need(not ("cipherSuites" in config and "cipherSuitesStatus" in config))
            need(not ("protocols" in config and "protocolsStatus" in config))
            key=(start,end,x["api"],x["role"]);need(key not in seen);seen.add(key)
    need((obj["status"]=="parsed")==all(x["status"]=="parsed" for x in arr))
    need((obj["status"]=="parser-unavailable")==all(x["status"]=="parser-unavailable" for x in arr))
    return obj

def failure(files,status,canonical_anchors=False):
    reason="compiler-unavailable" if status=="parser-unavailable" else status
    return {"version":2 if canonical_anchors else 1,"status":status,"files":[{"ordinal":i,"sha256":sha,"status":status,"reasonCodes":[reason],"observations":[]} for i,(sha,_,_) in enumerate(files,1)]}

def scan(files,profiles,properties,java,timeout=15.0,*,recover=False,canonical_anchors=False):
    # Recovery is an explicit adapter API option, never the default CLI.
    # Restart at most once with identical full-request bytes; do not split a
    # project (which could hide competing classes/beans). Preserve initial
    # failure visibly and never promote a retry to a complete scan.
    need(type(canonical_anchors) is bool and type(recover) is bool and type(timeout) in (int,float) and 0<timeout<=15)
    payload=encode_request(files,profiles,properties,canonical_anchors)
    def attempt():
        status,obj=run_worker(payload,java,timeout)
        if status=="response":
            try:return validate_response(obj,files,canonical_anchors=canonical_anchors)
            except (Invalid,TypeError,KeyError,ValueError,RecursionError):return failure(files,"invalid-response",canonical_anchors)
        return failure(files,status,canonical_anchors)
    obj=attempt()
    first=obj["status"]
    if recover and first in {"timeout","invalid-response"}:
        obj=attempt()
        marker="worker-restart-after-"+first
        if obj["status"] in {"parsed","partial"}:
            obj["status"]="partial"
            for row in obj["files"]:
                if row["status"]=="parsed":row["status"]="partial"
                row["reasonCodes"]=sorted(set(row["reasonCodes"])|{marker})
        else:
            for row in obj["files"]:row["reasonCodes"]=sorted(set(row["reasonCodes"])|{marker,"worker-restart-failed"})
    arr=obj["files"]
    parsed=sum(x["status"]=="parsed" for x in arr);unavailable=sum(x["status"]=="parser-unavailable" for x in arr)
    return {**obj,"adapter":"java-source-only","coverage":{"requestedFiles":len(arr),"parsedFiles":parsed,"partialFiles":len(arr)-parsed-unavailable,"unavailableFiles":unavailable,"observations":sum(len(x["observations"]) for x in arr)}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--enable-java-source",action="store_true")
    p.add_argument("--canonical-anchors",action="store_true",help="Opt-in v2 canonical AST member anchors; preserve legacy display coordinates")
    p.add_argument("--manifest",type=Path,required=True);p.add_argument("--data-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--java",type=Path)
    a=p.parse_args()
    if not a.enable_java_source:p.error("Java source adapter is opt-in; pass --enable-java-source")
    try:
        need(not a.output.exists() and not a.output.is_symlink() and not a.output.resolve().is_relative_to(a.data_root.resolve()))
        files,profiles,props=read_manifest(a.manifest,a.data_root)
        executable=str(a.java) if a.java else shutil.which("java")
        obj=scan(files,profiles,props,executable,canonical_anchors=a.canonical_anchors)
        with a.output.open("x",encoding="utf-8",newline="\n") as f:json.dump(obj,f,sort_keys=True,separators=(",",":"),ensure_ascii=True);f.write("\n")
        print(json.dumps({"adapter":"java-source-only","status":obj["status"],"coverage":obj["coverage"]},sort_keys=True,separators=(",",":")))
        return 0 if obj["status"]=="parsed" else 2
    except (Invalid,ValueError,UnicodeError,OSError,TypeError,RecursionError) :
        print('{"adapter":"java-source-only","status":"invalid-request"}')
        return 1

if __name__=="__main__":raise SystemExit(main())
