"""Development-only public-command runner. No detector or label code is imported.

Only validated handoff expansion files are staged. Every process is bounded and
its stdout/stderr discarded after closed-field projection and hashing.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import io
import stat
import zipfile
from typing import Any

COMMANDS = ("default-scan", "default-python-syntax", "source-inventory")
MODES = ("isolated", "project")
MAX_STREAM = 24 * 1024 * 1024
MAX_FILES = 128
MAX_TOTAL = 16 * 1024 * 1024
# Closed native fields, from CryptoOperation, recovery-inventory v1/worker and
# scanner coverage contracts. No options, literal arguments, source text or
# arbitrary diagnostics leave the process boundary.
OPERATIONS = set("key-generation symmetric-key-generation aead-configuration signature-configuration verification-configuration signing verification key-derivation encryption decryption token-encoding token-decoding password-hashing password-verification salt-generation rehash-check".split())
REASONS = set("""project-cross-file-authority-bounded declaration-only-no-execution python-syntax-unavailable python-worker-timeout python-worker-failed python-worker-invalid-json native-typescript-parser-unavailable-or-failed language-unsupported source-worker-contract-rejected privileged-binding-unverified provider-mutation provider-escape fact-cap selector-analysis-cap binding-resolution-cap fact-budget walk-budget deferred-lambda helper-usage-budget scope-depth wildcard-import unsupported-match class-summary-budget alias-invalidation-budget input-budget unsupported-newline ast-budget parser-or-resource-limit invalid-request source-cap unsupported-language syntax-error node-cap dynamic-scope provider-mutation-cap provider-escape-cap parser-or-analysis-limit""".split())
SYNTAX = set("""parsed unsupported-language size-limit parse-error project-limit project-invalid-virtual-path project-declaration-only line-length-limit syntax-line-break-mismatch syntax-unavailable python-unavailable worker-unavailable timeout interpreter-unavailable worker-error subprocess-error missing-parser worker-failed rejected unavailable partial unsupported""".split())

SOURCE_VOCAB = {
    "provider":set(("django.utils.crypto django.core.signing django.contrib.auth.hashers mitmproxy.net.tls mitmproxy.proxy.layers.quic cryptography.x509 argon2 bcrypt secrets os hmac hashlib ssl OpenSSL.SSL OpenSSL requests urllib3 node:crypto webcrypto jws jsonwebtoken jose "
                     "internal/crypto/rsa internal/crypto/ec internal/crypto/cfrg internal/crypto/mac internal/crypto/aes internal/crypto/chacha20_poly1305 internal/crypto/ml_dsa internal/crypto/ml_kem internal/crypto/kem_hybrids internal/crypto/diffiehellman internal/crypto/hkdf internal/crypto/pbkdf2 internal/crypto/argon2 internal/crypto/keys internal/crypto/hash internal/crypto/random internal/crypto/util internal/crypto/webcrypto_util").split()),
    "operation":set("digest mac kdf signing verification password-hashing password-hash password-verification randomness comparison constant-time-compare tls-policy configuration key-import key-export key-generation key-wrap key-unwrap signature cipher encryption decryption certificate certificate-validation key-exchange key-agreement key-management encapsulate decapsulate token-decoding".split()),
    "role":set(("generation verification signing mac derivation digest-configuration context-construction minimum-version maximum-version verification-options key-exchange-configuration hostname-verification cipher-configuration options trust-configuration certificate-loading key-loading alpn-configuration keylog-configuration server-name-configuration client-configuration server-configuration configuration mac-configuration signature-configuration verification-configuration comparison private-key-import public-key-import secret-key-import key-generation key-derivation digest update key-import key-export key-wrap key-unwrap sign-or-verify cipher-or-wrap encryption decryption creation finalization import export key-type-check key-preparation key-usage-validation key-validation algorithm-validation key-length-validation algorithm-allowlist trust-configuration-read keylog-configuration-read mac-signing mac-verification encapsulation decapsulation token-decoding").split()),
    "family":set(["CSPRNG","HMAC","PBKDF2","password-hash","constant-time-comparison","constant-time comparison","constant-time-compare","scrypt","unknown","MD5","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512","SHA3-224","SHA3-256","SHA3-384","SHA3-512","BLAKE2b","BLAKE2s","TLS","TLS/QUIC","X.509","Digest API","Signature API","Key API","Cipher API","KDF API","Crypto API","HKDF","RSA","RSA-PSS","RSA-OAEP","EC","CFRG","EdDSA","Ed25519","Ed448","ECDSA","ECDH","X25519","X448","AES","AES-GCM","AES-CBC","AES-CTR","AES-KW","ChaCha20-Poly1305","ML-DSA","ML-DSA-65","ML-KEM","ML-KEM-768","Hybrid KEM","Argon2","Argon2id","bcrypt","MAC","KMAC","HMAC-MD5","HMAC-SHA1","HMAC-SHA224","HMAC-SHA256","HMAC-SHA384","HMAC-SHA512","HMAC-SHA3-224","HMAC-BLAKE2b","HMAC-BLAKE2s","HMAC-SHA3-256","HMAC-SHA3-384","HMAC-SHA3-512"])
}

SOURCE_UNCERTAINTY = {"runtime-unverified", "provider-runtime-unverified", "algorithm-unresolved", "context-unverified", "configuration-only"}
API_SUFFIXES = set("""md5 sha1 sha224 sha256 sha384 sha512 sha3_224 sha3_256 sha3_384 sha3_512 shake_128 shake_256 blake2b blake2s new file_digest pbkdf2_hmac scrypt digest compare_digest createHash createHmac createCipher createCipheriv createDecipher createDecipheriv createSign createVerify sign verify encrypt decrypt generateKey generateKeySync generateKeyPair generateKeyPairSync createPrivateKey createPublicKey createSecretKey publicEncrypt privateDecrypt privateEncrypt publicDecrypt randomBytes randomFill randomFillSync randomInt randomUUID getRandomValues pbkdf2 pbkdf2Sync scryptSync hkdf hkdfSync timingSafeEqual importKey exportKey deriveBits deriveKey wrapKey unwrapKey encode decode hashpw checkpw gensalt hash verify_password check_needs_rehash encrypt_and_digest decrypt_and_verify AES AESGCM ChaCha20Poly1305 SecretBox Box SHA256 SHA512 SHA1 MD5 HMAC HKDF PBKDF2HMAC Scrypt PasswordHasher RSA ECC generate generate_private_key load_pem_private_key load_pem_public_key token_bytes token_hex token_urlsafe urandom choice randbelow randbits""".split())
API_PREFIXES = set("""node:crypto crypto hashlib hmac bcrypt argon2 argon2.PasswordHasher jwt jose jsonwebtoken secrets os nacl.public nacl.secret nacl.signing nacl.bindings cryptography.hazmat.primitives.hashes cryptography.hazmat.primitives.hmac cryptography.hazmat.primitives.kdf.pbkdf2 cryptography.hazmat.primitives.kdf.hkdf cryptography.hazmat.primitives.kdf.scrypt cryptography.hazmat.primitives.ciphers.aead cryptography.hazmat.primitives.asymmetric.rsa cryptography.hazmat.primitives.asymmetric.ec cryptography.hazmat.primitives.serialization Crypto.Hash Crypto.Cipher Crypto.Protocol.KDF Crypto.PublicKey Cryptodome.Hash Cryptodome.Cipher Cryptodome.Protocol.KDF Cryptodome.PublicKey webcrypto crypto.subtle node:crypto.webcrypto.subtle WebCrypto.subtle subtle""".split())
METHODS = {"bounded-python-static-flow","bounded-javascript-static-bindings","bounded-javascript-static-flow","bounded-javascript-interprocedural","bounded-python-static-bindings"}
CONTEXTS = {"call", "call-argument", "comment", "string", "import", "declaration", "identifier", "unknown", "text", "other", "property", "module", "template", "configuration", "unclassified"}
SKIP_REASONS = {"Excluded":"excluded-by-native-policy","Symbolic link":"symlink-skipped","Special file":"special-file-skipped","Report, review, or snapshot file":"report-file-skipped","Handled by Python dependency collector":"dependency-collector","Unsupported file or lockfile":"unsupported-extension","File size limit":"file-size-limit","Project inventory byte limit":"project-byte-limit","Binary or UTF-16 input":"binary-or-utf16","Invalid UTF-8":"invalid-utf8"}

FAILURE_DETAILS=set("""duplicate-json-field nonfinite-json source-report-contract source-report-population source-file-identity source-language bad-native-id bad-native-spans source-fact-tier unknown-source-taxonomy unknown-rule bad-finding-id bad-finding-scope default-report-contract default-summary default-group-count default-finding-count default-read-population unexpected-read-file default-read-bytes default-source-digest finding-outside-read-scope unexpected-exit restricted-contract-incomparable invalid-contract""".split())
FAILURES={"child-process-unavailable","child-timeout","child-output-limit","child-stream-not-closed"}|{"report-rejected-"+x for x in FAILURE_DETAILS}
FILE_REASONS=REASONS|set(SKIP_REASONS.values())|FAILURES|{"syntax-pass-completed","source-attribution-withheld","other-native-reason-withheld","other-native-skip-withheld","native-read-error","not-admitted-by-native-command","metadata-only-report","python-regex-only","native-long-lines-omitted","native-flow-or-project-limit","command-reported-incomplete","native-scan-completed"}|{"native-parser-"+x for x in SYNTAX|{"not-reported","other-withheld"}}

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def canonical(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")

def unique_json(data: bytes) -> Any:
    def pairs(xs):
        d = {}
        for k,v in xs:
            if k in d:
                raise ValueError("duplicate-json-field")
            d[k]=v
        return d
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite-json")))

def within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents

def safe_rel(s: str) -> str:
    if not isinstance(s,str) or chr(92) in s or ":" in s or chr(0) in s or s.startswith("/") or any(p in ("", ".", "..") for p in s.split("/")):
        raise ValueError("unsafe-relative-path")
    return s

def safe_read(handoff: Path, rel: str) -> bytes:
    rel=safe_rel(rel)
    f=handoff
    for p in rel.split("/"):
        f=f/p
        if f.is_symlink():
            raise ValueError("linked-input")
    if not f.is_file() or f.stat().st_size > MAX_TOTAL:
        raise ValueError("invalid-bounded-input")
    return f.read_bytes()

def stage_identity(rows: list[dict], root: Path) -> str:
    result=[]
    expected={r["stagePath"] for r in rows}
    # Only the freshly created private stage is enumerated.
    seen=set()
    for cur, dirs, files in os.walk(root, followlinks=False):
        for n in dirs+files:
            if (Path(cur)/n).is_symlink():
                raise ValueError("stage-symlink")
        for n in files:
            p=Path(cur)/n
            seen.add(p.relative_to(root).as_posix())
    if seen != expected:
        raise ValueError("stage-scope-changed")
    for r in sorted(rows,key=lambda x:x["id"]):
        data=safe_read(root,r["stagePath"])
        if sha(data)!=r["sha256"] or len(data)!=r["bytes"]:
            raise ValueError("stage-bytes-changed")
        result.append([r["id"],r["stagePath"],r["sha256"],r["bytes"]])
    return sha(canonical(result))

def point_cp(text: str, line: int, column: int) -> int:
    """Product points: 1-based lines and UTF-16 columns, LF/CRLF only.
    Native default CLI strips a leading UTF-8 BOM during TextDecoder decode.
    Convert to original Unicode-codepoint offset, not normalized text. Bare\n    CR/LS are valid native regex content; parser matching must abstain when its\n    own line conventions are not compatible.
    """
    if type(line)!=int or type(column)!=int or line<1 or column<1:
        raise ValueError("invalid-point")
    bom=int(text.startswith("\ufeff"))
    logical=text[bom:].split("\n")
    if line>len(logical):
        raise ValueError("point-outside-source")
    segment=logical[line-1]
    if line<len(logical) and segment.endswith("\r"):
        segment=segment[:-1]
    utf16=segment.encode("utf-16-le")
    units=column-1
    if 2*units>len(utf16):
        raise ValueError("point-outside-line")
    try:
        prefix=utf16[:2*units].decode("utf-16-le")
    except UnicodeDecodeError as e:
        raise ValueError("point-splits-surrogate") from e
    return bom+sum(len(x)+1 for x in logical[:line-1])+len(prefix)

def safe_env(source: Path, runtime: Path, node: Path, python: Path, temp: Path) -> dict[str,str]:
    # Do not inherit provider/token env, NODE_OPTIONS, PYTHONPATH or git settings.
    dirs=dict.fromkeys([str(node.parent),str(python.parent),os.defpath])
    out={"PATH":os.pathsep.join(dirs), "QS_PHASE1_RUNTIME":str(runtime),"QS_PHASE1_SOURCE_ROOT":str(source),
         "PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":os.devnull,"GIT_TERMINAL_PROMPT":"0","HOME":str(temp),"USERPROFILE":str(temp),
         "TMP":str(temp),"TEMP":str(temp),"TMPDIR":str(temp),"LC_ALL":"C.UTF-8","TZ":"UTC","NO_COLOR":"1"}
    if os.name=="nt":
        for k in ("SYSTEMROOT","WINDIR","COMSPEC"):
            if k in os.environ: out[k]=os.environ[k]
    return out

def run_bounded(argv: list[str], *, cwd: Path, env: dict[str,str], timeout: float, maximum: int=MAX_STREAM) -> dict:
    if not math.isfinite(timeout) or not 0<timeout<=600:
        raise ValueError("invalid-timeout")
    started=time.monotonic()
    try:
        p=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            start_new_session=os.name=="posix",creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0)
    except OSError:
        return {"exit":None,"timedOut":False,"overflow":False,"spawnFailed":True,"stdout":b"","stderr":b"","timingMs":round(1000*(time.monotonic()-started))}
    overflow=threading.Event()
    out={"stdout":bytearray(),"stderr":bytearray()}
    totals={"stdout":0,"stderr":0}
    hashes={"stdout":hashlib.sha256(),"stderr":hashlib.sha256()}
    def reader(pipe,key):
        try:
            while True:
                chunk=pipe.read(65536)
                if not chunk:break
                hashes[key].update(chunk);totals[key]+=len(chunk)
                remaining=maximum-len(out[key])
                out[key].extend(chunk[:max(0,remaining)])
                if totals[key]>maximum:overflow.set()
        finally:
            pipe.close()
    threads=[threading.Thread(target=reader,args=(p.stdout,"stdout"),daemon=True),threading.Thread(target=reader,args=(p.stderr,"stderr"),daemon=True)]
    for t in threads:t.start()
    deadline=started+timeout
    timed=False
    while p.poll() is None or any(t.is_alive() for t in threads):
        timed=time.monotonic()>=deadline
        if timed or overflow.is_set():
            try:
                if os.name=="posix":os.killpg(p.pid,signal.SIGKILL)
                else:p.kill()
            except ProcessLookupError: pass
            break
        time.sleep(.01)
    try:p.wait(timeout=2)
    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
    for t in threads:t.join(timeout=2)
    return {"exit":p.returncode,"timedOut":timed,"overflow":overflow.is_set(),"spawnFailed":False,
        "stdout":bytes(out["stdout"]),"stderr":bytes(out["stderr"]),
        "stdoutCaptured":totals["stdout"],"stderrCaptured":totals["stderr"],
        "stdoutHash":hashes["stdout"].hexdigest(),"stderrHash":hashes["stderr"].hexdigest(),
        "streamComplete":not any(t.is_alive() for t in threads),"timingMs":round(1000*(time.monotonic()-started))}

def known_callee(x):
    if not isinstance(x,str) or "." not in x:return None
    a,b=x.rsplit(".",1)
    return x if a in API_PREFIXES and b in API_SUFFIXES else None

def mkfile(row, *, status, reasons, parser, seen, predictions=None, coverage=None):
    return {"fileId":row["id"],"sha256":row["sha256"],"bytes":row["bytes"],
            "status":status,"reasons":sorted(set(reasons)), "seenBytes":seen,"parserStatus":parser,
            "predictions":predictions or [],"coverage":coverage or {}}

def safe_source_facts(report, rows, content, mode):
    if report.get("version")!=1 or report.get("mode")!=mode or report.get("scope")!="local-source-only":raise ValueError("source-report-contract")
    native=report.get("files")
    if not isinstance(native,list) or len(native)!=len(rows):raise ValueError("source-report-population")
    files=[]
    keys=set()
    allowed={"parsed","partial","rejected","unsupported","unavailable"}
    for row, f in zip(rows,native,strict=True):
        if f.get("path")!=row["stagePath"] or f["sha256"]!=row["sha256"] or f["status"] not in allowed: raise ValueError("source-file-identity")
        language=f["language"]
        if language not in {"python","javascript","typescript","unsupported"}:raise ValueError("source-language")
        predictions=[]
        for p in f["facts"]:
            if not re.fullmatch(r"rec1-[0-9a-f]{40}",p["id"]) or p["id"] in keys:raise ValueError("bad-native-id")
            keys.add(p["id"])
            a,b,c,d=(p[x] for x in ("start","end","anchorStart","anchorEnd"))
            if not all(type(x)==int for x in (a,b,c,d)) or not 0<=a<=c<d<=b<=len(content[row["id"]]): raise ValueError("bad-native-spans")
            # Product collectRecoveryFacts checked closed provider, family,
            # operation, role, origin against its restricted vocabulary. Do
            # not retain any free-text explanation or uncertainty not closed.
            native_keys=("id","start","end","anchorStart","anchorEnd","provider","family","operation","role","evidenceTier","origin")
            if p["evidenceTier"]!="source-only" or p["origin"] not in {"call","configuration","declaration"}:raise ValueError("source-fact-tier")
            pred={x:p[x] for x in native_keys}
            if not all(pred[k] in values for k,values in SOURCE_VOCAB.items()):raise ValueError("unknown-source-taxonomy")
            pred["uncertainty"]=p["uncertainty"] if p["uncertainty"] in SOURCE_UNCERTAINTY else "other-withheld"
            predictions.append(pred)
        reasons=[x if x in REASONS else "other-native-reason-withheld" for x in f["reasons"]]
        state={"parsed":"complete","partial":"partial","rejected":"error","unsupported":"unavailable","unavailable":"unavailable"}[f["status"]]
        files.append(mkfile(row,status=state,reasons=reasons or ["syntax-pass-completed"],parser=f["status"],seen=row["bytes"],predictions=predictions,coverage={"language":language,"scope":"syntax-only"}))
    return files,{"reportedFiles":len(native),"reportedBytes":sum(r["bytes"] for r in rows),"reportedFindings":sum(len(f["predictions"]) for f in files),"incomplete":any(f["status"]!="complete" for f in files),"unattributedPredictions":0,"privacyWithheld":False}

def default_finding(location,algorithm,category,text,known_families):
    if algorithm not in known_families or category not in {"Hash","Symmetric","Asymmetric","Key Exchange","Protocol"}:
        raise ValueError("unknown-rule")
    nid=location["id"]
    if not isinstance(nid,str) or not re.fullmatch(r"qs1-[0-9a-f]{64}",nid):raise ValueError("bad-finding-id")
    scope=location["evidenceScope"]
    if scope not in ("source-bound","metadata-only"):raise ValueError("bad-finding-scope")
    flow=location.get("dataFlow")
    line=location["line"];col=location.get("column")
    # A source-bound identifier binds review identity, NOT invocation.
    tier="metadata-only" if scope=="metadata-only" else ("bound-static" if isinstance(flow,dict) else "text")
    pred={"id":nid,"family":algorithm,"ruleCategory":category,"evidenceTier":tier,"evidenceScope":scope,
          "line":line,"column":col,"point":None}
    if col is not None:
        try:pred["point"]=point_cp(text,line,col)
        except ValueError:pred["coordinateStatus"]="invalid-point-withheld"
    ctx=location.get("sourceContext")
    if isinstance(ctx,dict):pred["sourceContextKind"]=ctx.get("kind") if ctx.get("kind") in CONTEXTS else "other-withheld"
    if isinstance(flow,dict):
        callee=known_callee(flow.get("resolvedCallee"))
        if callee:pred["callee"]=callee
        if flow.get("operation") in OPERATIONS:pred["operation"]=flow["operation"]
        if flow.get("algorithm") in known_families:pred["flowAlgorithm"]=flow["algorithm"]
        method=flow.get("method")
        if method in METHODS:pred["bindingMethod"]=method
        if type(flow.get("conditional")) is bool:pred["conditional"]=flow["conditional"]
        if flow.get("algorithmStatus") in {"known-family","unresolved-key-type"}:pred["algorithmStatus"]=flow["algorithmStatus"]
        # No raw key sizes, parameter values, JWT claim names, traces, options.
        # A call-evidence position is not necessarily the same exact invocation;
        # retain a coordinate only for an unambiguous same-file call point.
        points=[e for e in flow.get("evidence",[]) if isinstance(e,dict) and e.get("kind")=="call" and e.get("path",location["path"])==location["path"] and type(e.get("column")) is int and type(e.get("line")) is int]
        if len(points)==1:
            try:pred["invocationPoint"]=point_cp(text,points[0]["line"],points[0]["column"])
            except ValueError:pass
    return pred

def safe_default_facts(report,rows,content,known_families,command):
    if report.get("schemaVersion")!="1.13" or report.get("tool")!="QuantumSafe Scanner":raise ValueError("default-report-contract")
    s=report["summary"]
    if any(type(s[k])!=int or s[k]<0 for k in ("totalFilesScanned","totalFindings","bytesScanned")) or type(s["incomplete"])!=bool:raise ValueError("default-summary")
    syntax=report["syntaxAnalysis"]["files"]
    src=report["provenance"]["sourceFiles"]
    coverage=report["coverage"]
    hits=[]
    for group in report["inventory"]:
        if group["occurrences"]!=len(group["locations"]):raise ValueError("default-group-count")
        hits.extend((group["algorithm"],group["category"],loc) for loc in group["locations"])
    if len(hits)!=s["totalFindings"] or len({x[2]["id"] for x in hits})!=len(hits):raise ValueError("default-finding-count")
    bypath={x["stagePath"]:x for x in rows}
    path_values={x["path"] for x in syntax+src+coverage["skipped"]+coverage["errors"]+coverage["longLines"]}|{x[2]["path"] for x in hits}
    # Privacy report omits source digests and associations entirely. No
    # reconstruction of anonymized project ordinals from traversal ordering.
    opaque=not src and bool(path_values) and all(re.fullmatch(r"file-\d{4,}",p) for p in path_values)
    aggregate={"reportedFiles":s["totalFilesScanned"],"reportedBytes":s["bytesScanned"],"reportedFindings":s["totalFindings"],"incomplete":s["incomplete"],"privacyWithheld":opaque,"unattributedPredictions":0}
    if opaque:
        # Retain only aggregate and opaque native statuses (no path alias).
        aggregate["withheldSyntaxStatusCounts"]=dict(sorted(collections.Counter(x["status"] if x["status"] in SYNTAX else "other-withheld" for x in syntax).items()))
        aggregate["unattributedPredictions"]=len(hits)
        if len(rows)!=1 or len(path_values)!=1 or s["totalFilesScanned"]!=1 or s["bytesScanned"]!=rows[0]["bytes"]:
            return [mkfile(r,status="unavailable",reasons=["source-attribution-withheld"],parser="withheld",seen=None) for r in rows], aggregate
        # Exactly one explicitly staged file reported read, so not a guessed
        # mapping. Metadata-only cannot receive source-bound invocation credit.
        path=next(iter(path_values));bypath={path:rows[0]}
        src=[{"path":path,"sha256":None}]
        aggregate["unattributedPredictions"]=0
    if len(src)!=s["totalFilesScanned"] or len({x["path"] for x in src})!=len(src):raise ValueError("default-read-population")
    seen={x["path"]:x["sha256"] for x in src}
    if any(p not in bypath for p in seen):raise ValueError("unexpected-read-file")
    if sum(bypath[p]["bytes"] for p in seen)!=s["bytesScanned"]:raise ValueError("default-read-bytes")
    for p,dig in seen.items():
        row=bypath[p];text=content[row["id"]]
        canonical_source=text.removeprefix("\ufeff").replace("\r\n","\n").encode("utf-8")
        if not opaque and sha(canonical_source)!=dig:raise ValueError("default-source-digest")
    syn={x["path"]:x for x in syntax}
    long={x["path"]:x["count"] for x in coverage["longLines"]}
    errors={x["path"] for x in coverage["errors"]}
    skipped={x["path"]:SKIP_REASONS.get(x["reason"],"other-native-skip-withheld") for x in coverage["skipped"]}
    grouped=collections.defaultdict(list)
    for alg,cat,loc in hits:
        p=loc["path"]
        if p not in seen:raise ValueError("finding-outside-read-scope")
        grouped[p].append(default_finding(loc,alg,cat,content[bypath[p]["id"]],known_families))
    files=[]
    for p,r in bypath.items():
        sx=syn.get(p,{})
        parser=sx.get("status","not-reported")
        parser=parser if parser in SYNTAX or parser=="not-reported" else "other-withheld"
        reason=[]
        flow=sx.get("flow") or {}
        proj=flow.get("project") or {}
        cov={"longLines":long.get(p,0),"limitReached":flow.get("limitReached") is True,"projectIncomplete":proj.get("incomplete") is True,"readDigestKind":"withheld" if opaque else "utf8-bom-stripped-crlf-normalized"}
        for k in ("resolvedCalls","unresolvedCalls","interproceduralCalls"):
            if type(flow.get(k)) is int and flow[k]>=0:cov[k]=flow[k]
        if p not in seen:
            prefix=next((k for k in skipped if p==k or p.startswith(k+"/")),None)
            reason.append(skipped[prefix] if prefix is not None else ("native-read-error" if p in errors else "not-admitted-by-native-command"))
            status="error" if p in errors else "unavailable"
            files.append(mkfile(r,status=status,reasons=reason,parser=parser,seen=0,coverage=cov))
            continue
        if opaque:reason.append("metadata-only-report")
        if parser!="parsed":reason.append("python-regex-only" if command=="default-scan" and r["stagePath"].endswith(".py") else "native-parser-"+parser)
        if long.get(p,0):reason.append("native-long-lines-omitted")
        if cov["limitReached"] or cov["projectIncomplete"]:reason.append("native-flow-or-project-limit")
        # Whole report incomplete may be due to another file. Keep parser status
        # and command-level incompleteness separate; do not infer file completeness.
        if s["incomplete"]:reason.append("command-reported-incomplete")
        state="partial" if reason else "complete"
        files.append(mkfile(r,status=state,reasons=reason or ["native-scan-completed"],parser=parser,seen=r["bytes"],predictions=grouped[p],coverage=cov))
    return sorted(files,key=lambda x:x["fileId"]),aggregate

def kit_identity(handoff: Path, runtime_root:Path|None=None):
    """Pinned explicit kit membership; verify local dependency bytes before fresh
    runs rather than calling package installers or probing arbitrary directories."""
    archive=safe_read(handoff,"parser-kit.zip")
    versions={}
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        infos=z.infolist()
        if len(infos)>2000 or sum(i.file_size for i in infos)>64*1024*1024:
            raise ValueError("parser-kit-budget")
        seen=set()
        for i in infos:
            rel=safe_rel(i.filename)
            if not rel.startswith("node_modules/") or rel.casefold() in seen or i.flag_bits & 1 or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG):
                raise ValueError("parser-kit-member")
            seen.add(rel.casefold())
            data=z.read(i)
            if runtime_root is not None and safe_read(runtime_root,rel)!=data:
                raise ValueError("parser-kit-runtime-mismatch")
            for pkg in ("typescript","ajv"):
                if rel=="node_modules/"+pkg+"/package.json":versions[pkg]=unique_json(data)["version"]
    if set(versions)!={"typescript","ajv"}:raise ValueError("parser-kit-versions")
    return {"kitSha256":sha(archive),**versions}

def tsx_identity(root):
    package = root / "node_modules/tsx"
    version = unique_json((package / "package.json").read_bytes())["version"]
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version):
        raise ValueError("invalid-tsx-version")
    return {"tsx": version, "tsxLoaderSha256": sha((package / "dist/loader.mjs").read_bytes())}


def local_tools(source_root: Path,runtime_root: Path,temp: Path):
    node=shutil.which("node");python=sys.executable
    if not node or not python:raise ValueError("runtime-unavailable")
    node=Path(node).resolve();python=Path(python).resolve()
    env=safe_env(source_root,runtime_root,node,python,temp)
    version=lambda exe:run_bounded([str(exe),"--version"],cwd=temp,env=env,timeout=5,maximum=4096)
    n=version(node);p=version(python)
    nv=n["stdout"].decode("ascii").strip();pv=p["stdout"].decode("ascii").strip()
    if n["exit"]!=0 or p["exit"]!=0 or not re.fullmatch(r"v\d+\.\d+\.\d+",nv) or not re.fullmatch(r"Python \d+\.\d+\.\d+",pv):raise ValueError("runtime-version-unavailable")
    versions={"node":nv,"python":pv,"platform":sys.platform}
    for pkg in ("typescript","ajv"):
        f=runtime_root/"node_modules"/pkg/"package.json"
        if f.is_file() and not f.is_symlink():
            dep=unique_json(f.read_bytes()).get("version")
            versions[pkg]=dep if isinstance(dep,str) and re.fullmatch(r"\d+\.\d+\.\d+",dep) else "unavailable"
        else:versions[pkg]="unavailable"
    identity=versions|{"loaderSha256":sha((source_root/"scripts/test-phase1-writer-loader.mjs").read_bytes())}
    return node,python,identity

def run_one(handoff:Path,rows:list[dict],command:str,mode:str,*,source_root:Path,runtime_root:Path,node:Path,python:Path,identity:dict,manifest_sha:str,tree:str|None=None,timeout:float=45,extra:tuple[str,...]=(),python_enabled:bool=True):
    if command not in COMMANDS or mode not in MODES:raise ValueError("unsupported-command-mode")
    if not rows or len(rows)>MAX_FILES or sum(r["bytes"] for r in rows)>MAX_TOTAL:raise ValueError("stage-budget")
    rows=sorted(rows,key=lambda x:x["id"])
    group_id=rows[0]["id"] if mode=="isolated" else rows[0]["repo"]
    if mode=="isolated" and len(rows)!=1:raise ValueError("isolated-multi-file")
    specs=[];contents={}
    with tempfile.TemporaryDirectory(prefix="qs-parity-stage-") as t:
        temp=Path(t);root=temp/"stage";root.mkdir(mode=0o700)
        for r in rows:
            rel=safe_rel(r["path"])
            path=PurePosixPath(rel)
            # In isolated mode direct basename admission is explicit. In project
            # mode preserve everything below expansion/<snapshot>/.
            stage_path=path.name if mode=="isolated" else "/".join(path.parts[2:])
            stage_path=safe_rel(stage_path)
            if stage_path.casefold() in {x["stagePath"].casefold() for x in specs}:raise ValueError("stage-alias")
            data=safe_read(handoff,rel)
            if sha(data)!=r["sha256"] or len(data)!=r["bytes"]:raise ValueError("stale-manifest")
            contents[r["id"]]=data.decode("utf-8")
            dest=root/stage_path;dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:f.write(data)
            specs.append(r|{"stagePath":stage_path})
        pre=stage_identity(specs,root)
        env=safe_env(source_root,runtime_root,node,python,temp)
        loader=["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]
        direct_source = command=="source-inventory" and runtime_root==source_root
        if direct_source:loader=[]
        elif "tsx" in identity:loader=["--import","./node_modules/tsx/dist/loader.mjs"]
        if command=="source-inventory":
            safe_args=["node",*loader,"scripts/recovery-inventory.mjs","--root","<stage>","--mode",mode]
            args=[str(node),*loader,"scripts/recovery-inventory.mjs","--root",str(root),"--mode",mode]
            if python_enabled:
                args+=["--python",str(python)];safe_args+=["--python","<python>"]
            for r in specs:
                args+=["--file",r["stagePath"]];safe_args+=["--file","<"+r["id"]+">"]
        else:
            safe_args=["node",*loader,"scripts/cli.ts","<stage>","--format","json"]
            args=[str(node),*loader,"scripts/cli.ts",str(root),"--format","json"]
            if command=="default-python-syntax":
                args+=["--python-syntax",str(python)];safe_args+=["--python-syntax","<python>"]
        if extra:
            # Only inert controlled test options with literal allowlisted flags.
            if any(x not in ("--exclude","omit.py","--redact") for x in extra):
                raise ValueError("unsupported-test-argument")
            args+=list(extra);safe_args+=list(extra)
        raw=run_bounded(args,cwd=source_root,env=env,timeout=timeout)
        post=stage_identity(specs,root)
        if pre!=post:raise ValueError("stage-mutation")
        runtime_tier=(("installed-tsx" if "tsx" in identity else "node-type-stripping-adapter") if command!="source-inventory" else ("native-node-entrypoint-supplied-kit" if direct_source else "node-source-kit-resolver-adapter"))
        failure=None
        files=[];aggregate={}
        if raw["spawnFailed"]:failure="child-process-unavailable"
        elif raw["timedOut"]:failure="child-timeout"
        elif raw["overflow"]:failure="child-output-limit"
        elif not raw.get("streamComplete",True):failure="child-stream-not-closed"
        else:
            try:
                if raw["exit"] not in (0,2):raise ValueError("unexpected-exit")
                report=unique_json(raw["stdout"])
                if command=="source-inventory":
                    files,aggregate=safe_source_facts(report,specs,contents,mode)
                elif "--redact" in extra:
                    # Native restricted report deliberately not file-addressable.
                    raise ValueError("restricted-contract-incomparable")
                else:
                    known={x[0] for x in unique_json((source_root/"src/lib/rule-identifiers.json").read_bytes())}
                    known|={"AES API","SHA-384","HMAC-SHA256","HMAC-SHA512"}
                    files,aggregate=safe_default_facts(report,specs,contents,known,command)
            except (ValueError,KeyError,IndexError,TypeError,AttributeError,UnicodeError) as e:
                failure="report-rejected-"+(str(e) if isinstance(e,ValueError) and str(e) in FAILURE_DETAILS else "invalid-contract")
        if failure:
            state="unavailable" if raw["spawnFailed"] or raw["timedOut"] else "error"
            files=[mkfile(r,status=state,reasons=[failure],parser="not-reported",seen=None) for r in specs]
            aggregate={"reportedFiles":None,"reportedBytes":None,"reportedFindings":None,"incomplete":None,"unattributedPredictions":None,"privacyWithheld":None}
        receipt={"version":1,"runId":sha(canonical([command,mode,group_id,pre,manifest_sha,tree,identity,runtime_tier,list(extra),python_enabled]))[:24],
            "command":command,"mode":mode,"group":group_id,"manifestSha256":manifest_sha,"benchmarkTree":tree,
            "sourceDigestBefore":pre,"sourceDigestAfter":post,"runtime":identity,"evidenceTier":runtime_tier,
            "argv":safe_args,"staging":"isolated-direct-basename" if mode=="isolated" else "project-preserved-snapshot-relative",
            "exit":raw["exit"],"timedOut":raw["timedOut"],"overflow":raw["overflow"],"artifactVersion":"1.13" if command!="source-inventory" else "1",
            "stdoutSha256":raw.get("stdoutHash",sha(raw["stdout"])),"stderrSha256":raw.get("stderrHash",sha(raw["stderr"])),
            "stdoutBytes":raw.get("stdoutCaptured",len(raw["stdout"])),"stderrBytes":raw.get("stderrCaptured",len(raw["stderr"])),
            "timingMs":raw["timingMs"],"failure":failure,"summary":aggregate,"files":files}
        return receipt

def run_fresh(handoff:Path,output:Path,timeout:float=45,*,source_root:Path|None=None,runtime_root:Path|None=None,commands=COMMANDS,modes=MODES,tree:str|None=None,workers:int=2,installed:bool=False):
    from parity_provenance import validate_manifest
    handoff=Path(handoff).resolve(strict=True)
    output=Path(output)
    source_root=Path(source_root or Path(__file__).resolve().parent.parent).resolve(strict=True)
    runtime_root=Path(runtime_root or source_root).resolve(strict=True)
    output_parent=output.parent.resolve(strict=True);output=output_parent/output.name
    if within(output,source_root) or within(output,handoff) or within(output,runtime_root) or output.exists() or output.is_symlink():raise ValueError("output-must-be-fresh-and-external")
    if not 1<=workers<=4 or not 0<timeout<=600 or set(commands)-set(COMMANDS) or set(modes)-set(MODES) or len(set(commands))!=len(commands) or len(set(modes))!=len(modes):raise ValueError("runner-options")
    manifest=validate_manifest(handoff)
    if len(manifest)!=31:raise ValueError("unexpected-manifest-count")
    manifest_sha=sha(canonical(manifest))
    jobs=[]
    groups=collections.defaultdict(list)
    for r in manifest:groups[r["repo"]].append(r)
    for command in commands:
        for mode in modes:
            grouped=([r] for r in manifest) if mode=="isolated" else (groups[k] for k in sorted(groups))
            for rows in grouped:jobs.append((command,mode,rows))
    with tempfile.TemporaryDirectory(prefix="qs-parity-runtime-") as t:
        node,python,identity=local_tools(source_root,runtime_root,Path(t))
    pinned=kit_identity(handoff,runtime_root)
    if any(identity[k]!=pinned[k] for k in ("typescript","ajv")):raise ValueError("runtime-version-mismatch")
    identity.update(pinned)
    if installed:
        if runtime_root != source_root: raise ValueError("installed-runtime-root")
        identity.update(tsx_identity(source_root))
    def job(j):
        command,mode,rows=j
        return run_one(handoff,rows,command,mode,source_root=source_root,runtime_root=runtime_root,node=node,python=python,
                       identity=identity,manifest_sha=manifest_sha,tree=tree,timeout=timeout)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        receipts=list(pool.map(job,jobs))
    # Write exclusive private file in authorized fresh output parent.
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        for r in receipts:stream.write(canonical(r)+b"\n")
    return receipts

def _receipt_guard(ok: bool, reason: str):
    if not ok:raise ValueError("receipt-"+reason)

def validate_receipts(handoff, rows, *, tree, commands=COMMANDS, modes=MODES):
    """Validate complete fresh/replay receipt population against admitted source.
    Digest syntax/consistency checks don't authenticate unaudited raw child data;
    the caller must also verify immutable receipt bytes against its seal.
    """
    from parity_provenance import validate_manifest
    handoff=Path(handoff).resolve(strict=True)
    manifest=validate_manifest(handoff)
    byid={x["id"]:x for x in manifest}
    groups=collections.defaultdict(list)
    for r in manifest:groups[r["repo"]].append(r["id"])
    expected={}
    for command in commands:
        for mode in modes:
            if mode=="isolated":
                expected.update({(command,mode,r["id"]):[r["id"]] for r in manifest})
            elif mode=="project":
                expected.update({(command,mode,k):sorted(v) for k,v in groups.items()})
            else:raise ValueError("receipt-mode")
    _receipt_guard(isinstance(rows,list) and len(rows)==len(expected),"invocation-count")
    manifest_sha=sha(canonical(manifest))
    pinned=kit_identity(handoff)
    installed = any(isinstance(row,dict) and row.get("evidenceTier") == "installed-tsx" for row in rows)
    if installed: pinned.update(tsx_identity(Path(__file__).resolve().parents[1]))
    loader_sha=sha((Path(__file__).resolve().parent/"test-phase1-writer-loader.mjs").read_bytes())
    seen=set();ids=set()
    known={x[0] for x in unique_json((Path(__file__).resolve().parent.parent/"src/lib/rule-identifiers.json").read_bytes())}|{"AES API","SHA-384","HMAC-SHA256","HMAC-SHA512"}
    hex64=lambda x:isinstance(x,str) and re.fullmatch(r"[a-f0-9]{64}",x) is not None
    cnt=lambda x:x is None or (type(x)==int and x>=0)
    for row in rows:
        req={"version","runId","command","mode","group","manifestSha256","benchmarkTree","sourceDigestBefore","sourceDigestAfter","runtime","evidenceTier","argv","staging","exit","timedOut","overflow","artifactVersion","stdoutSha256","stderrSha256","stdoutBytes","stderrBytes","timingMs","failure","summary","files"}
        _receipt_guard(isinstance(row,dict) and set(row)==req,"invocation-shape")
        cmd,mode,group=key=row["command"],row["mode"],row["group"]
        _receipt_guard(key in expected and key not in seen and row["runId"] not in ids,"invocation-membership")
        seen.add(key);ids.add(row["runId"])
        _receipt_guard(row["version"]==1 and row["manifestSha256"]==manifest_sha and row["benchmarkTree"]==tree,"binding")
        _receipt_guard(all(hex64(row[x]) for x in ("sourceDigestBefore","sourceDigestAfter","stdoutSha256","stderrSha256")),"digest")
        _receipt_guard(type(row["timedOut"]) is bool and type(row["overflow"]) is bool and all(cnt(row[x]) and row[x] is not None for x in ("stdoutBytes","stderrBytes","timingMs")),"child-limits")
        _receipt_guard(row["exit"] is None or type(row["exit"]) is int,"exit-type")
        _receipt_guard(row["failure"] is None or row["failure"] in FAILURES,"failure-code")
        _receipt_guard(row["failure"] is not None or (row["exit"] in (0,2) and not row["timedOut"] and not row["overflow"]),"child-exit")
        _receipt_guard(isinstance(row["runtime"],dict) and set(row["runtime"])==({"node","python","platform","loaderSha256"} | set(pinned)) and row["runtime"]["loaderSha256"]==loader_sha and all(row["runtime"][k]==v for k,v in pinned.items()),"runtime-shape")
        for k,pat in (("node",r"v[0-9]+[.][0-9]+[.][0-9]+"),("python",r"Python [0-9]+[.][0-9]+[.][0-9]+"),("platform",r"linux|win32|darwin|freebsd[0-9]*"),("typescript",r"unavailable|[0-9]+[.][0-9]+[.][0-9]+"),("ajv",r"unavailable|[0-9]+[.][0-9]+[.][0-9]+")):
            _receipt_guard(isinstance(row["runtime"][k],str) and re.fullmatch(pat,row["runtime"][k]) is not None,"runtime-value")
        _receipt_guard(row["evidenceTier"] in ({"installed-tsx" if installed else "node-type-stripping-adapter"} if cmd!="source-inventory" else {"native-node-entrypoint-supplied-kit","node-source-kit-resolver-adapter"}),"lane")
        _receipt_guard(row["artifactVersion"]==("1.13" if cmd!="source-inventory" else "1"),"artifact-version")
        _receipt_guard(row["staging"]==("isolated-direct-basename" if mode=="isolated" else "project-preserved-snapshot-relative"),"staging")
        file_ids=expected[key]
        expected_stage=[]
        for fid in file_ids:
            r=byid[fid];p=PurePosixPath(r["path"])
            stage=p.name if mode=="isolated" else "/".join(p.parts[2:])
            expected_stage.append([fid,stage,r["sha256"],r["bytes"]])
        digest=sha(canonical(expected_stage))
        _receipt_guard(row["sourceDigestBefore"]==row["sourceDigestAfter"]==digest,"stage")
        rid=sha(canonical([cmd,mode,group,digest,manifest_sha,tree,row["runtime"],row["evidenceTier"],[],True]))[:24]
        _receipt_guard(row["runId"]==rid,"invocation-id")
        loader=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]
        if row["evidenceTier"]=="native-node-entrypoint-supplied-kit":loader=["node"]
        if row["evidenceTier"]=="installed-tsx":loader=["node","--import","./node_modules/tsx/dist/loader.mjs"]
        if cmd=="source-inventory":
            args=loader+["scripts/recovery-inventory.mjs","--root","<stage>","--mode",mode,"--python","<python>"]
            for fid in file_ids:args+=["--file","<"+fid+">"]
        else:
            args=loader+["scripts/cli.ts","<stage>","--format","json"]
            if cmd=="default-python-syntax":args+=["--python-syntax","<python>"]
        _receipt_guard(row["argv"]==args,"argv")
        _receipt_guard(isinstance(row["files"],list) and [f["fileId"] for f in row["files"]]==file_ids,"file-membership")
        prediction_ids=set()
        for f in row["files"]:
            req={"fileId","sha256","bytes","status","reasons","seenBytes","parserStatus","predictions","coverage"}
            _receipt_guard(isinstance(f,dict) and set(f)==req,"file-shape")
            ref=byid[f["fileId"]]
            _receipt_guard(f["sha256"]==ref["sha256"] and f["bytes"]==ref["bytes"],"file-identity")
            _receipt_guard(f["status"] in {"complete","partial","error","unavailable"} and cnt(f["seenBytes"]) and f["seenBytes"] in {None,0,ref["bytes"]},"file-state")
            _receipt_guard(isinstance(f["reasons"],list) and f["reasons"] and f["reasons"]==sorted(set(f["reasons"])) and all(x in FILE_REASONS for x in f["reasons"]),"file-reasons")
            _receipt_guard(f["parserStatus"] in SYNTAX|{"not-reported","withheld","other-withheld"},"file-parser")
            _receipt_guard(isinstance(f["coverage"],dict) and set(f["coverage"])<={"language","scope","longLines","limitReached","projectIncomplete","readDigestKind","resolvedCalls","unresolvedCalls","interproceduralCalls"},"coverage-shape")
            for ck,cv in f["coverage"].items():
                if ck in {"language","scope","readDigestKind"}:_receipt_guard(cv in {"python","javascript","typescript","unsupported","syntax-only","withheld","utf8-bom-stripped-crlf-normalized"},"coverage-enum")
                elif ck in {"limitReached","projectIncomplete"}:_receipt_guard(type(cv) is bool,"coverage-bool")
                else:_receipt_guard(type(cv) is int and cv>=0,"coverage-number")
            _receipt_guard(isinstance(f["predictions"],list) and len(f["predictions"])<=16000 and (f["status"] not in {"unavailable","error"} or not f["predictions"]),"predictions-shape")
            text=safe_read(handoff,ref["path"]).decode("utf-8")
            for pred in f["predictions"]:
                if cmd=="source-inventory":
                    _receipt_guard(set(pred)=={"id","family","evidenceTier","start","end","anchorStart","anchorEnd","operation","role","provider","origin","uncertainty"} and re.fullmatch("rec1-[a-f0-9]{40}",pred["id"]) is not None,"source-prediction-shape")
                    a,b,c,d=(pred[x] for x in ("start","end","anchorStart","anchorEnd"))
                    _receipt_guard(all(type(x)==int for x in (a,b,c,d)) and 0<=a<=c<d<=b<=len(text),"source-span")
                    _receipt_guard(pred["evidenceTier"]=="source-only" and pred["origin"] in {"call","configuration","declaration"} and pred["uncertainty"] in SOURCE_UNCERTAINTY|{"other-withheld"},"source-semantics")
                    _receipt_guard(all(pred[k] in values for k,values in SOURCE_VOCAB.items()),"source-taxonomy")
                else:
                    required={"id","family","ruleCategory","evidenceTier","evidenceScope","line","column","point"}
                    permitted=required|{"coordinateStatus","sourceContextKind","callee","operation","flowAlgorithm","bindingMethod","conditional","algorithmStatus","invocationPoint"}
                    _receipt_guard(required<=set(pred)<=permitted and re.fullmatch("qs1-[a-f0-9]{64}",pred["id"]) is not None,"default-prediction-shape")
                    _receipt_guard(pred["evidenceTier"] in {"metadata-only","bound-static","text"} and pred["evidenceScope"] in {"source-bound","metadata-only"} and (pred["evidenceTier"]=="metadata-only")== (pred["evidenceScope"]=="metadata-only"),"default-tier")
                    _receipt_guard(pred["family"] in known and pred["ruleCategory"] in {"Asymmetric","Hash","Symmetric","Protocol","Key Exchange"},"default-family")
                    if "callee" in pred:_receipt_guard(known_callee(pred["callee"])==pred["callee"],"callee")
                    if "operation" in pred:_receipt_guard(pred["operation"] in OPERATIONS,"operation")
                    if "flowAlgorithm" in pred:_receipt_guard(pred["flowAlgorithm"] in known,"flow-algorithm")
                    if "conditional" in pred:_receipt_guard(type(pred["conditional"]) is bool,"conditional")
                    if "algorithmStatus" in pred:_receipt_guard(pred["algorithmStatus"] in {"known-family","unresolved-key-type"},"algorithm-status")
                    if "bindingMethod" in pred:_receipt_guard(pred["bindingMethod"] in METHODS,"method")
                    if "sourceContextKind" in pred:_receipt_guard(pred["sourceContextKind"] in CONTEXTS|{"other-withheld"},"context")
                    _receipt_guard(type(pred["line"]) is int and pred["line"]>=1 and (pred["column"] is None or type(pred["column"]) is int and pred["column"]>=1),"point-type")
                    if pred["column"] is not None:
                        try:actual=point_cp(text,pred["line"],pred["column"])
                        except ValueError:actual=None
                        _receipt_guard(pred["point"]==actual,"default-point")
                    else:_receipt_guard(pred["point"] is None,"default-point-absent")
                    if "invocationPoint" in pred:_receipt_guard(type(pred["invocationPoint"]) is int and 0<=pred["invocationPoint"]<=len(text),"invocation-point")
                    if "coordinateStatus" in pred:_receipt_guard(pred["coordinateStatus"]=="invalid-point-withheld" and pred["point"] is None,"coordinate-status")
                _receipt_guard(pred["id"] not in prediction_ids,"duplicate-prediction")
                prediction_ids.add(pred["id"])
        summ=row["summary"]
        required={"reportedFiles","reportedBytes","reportedFindings","incomplete","privacyWithheld","unattributedPredictions"}
        _receipt_guard(isinstance(summ,dict) and required<=set(summ)<=required|{"withheldSyntaxStatusCounts"},"summary-shape")
        _receipt_guard(all(cnt(summ[x]) for x in ("reportedFiles","reportedBytes","reportedFindings","unattributedPredictions")) and all(summ[x] is None or type(summ[x]) is bool for x in ("incomplete","privacyWithheld")),"summary-types")
        if "withheldSyntaxStatusCounts" in summ:_receipt_guard(isinstance(summ["withheldSyntaxStatusCounts"],dict) and all(k in SYNTAX|{"other-withheld"} and type(v) is int and v>=0 for k,v in summ["withheldSyntaxStatusCounts"].items()),"withheld-statuses")
        if row["failure"] is None:
            _receipt_guard(summ["reportedFindings"]==len(prediction_ids)+summ["unattributedPredictions"],"prediction-count")
            _receipt_guard(summ["reportedFiles"]<=len(file_ids) and summ["reportedBytes"]<=sum(byid[x]["bytes"] for x in file_ids),"aggregate-bounds")
            if not summ["privacyWithheld"] or all(f["seenBytes"] is not None for f in row["files"]):
                _receipt_guard(summ["reportedBytes"]==sum(f["seenBytes"] or 0 for f in row["files"]),"read-byte-count")
                if cmd!="source-inventory":
                    _receipt_guard(summ["reportedFiles"]==sum(f["seenBytes"] is not None and f["seenBytes"]>0 for f in row["files"]),"read-file-count")
            _receipt_guard(row["exit"]==(2 if summ["incomplete"] else 0),"exit-coverage")
        else:_receipt_guard(not prediction_ids and all(summ[k] is None for k in required),"failed-report-claims")
    _receipt_guard(seen==set(expected),"missing-invocations")
    return rows

def summarize_invocation(row):
    """Redacted machine-readable invocation links; raw receipts remain separate."""
    return {"id":row["runId"],"command":row["command"],"mode":row["mode"],"group":row["group"],
        "runtime":row["runtime"],"evidenceTier":row["evidenceTier"],"exit":row["exit"],
        "timedOut":row["timedOut"],"overflow":row["overflow"],"failure":row["failure"],"summary":row["summary"],
        "files":[{k:f[k] for k in ("fileId","sha256","bytes","status","seenBytes","reasons","parserStatus","coverage")}|{"predictionCount":len(f["predictions"]),"predictionIds":[p["id"] for p in f["predictions"]]} for f in row["files"]]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handoff",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--timeout",type=float,default=45);p.add_argument("--source-root",type=Path);p.add_argument("--runtime-root",type=Path)
    p.add_argument("--tree");p.add_argument("--workers",type=int,default=2)
    p.add_argument("--command",choices=COMMANDS,action="append");p.add_argument("--mode",choices=MODES,action="append")
    args=p.parse_args()
    rows=run_fresh(args.handoff,args.output,args.timeout,source_root=args.source_root,runtime_root=args.runtime_root,
                   commands=tuple(args.command) if args.command else COMMANDS,modes=tuple(args.mode) if args.mode else MODES,tree=args.tree,workers=args.workers)
    print(json.dumps({"invocations":len(rows),"exits":dict(collections.Counter(str(x["exit"]) for x in rows)),
                      "failures":dict(collections.Counter(str(x["failure"]) for x in rows))},sort_keys=True))
if __name__=="__main__":
    # -I excludes script directory; import only the neighboring owned module.
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    main()
