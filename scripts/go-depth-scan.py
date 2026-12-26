"""Disabled-by-default Go source-only scaffold. Development replay also uses the validated protocol."""
from __future__ import annotations
import argparse,base64,hashlib,json,os
from pathlib import Path,PurePosixPath
import platform,re,signal,subprocess,tempfile,threading
ROOT=Path(__file__).resolve().parent
WORKER=ROOT/"go-source-worker.go"
MAX_FILE=256*1024;MAX_TOTAL=2*1024*1024;MAX_FILES=64;MAX_OUTPUT=2*1024*1024;MAX_STDERR=64*1024
RULES={
 "crypto/tls.Dial":("TLS","connection-source-call"),"crypto/tls.DialWithDialer":("TLS","connection-source-call"),
 "crypto/tls.Client":("TLS","client-configuration"),"crypto/tls.Server":("TLS","server-configuration"),"crypto/tls.Listen":("TLS","connection-source-call"),
 "crypto/x509.ParseCertificate":("x509","parse-certificate"),"crypto/x509.NewCertPool":("x509","certificate-pool"),"crypto/x509.SystemCertPool":("x509","certificate-pool"),
 "crypto/rsa.GenerateKey":("RSA","key-generation"),"crypto/ecdsa.GenerateKey":("ECDSA","key-generation"),"crypto/ed25519.GenerateKey":("Ed25519","key-generation"),
 "crypto/aes.NewCipher":("AES","factory"),"crypto/cipher.NewGCM":("AEAD","factory"),"crypto/hmac.New":("HMAC","factory"),
 "crypto/sha256.New":("SHA-256","factory"),"crypto/sha256.Sum256":("SHA-256","digest"),"crypto/sha512.New":("SHA-512","factory"),"crypto/sha512.Sum512":("SHA-512","digest"),
 "crypto/rand.Read":("crypto-rand","random-bytes"),"crypto/rand.Int":("crypto-rand","random-integer"),"math/rand.Read":("math-rand","noncrypto-random"),"math/rand.Int":("math-rand","noncrypto-random"),
 "crypto/tls.Config":("TLS","configuration"),"crypto/x509.Certificate":("x509","declaration"),"crypto/x509.CertPool":("x509","declaration"),
}
TLS_VALUES={"TLS1.0","TLS1.1","TLS1.2","TLS1.3","unknown"}
CONFIG={"MinVersion":TLS_VALUES,"MaxVersion":TLS_VALUES,"InsecureSkipVerify":{"true","false","unknown"},"ServerName":{"specified-unverified","unknown"}}
REASONS={"parse-error","analysis-limit","invalid-span","dot-import-unsupported","ambiguous-import","binding-shadowed","build-context-unknown","package-wrapper-unmodeled","multi-return-unmodeled","control-flow-unmodeled","duplicate-config-key"}
FILE_STATUSES={"parsed","partial","parse-error"}
PLATFORM_PARTS={"aix","android","darwin","dragonfly","freebsd","illumos","ios","js","linux","netbsd","openbsd","plan9","solaris","wasip1","windows","386","amd64","arm","arm64","loong64","mips","mipsle","mips64","mips64le","ppc64","ppc64le","riscv64","s390x","wasm"}
class Invalid(ValueError):pass
def need(value):
    if not value:raise Invalid("invalid-request")
def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise Invalid("duplicate-field")
        result[k]=v
    return result
def decode(raw):
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Invalid("invalid-number")))
def allowed(path):
    return all("holdout" not in x.lower() and "reservation" not in x.lower() and x.lower() not in {".git","evaluation","freeze"} for x in path.parts)
def read_capped(path,limit):
    with path.open("rb") as f:raw=f.read(limit+1)
    need(len(raw)<=limit);return raw
def secure_read(root,relative):
    if os.name=="posix" and hasattr(os,"O_NOFOLLOW"):
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for part in relative.parts[:-1]:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=child
            source=os.open(relative.parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            try:
                import stat
                need(stat.S_ISREG(os.fstat(source).st_mode))
                with os.fdopen(source,"rb") as f:source=None;raw=f.read(MAX_FILE+1)
                need(len(raw)<=MAX_FILE);return raw
            finally:
                if source is not None:os.close(source)
        finally:os.close(fd)
    path=root
    for name in relative.parts:path=path/name;need(not path.is_symlink())
    need(path.is_file() and path.resolve().is_relative_to(root))
    return read_capped(path,MAX_FILE)
def read_manifest(manifest,root):
    need(allowed(manifest.absolute()) and allowed(root.absolute()) and manifest.is_file() and not manifest.is_symlink() and root.is_dir() and not root.is_symlink())
    root=root.resolve(strict=True);need(allowed(root) and allowed(manifest.resolve(strict=True)))
    obj=decode(read_capped(manifest,128*1024))
    need(type(obj) is dict and set(obj)=={"version","files"} and obj["version"]==1 and type(obj["files"]) is list and 0<len(obj["files"])<=MAX_FILES)
    files=[];seen=set();total=0
    for row in obj["files"]:
        need(type(row) is dict and set(row)=={"path","sha256"} and isinstance(row["path"],str) and isinstance(row["sha256"],str))
        s=row["path"];p=PurePosixPath(s)
        need(0<len(s)<=512 and not p.is_absolute() and p.as_posix()==s and "\\" not in s and ":" not in s and all(ord(c)>=32 for c in s))
        need(p.suffix==".go" and all(x not in ("",".","..") for x in p.parts) and allowed(p))
        key=str(p).casefold();need(key not in seen);seen.add(key)
        raw=secure_read(root,p);total+=len(raw);need(total<=MAX_TOTAL and hashlib.sha256(raw).hexdigest()==row["sha256"])
        raw.decode("utf-8","strict")
        stem=p.stem.split("_");hint=len(stem)>1 and any(x in PLATFORM_PARTS for x in stem[-2:])
        files.append((row["sha256"],raw,hint))
    return files
def encode(files):
    lines=[f"QSGO/1\t{len(files)}"]+[f"F\t{i}\t{sha}\t{base64.b64encode(raw).decode('ascii')}" for i,(sha,raw,_) in enumerate(files,1)]
    return ("\n".join(lines+["END"])+"\n").encode("ascii")
def run(argv,cwd,env,payload,timeout,stdout_limit=MAX_OUTPUT):
    # Only explicitly trusted compiler/worker commands. Never launch target source.
    try:p=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=(os.name!="nt"))
    except OSError:return "unavailable",None
    out=bytearray();err=bytearray();over=threading.Event()
    def kill():
        try:
            if os.name=="nt":p.kill()
            else:os.killpg(p.pid,signal.SIGKILL)
        except (OSError,ProcessLookupError):
            try:p.kill()
            except OSError:pass
    def drain(stream,buf,limit):
        try:
            while True:
                data=stream.read(8192)
                if not data:break
                if len(buf)+len(data)>limit:over.set();kill();break
                buf.extend(data)
        except (OSError,ValueError):pass
        finally:stream.close()
    def feed():
        try:p.stdin.write(payload);p.stdin.close()
        except (OSError,ValueError):pass
    th=[threading.Thread(target=feed,daemon=True),threading.Thread(target=drain,args=(p.stdout,out,stdout_limit),daemon=True),threading.Thread(target=drain,args=(p.stderr,err,MAX_STDERR),daemon=True)]
    for t in th:t.start()
    status="ok"
    try:p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:status="timeout";kill();p.wait()
    except KeyboardInterrupt:status="canceled";kill();p.wait()
    for t in th:t.join(timeout=2)
    if status!="ok":return status,None
    if over.is_set() or any(t.is_alive() for t in th):return "invalid-response",None
    if p.returncode: return "nonzero",None
    return "ok",bytes(out)

def probe_go(root,tmp):
    # Never use PATH 'go': it can be a board game. Require explicit genuine
    # GOROOT layout, source tree, compiler tool and offline version verification.
    if root is None or platform.system()!="Linux":return None
    root=Path(root)
    if not root.is_absolute() or not allowed(root) or not root.is_dir():return None
    root=root.resolve();arch={"x86_64":"amd64","amd64":"amd64","aarch64":"arm64","arm64":"arm64"}.get(platform.machine().lower())
    if arch is None:return None
    go=root/"bin/go";compiler=root/"pkg/tool"/("linux_"+arch)/"compile";parser=root/"src/go/parser/parser.go";version=root/"VERSION"
    try:
        if not all(x.is_file() and x.resolve().is_relative_to(root) for x in (go,compiler,parser,version)) or not all(os.access(x,os.X_OK) for x in (go,compiler)):return None
        v=read_capped(version,512).decode("ascii").splitlines()[0]
        m=re.fullmatch(r"go1\.(\d+)(?:\.\d+)?(?:[a-z0-9]+)?",v)
        if not m or int(m.group(1))<20:return None
    except (OSError,ValueError,UnicodeError,IndexError):return None
    env={"GOROOT":str(root),"GO111MODULE":"off","GOTOOLCHAIN":"local","GOPROXY":"off","GOSUMDB":"off","GOENV":"off","GOFLAGS":"","GOVCS":"*:off","CGO_ENABLED":"0","HOME":str(tmp),"GOCACHE":str(tmp/"cache"),"GOMODCACHE":str(tmp/"modcache"),"GOPATH":str(tmp/"gopath"),"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
    for p in ("cache","modcache","gopath"):(tmp/p).mkdir()
    state,raw=run([str(go),"version"],tmp,env,b"",5,1024)
    if state!="ok" or not re.fullmatch(rb"go version go1\.\d+(?:\.\d+)?(?:[a-z0-9]+)? linux/[a-z0-9]+\n?",raw):return None
    state,raw=run([str(go),"tool","compile","-V"],tmp,env,b"",5,1024)
    if state!="ok" or not raw.startswith(b"compile version go1."):return None
    return go,env
def native(files,root,timeout):
    with tempfile.TemporaryDirectory(prefix="qs-go-trusted-") as td:
        tmp=Path(td);tool=probe_go(root,tmp)
        if tool is None:return "parser-unavailable",None
        go,env=tool;exe=tmp/"qs-go-source-parser"
        # Build only the scanner-owned file with stdlib imports, offline.
        state,_=run([str(go),"build","-trimpath","-buildvcs=false","-o",str(exe),str(WORKER.resolve())],tmp,env,b"",60,1024)
        if state!="ok" or not exe.is_file():return "worker-build-failed",None
        state,raw=run([str(exe)],tmp,env,encode(files),timeout)
        if state!="ok":return ("timeout" if state=="timeout" else "canceled" if state=="canceled" else "invalid-response"),None
        try:return "response",decode(raw)
        except (ValueError,UnicodeError,RecursionError):return "invalid-response",None
def point(raw,pos):
    need(type(pos) is dict and set(pos)=={"line","column","byteOffset"} and all(type(v) is int for v in pos.values()))
    offset=pos["byteOffset"];need(0<=offset<=len(raw))
    prefix=raw[:offset].decode("utf-8","strict")
    tail=prefix.rsplit("\n",1)[-1];expected={"line":prefix.count("\n")+1,"column":len(tail.encode("utf-16-le"))//2+1,"byteOffset":offset}
    need(pos==expected);return offset
def validate(obj,files):
    need(type(obj) is dict and set(obj)=={"version","status","files"} and obj["version"]==1 and obj["status"] in {"parsed","partial"} and type(obj["files"]) is list and len(obj["files"])==len(files))
    for ordinal,(row,(sha,raw,_)) in enumerate(zip(obj["files"],files),1):
        need(type(row) is dict and set(row)=={"ordinal","sha256","status","reasonCodes","observations"} and type(row["ordinal"]) is int and row["ordinal"]==ordinal and row["sha256"]==sha and row["status"] in FILE_STATUSES)
        reasons=row["reasonCodes"];obs=row["observations"];need(type(reasons) is list and all(isinstance(x,str) and x in REASONS for x in reasons) and len(set(reasons))==len(reasons) and len(reasons)<=32)
        need(type(obs) is list and len(obs)<=2048)
        if row["status"]=="parse-error":need(not obs and "parse-error" in reasons)
        if row["status"]=="parsed":need(not reasons)
        if row["status"]=="partial":need(bool(reasons))
        seen=set()
        for x in obs:
            need(type(x) is dict and set(x)=={"start","end","family","api","role","certainty","evidence","context","configuration"})
            start,end=point(raw,x["start"]),point(raw,x["end"]);need(start<end)
            need(x["api"] in RULES and (x["family"],x["role"])==RULES[x["api"]] and x["certainty"]=="definite" and x["evidence"]=="source-only" and x["context"]=="application-or-unknown")
            cfg=x["configuration"];need(type(cfg) is dict)
            if x["api"]=="crypto/hmac.New":
                need(cfg in ({},{"digest":"SHA-256"}))
            else:
                need(set(cfg)<=set(CONFIG) and (not cfg or x["api"]=="crypto/tls.Config"))
                need(all(isinstance(v,str) and v in CONFIG[k] for k,v in cfg.items()))
            key=(start,end,x["api"]);need(key not in seen);seen.add(key)
    need((obj["status"]=="parsed")==all(row["status"]=="parsed" for row in obj["files"]))
    return obj
def failure(files,status):
    return {"version":1,"status":status,"files":[{"ordinal":i,"sha256":sha,"status":status,"reasonCodes":[status],"observations":[]} for i,(sha,_,_) in enumerate(files,1)]}
def scan(files,root=None,timeout=15.0):
    need(type(timeout) in (float,int) and 0<timeout<=15)
    status,obj=native(files,root,timeout)
    if status=="response":
        try:obj=validate(obj,files)
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):obj=failure(files,"invalid-response")
    else:obj=failure(files,status)
    for row,(_,_,hint) in zip(obj["files"],files):
        if hint and row["status"] in {"parsed","partial"}:
            row["status"]="partial";row["reasonCodes"]=sorted(set(row["reasonCodes"])|{"platform-filename-unknown"});obj["status"]="partial"
    parsed=sum(r["status"]=="parsed" for r in obj["files"]);unavailable=sum(r["status"]=="parser-unavailable" for r in obj["files"])
    return {**obj,"adapter":"go-source-only","coverage":{"requestedFiles":len(files),"parsedFiles":parsed,"partialFiles":len(files)-parsed-unavailable,"unavailableFiles":unavailable,"observations":sum(len(r["observations"]) for r in obj["files"])}}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--enable-go-source",action="store_true");p.add_argument("--go-root",type=Path);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--data-root",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if not a.enable_go_source:p.error("Go source adapter disabled unless explicitly enabled")
    try:
        need(not a.output.exists() and not a.output.is_symlink() and not a.output.resolve().is_relative_to(a.data_root.resolve()))
        result=scan(read_manifest(a.manifest,a.data_root),a.go_root)
        with a.output.open("x",encoding="utf-8",newline="\n") as f:json.dump(result,f,sort_keys=True,separators=(",",":"));f.write("\n")
        print(json.dumps({"adapter":"go-source-only","status":result["status"],"coverage":result["coverage"]},sort_keys=True))
        return 0 if result["status"]=="parsed" else 2
    except (Invalid,ValueError,UnicodeError,OSError,TypeError,RecursionError):
        print('{"adapter":"go-source-only","status":"invalid-request"}');return 1
if __name__=="__main__":raise SystemExit(main())
