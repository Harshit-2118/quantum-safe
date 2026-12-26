"""Trusted synthetic boundary controls for Java sidecar; no target code execution."""
from __future__ import annotations
import argparse, base64, hashlib, importlib.util, json, os, pathlib, shutil, signal, subprocess, sys, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("java_depth_scan",ROOT/"java-depth-scan.py")
adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
SOURCE='import javax.crypto.Cipher;\nclass Case { void f(){ Cipher.getInstance("AES/GCM/NoPadding"); } }\n'
def input_file(text=SOURCE):
    raw=text.encode("utf-8");return hashlib.sha256(raw).hexdigest(),raw,text

def direct(java,payload):
    if not java:return None,None
    with tempfile.TemporaryDirectory(prefix="qs-java-boundary-") as d:
        env={"LANG":"C.UTF-8","LC_ALL":"C.UTF-8","TEMP":d,"TMP":d}
        if os.name=="nt":
            env["SystemRoot"]=os.environ["SystemRoot"]
        result=subprocess.run([java,"-Xmx256m","-Djava.io.tmpdir="+d,str(adapter.WORKER)],input=payload,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              cwd=d,env=env,timeout=20)
    return result.returncode,json.loads(result.stdout.decode("utf-8"))

def rejected(fn):
    try:fn();return False
    except (adapter.Invalid,ValueError,OSError,UnicodeError,TypeError):return True

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True)
    a=p.parse_args();java=a.java;results=[]
    def run(i,f,fidelity="native-java-worker+host"):
        start=time.monotonic()
        try:
            if "native" in fidelity and not java:status="skip";detail="parser-unavailable"
            else:ok,detail=f();status="pass" if ok else "fail"
        except Exception as error:status="fail";detail="unexpected-test-error-"+type(error).__name__
        results.append({"id":i,"state":status,"fidelity":fidelity,"detail":detail,"elapsedMs":round((time.monotonic()-start)*1000,1)})
    def raw_status(payload,wanted):
        rc,obj=direct(java,payload);return rc!=0 and obj["status"]==wanted and obj["files"]==[],obj["status"]
    files=[input_file()]
    run("JAVA-B01",lambda:(adapter.scan(files,[],{},"/nonexistent/qs-java")["status"]=="parser-unavailable","coverage-unavailable"),"host")
    # Protocol 2 now opts into canonical anchors. The original truncated
    # payload is malformed, while an unknown version must still be rejected.
    run("JAVA-B02",lambda:raw_status(b"QSJAVA/3\t1\t0\t0\nEND\n","unsupported-protocol"))
    run("JAVA-B02-MALFORMED-V2",lambda:raw_status(b"QSJAVA/2\t1\t0\t0\nEND\n","invalid-request"))
    def protocol_compatibility():
        default=adapter.scan(files,[],{},java)
        canonical=adapter.scan(files,[],{},java,canonical_anchors=True)
        before=default["files"][0]["observations"]
        after=canonical["files"][0]["observations"]
        ok=(default["status"]==canonical["status"]=="parsed" and
            default["version"]==1 and canonical["version"]==2 and
            len(before)==len(after)==1 and "canonicalAnchor" not in before[0] and
            after[0].get("canonicalAnchor")=={"line":2,"column":31} and
            before[0]=={k:v for k,v in after[0].items() if k!="canonicalAnchor"})
        return ok,("default-v1-and-opt-in-v2" if ok else
                   f"v1={default['status']} ({len(before)}), v2={canonical['status']} ({len(after)})")
    run("JAVA-B02-COMPAT",protocol_compatibility)
    run("JAVA-B03",lambda:raw_status(b"QSJAVA/1\t65\t0\t0\nEND\n","size-limit"))
    def bad_payload(encoded):
        return b"QSJAVA/1\t1\t0\t0\nF\t1\t"+b"a"*64+b"\t"+encoded+b"\nEND\n"
    def invalid_encoding():
        statuses=[raw_status(bad_payload(x),"invalid-request")[0] for x in [b"%%%!",base64.b64encode(b"\xff"),b"YQ"]]
        return all(statuses),"invalid-base64-utf8-canonical"
    run("JAVA-B04",invalid_encoding)
    def truncated():
        payload=adapter.encode_request(files,[],{})
        r1=raw_status(payload[:-2],"invalid-request")[0]
        r2=raw_status(payload.replace(b"F\t1\t",b"F\t2\t",1),"invalid-request")[0]
        return r1 and r2,"truncation-and-ordinal"
    run("JAVA-B05",truncated)
    def host_manifest_test(path):
        with tempfile.TemporaryDirectory(prefix="qs-java-boundary-") as td:
            d=pathlib.Path(td);root=d/"input";root.mkdir();outside=d/"Outside.java";outside.write_text(SOURCE)
            sha=hashlib.sha256(outside.read_bytes()).hexdigest();manifest=d/"approved.json"
            m={"version":1,"files":[{"path":path,"sha256":sha}]}
            if path=="Link.java":(root/"Link.java").symlink_to(outside)
            manifest.write_text(json.dumps(m));return rejected(lambda:adapter.read_manifest(manifest,root))
    run("JAVA-B06",lambda:(all(host_manifest_test(x) for x in ("../Outside.java","/Outside.java","Link.java","holdout/Case.java")),"traversal-symlink-reserved-rejected"),"host")
    def injected_option():
        with tempfile.TemporaryDirectory(prefix="qs-java-boundary-") as td:
            d=pathlib.Path(td);root=d/"input";root.mkdir();f=root/"Case.java";f.write_text(SOURCE)
            m={"version":1,"files":[{"path":"Case.java","sha256":hashlib.sha256(f.read_bytes()).hexdigest()}],"compilerFlags":["-processor","DO_NOT_LOAD"]}
            mf=d/"approved.json";mf.write_text(json.dumps(m))
            return rejected(lambda:adapter.read_manifest(mf,root)),"no-option-field"
    run("JAVA-B07",injected_option,"host")
    def timeout_cancel():
        t=adapter.scan(files,[],{},java,timeout=.001)
        # Main-thread SIGINT must terminate only the trusted child and yield a
        # canceled receipt. On non-POSIX, report the cancellation leg unavailable.
        if os.name!="posix":return t["status"]=="timeout","timeout-only-cancel-unavailable"
        timer=threading.Timer(.1,lambda:os.kill(os.getpid(),signal.SIGINT));timer.start()
        try:c=adapter.scan(files,[],{},java,timeout=15)
        finally:timer.cancel();timer.join()
        return t["status"]=="timeout" and c["status"]=="canceled","timeout-and-cancellation"
    run("JAVA-B08",timeout_cancel)
    def invalid_process():
        from unittest.mock import patch
        launch=subprocess.Popen
        for code in ("print('not-json')","raise SystemExit(7)"):
            def invalid(argv,**kwargs):
                return launch([sys.executable,"-I","-S","-B","-c",code],**kwargs)
            with patch.object(adapter.subprocess,"Popen",invalid):
                obj=adapter.scan(files,[],{},sys.executable)
            if obj["status"]!="invalid-response" or obj["coverage"]["observations"]:
                return False,"invalid-worker-output-accepted"
        return True,"malformed-and-nonzero"
    run("JAVA-B09",invalid_process,"host-test-double")
    def recovery():
        result=adapter.scan(files,[],{},java);return result["status"]=="parsed" and result["coverage"]["observations"]==1,"fresh-request-after-error"
    run("JAVA-B10",recovery)
    def invalid_response():
        sha=files[0][0]
        good={"version":1,"status":"parsed","files":[{"ordinal":1,"sha256":sha,"status":"parsed","reasonCodes":[],"observations":[]}]}
        wrong=json.loads(json.dumps(good));wrong["files"][0]["sha256"]="b"*64
        extra=json.loads(json.dumps(good));extra["files"].append(extra["files"][0])
        unknown=json.loads(json.dumps(good));unknown["unexpected"]="canary"
        return all(rejected(lambda obj=obj:adapter.validate_response(obj,files)) for obj in (wrong,extra,unknown)),"strict-response-membership"
    run("JAVA-B11",invalid_response,"host")
    def redaction():
        canary="QS_JAVA_PRIVATE_SENTINEL"
        text=f'import javax.crypto.Cipher;\nclass Case {{ void f(){{ String {canary}="hidden"; Cipher.getInstance("AES/GCM/NoPadding","{canary}"); Cipher.getInstance("{canary}"); }} }}\n'
        result=adapter.scan([input_file(text)],[],{},java)
        raw=json.dumps(result)
        return result["status"]=="parsed" and result["coverage"]["observations"]==2 and canary not in raw and "hidden" not in raw,"closed-public-observations"
    run("JAVA-B12",redaction)
    def utf16():
        text='import javax.crypto.Cipher;\r\nclass Case { void f(){ String x="🧪"; Cipher.getInstance("AES/GCM/NoPadding"); } }\r\n'
        result=adapter.scan([input_file(text)],[],{},java)
        row=result["files"][0]["observations"][0]
        mark='Cipher.getInstance("AES/GCM/NoPadding")';line=text.splitlines()[1];col=len(line[:line.index(mark)].encode("utf-16-le"))//2+1
        return row["start"]=={"line":2,"column":col} and row["end"]=={"line":2,"column":col+len(mark)},"raw-utf16-crlf"
    run("JAVA-B13",utf16)
    def cap():
        text="class Case { void f(){\n"+"int repeated=0;\n"*14000+"}}\n"
        result=adapter.scan([input_file(text)],[],{},java)
        f=result["files"][0]
        return result["status"]=="partial" and f["status"]=="partial" and "analysis-limit" in f["reasonCodes"] and not f["observations"],"ast-budget"
    run("JAVA-B14",cap)
    def cli():
        with tempfile.TemporaryDirectory(prefix="qs-java-boundary-") as td:
            d=pathlib.Path(td);root=d/"input";root.mkdir();f=root/"Case.java";f.write_text(SOURCE)
            mf=d/"approved.json";mf.write_text(json.dumps({"version":1,"files":[{"path":"Case.java","sha256":hashlib.sha256(f.read_bytes()).hexdigest()}]}))
            dest=d/"out.json";argv=[sys.executable,"-I","-S","-B",str(ROOT/"java-depth-scan.py"),"--manifest",str(mf),"--data-root",str(root),"--output",str(dest),"--java",java]
            disabled=subprocess.run(argv,capture_output=True,timeout=5)
            if disabled.returncode==0 or dest.exists():return False,"disabled-not-enforced"
            enabled=subprocess.run(argv+["--enable-java-source"],capture_output=True,timeout=20)
            if enabled.returncode!=0 or not dest.exists():return False,"opt-in-failed"
            out=json.loads(dest.read_text());return out["coverage"]["parsedFiles"]==1 and out["coverage"]["observations"]==1 and "Case.java" not in dest.read_text(),"actual-sidecar-opt-in"
    run("JAVA-CLI-01",cli)
    body={"version":1,"results":results}
    with a.output.open("x") as f:json.dump(body,f,sort_keys=True,indent=2);f.write("\n")
    from collections import Counter
    print(json.dumps({"states":dict(Counter(x["state"] for x in results)),"failed":[x["id"] for x in results if x["state"]=="fail"]}))
    return 0 if all(x["state"]=="pass" for x in results) else 2
if __name__=="__main__":raise SystemExit(main())
