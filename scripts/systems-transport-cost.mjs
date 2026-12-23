// Native trusted worker request/response byte counters; no source/log contents.
import {mkdtempSync,writeFileSync,chmodSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";import {join,isAbsolute} from "node:path";import {pathToFileURL} from "node:url";import {createHash} from "node:crypto";
const [root,python]=process.argv.slice(2);if(!isAbsolute(root)||!isAbsolute(python))throw Error("explicit trusted paths");
if(process.platform==="win32"){console.log(JSON.stringify({state:"skip",reason:"POSIX probe"}));process.exit(2);}
globalThis.__dirname=join(root,"src/lib");
const {scanText}=await import(pathToFileURL(join(root,"src/lib/scanner.ts")).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,"src/lib/python-source-context.ts")).href);
const tmp=mkdtempSync(join(tmpdir(),"qs-transport-bytes-")),log=join(tmp,"bytes"),shim=join(tmp,"python-shim");
try{
 const s=`#!/usr/bin/env python3
import json,sys,subprocess
raw=sys.stdin.buffer.read()
payload=json.loads(raw)
request=payload.get("request")
kind="batch" if isinstance(request,list) or isinstance(request,dict) and request.get("version")==1 and "items" in request else "project"
p=subprocess.run([${JSON.stringify(python)}]+sys.argv[1:],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
with open(${JSON.stringify(log)},"a") as f:f.write(json.dumps({"kind":kind,"inputBytes":len(raw),"requestBytes":len(json.dumps(request,separators=(",",":"),ensure_ascii=False).encode()),"outputBytes":len(p.stdout),"exit":p.returncode})+"\\n")
sys.stdout.buffer.write(p.stdout);sys.exit(p.returncode)
`;
 writeFileSync(shim,s,{mode:0o700});chmodSync(shim,0o700);
 const files=Array.from({length:100},(_,i)=>{const path=`pkg${Math.floor(i/20)}/nested/item${i%20}.py`,source=i%5===0?'import hashlib\ndef digest(data):\n    return hashlib.sha256(data).digest()\n':'def fixture(value):\n    return value\n';return {path,source,findings:scanText(source,path)};});
 const t=performance.now(),r=await annotatePythonProject(files,shim,false,false,"auto"),ms=performance.now()-t;
 const rows=readFileSync(log,"utf8").trim().split("\n").map(JSON.parse);
 console.log(JSON.stringify({mode:"native CPython through non-mutating POSIX byte-counting shim; elapsed includes shim overhead",files:r.files.length,parsed:r.files.filter(f=>f.status==="parsed").length,ms,rows,projectionSha256:createHash("sha256").update(JSON.stringify(r)).digest("hex")}));
}finally{rmSync(tmp,{recursive:true,force:true});}
