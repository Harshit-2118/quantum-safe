// Native CPython context transport with a controlled test-double executable
// that mutates only trusted worker response envelopes. No fixture code executes.
import {mkdtempSync,writeFileSync,chmodSync,rmSync,readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
const [root,python,mode]=process.argv.slice(2);
if(!root||!python||!isAbsolute(root)||!isAbsolute(python))throw Error("explicit scanner and Python");
if(process.platform==="win32"){console.log(JSON.stringify({state:"skip",reason:"POSIX executable shim unavailable on Windows"}));process.exit(2);}
globalThis.__dirname=join(root,"src/lib");
const {scanText}=await import(pathToFileURL(join(root,"src/lib/scanner.ts")).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,"src/lib/python-source-context.ts")).href);
const folder=mkdtempSync(join(tmpdir(),"qs-systems-identity-"));
const fixtures=[["a.py","import hashlib\nhashlib.md5(data)\n"],["b.py","import hashlib\nhashlib.sha512(data)\n"],["same.py","import hashlib\nhashlib.md5(data)\n"]];
const files=fixtures.map(([path,source])=>({path,source,findings:scanText(source,path)}));
const stable=x=>Array.isArray(x)?x.map(stable):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])])):x;
const sha=x=>createHash("sha256").update(JSON.stringify(stable(x))).digest("hex");
const rows=[];
try{
 const expected=await annotatePythonProject(files,python,false,false,"legacy-sequential");
 const normal=await annotatePythonProject(files,python,false,false,"auto");
 const baseline=mode==="baseline";
 for(const defect of baseline?["reorder","invalid-utf8"]:["reorder","invalid-utf8","duplicate","wrong-source-digest","wrong-request-digest","missing","extra","old-array","malformed","batch-timeout","sibling-timeout"]){
  const log=join(folder,defect+".log"),shim=join(folder,defect);
  // Use shebang /usr/bin/env python3 but execute only explicitly provided
  // trusted scanner interpreter in child. All mutation is on JSON test replies.
  const script=`#!/usr/bin/env python3
import json,subprocess,sys,time
raw=sys.stdin.buffer.read()
payload=json.loads(raw)
request=payload.get("request")
batch=isinstance(request,list) or isinstance(request,dict) and request.get("version")==1 and isinstance(request.get("items"),list)
kind="batch" if batch else "single" if isinstance(request,dict) and "source" in request else "project"
with open(${JSON.stringify(log)},"a") as f:f.write(kind+"\\n")
defect=${JSON.stringify(defect)}
if defect=="batch-timeout" and batch:time.sleep(13)
if defect=="sibling-timeout" and kind=="single" and request.get("filename")=="a.py":time.sleep(6)
q=subprocess.run([${JSON.stringify(python)}]+sys.argv[1:],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
if q.returncode!=0:sys.exit(q.returncode)
if not batch:sys.stdout.buffer.write(q.stdout);sys.exit(0)
try:r=json.loads(q.stdout)
except:sys.stdout.buffer.write(q.stdout);sys.exit(0)
items=r if isinstance(r,list) else r.get("items",[])
if defect=="sibling-timeout":items=[]
elif defect=="reorder":items=list(reversed(items))
elif defect=="duplicate":items=[items[0]]+items[:-1]
elif defect=="missing":items=items[:-1]
elif defect=="extra":items=items+[items[0]]
elif defect=="wrong-source-digest":
 if items and isinstance(items[0],dict):items[0]["sourceSha256"]="0"*64
elif defect=="wrong-request-digest":
 if items and isinstance(items[0],dict):items[0]["requestSha256"]="0"*64
elif defect=="old-array":r=items
elif defect=="invalid-utf8":
 if items and isinstance(items[0],dict):
  target=items[0].get("result",items[0])
  target["parserVersion"]="BAD_UTF8_MARKER"
elif defect=="malformed":sys.stdout.write("{bad");sys.exit(0)
if isinstance(r,list):r=items
else:r["items"]=items
if defect=="invalid-utf8":sys.stdout.buffer.write(json.dumps(r).encode().replace(b"BAD_UTF8_MARKER",bytes([255])))
else:sys.stdout.write(json.dumps(r))
`;
  writeFileSync(shim,script,{mode:0o700});chmodSync(shim,0o700);
  const actual=await annotatePythonProject(files,shim,false,false,"auto");
  const invocations=readFileSync(log,"utf8").trim().split("\n");
  const statuses=actual.files.map(f=>[f.path,f.status]);
  const same=sha(expected)===sha(actual);
  const valid=defect==="sibling-timeout"?statuses.some(([p,s])=>p==="a.py"&&s==="parser-unavailable")&&statuses.every(([p,s])=>p==="a.py"||s==="parsed"):same;
  rows.push({id:"09-23-"+defect,state:valid?"pass":"fail",sameProjection:same,statuses,invocations});
  if(!baseline&&defect==="duplicate"){
   const strict=await annotatePythonProject(files,shim,false,true,"auto");
   rows.push({id:"09-23-strict-fail-closed",state:strict.summary.limitReached&&strict.files.every(r=>r.status==="parser-unavailable"&&!r.findings.some(f=>f.dataFlow))?"pass":"fail",
    limitReached:strict.summary.limitReached,statuses:strict.files.map(r=>r.status)});
  }
 }
 rows.unshift({id:"09-23-native-parity",state:sha(expected)===sha(normal)?"pass":"fail",sameProjection:sha(expected)===sha(normal)});
}finally{rmSync(folder,{recursive:true,force:true});}
console.log(JSON.stringify({version:1,mode:mode==="baseline"?"first-baseline-characterization":"final-native-with-controlled-response-faults",results:rows,counts:{pass:rows.filter(r=>r.state==="pass").length,fail:rows.filter(r=>r.state==="fail").length}}));
process.exitCode=rows.some(r=>r.state==="fail")?1:0;
