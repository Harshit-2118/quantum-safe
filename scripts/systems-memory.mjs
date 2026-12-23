// Native repeated varied independent synthetic jobs; no retained source/results.
// RSS and heap snapshots, not per-child peak or leak proof.
import {pathToFileURL} from "node:url";import {join,isAbsolute} from "node:path";import {createHash} from "node:crypto";
const [root,python]=process.argv.slice(2);if(!isAbsolute(root)||!isAbsolute(python))throw Error("explicit root/interpreter");
globalThis.__dirname=join(root,"src/lib");
const {scanText}=await import(pathToFileURL(join(root,"src/lib/scanner.ts")).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,"src/lib/python-source-context.ts")).href);
const rows=[],start=process.memoryUsage();
for(let rep=0;rep<6;rep++)for(const n of [8,32,64]){
 const fs=Array.from({length:n},(_,i)=>{const path=`pkg${rep}/f${i}.py`;const source=i%4===0?'import hashlib\ndef digest(data):return hashlib.sha256(data)\n':'def f(x):return x\n';return {path,source,findings:scanText(source,path)};});
 const t=performance.now();const r=await annotatePythonProject(fs,python,false,false,"auto"),ms=performance.now()-t;
 rows.push({rep:rep+1,files:n,parsed:r.files.filter(f=>f.status==="parsed").length,status:r.summary.status,limitReached:r.summary.limitReached,ms,
  projectionSha256:createHash("sha256").update(JSON.stringify(r.files.map(x=>[x.path,x.status,x.findings.length]))).digest("hex"),
  rssBytes:process.memoryUsage().rss,heapUsedBytes:process.memoryUsage().heapUsed});
}
console.log(JSON.stringify({version:1,rows,start:{rssBytes:start.rss,heapUsedBytes:start.heapUsed},end:{rssBytes:process.memoryUsage().rss,heapUsedBytes:process.memoryUsage().heapUsed},peakSampledRss:Math.max(...rows.map(r=>r.rssBytes)),fidelity:"native Python context via Node type-strip; process RSS/heap snapshots only; no forced GC, no child peak, no memory leak claim"}));
