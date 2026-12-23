// Actual trusted native context analysis on generated inert sources.
// Inputs are synthetic; never execute fixture code. Explicit roots only.
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {join,isAbsolute} from "node:path";
import {spawnSync} from "node:child_process";
const [root,python]=process.argv.slice(2);
if(!root||!python||!isAbsolute(root)||!isAbsolute(python))throw Error("explicit scanner and Python required");
globalThis.__dirname=join(root,"src/lib");
const {scanText}=await import(pathToFileURL(join(root,"src/lib/scanner.ts")).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,"src/lib/python-source-context.ts")).href);
const sha=x=>createHash("sha256").update(JSON.stringify(x)).digest("hex");
const stable=x=>Array.isArray(x)?x.map(stable):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])])):x;
const unit=(path,source)=>({path,source,findings:scanText(source,path)});
const med=x=>{const a=[...x].sort((a,b)=>a-b);return a.length%2?a[a.length>>1]:(a[(a.length>>1)-1]+a[a.length>>1])/2;};
async function scan(files){
 const t=performance.now();const r=await annotatePythonProject(files,python,false,false,"auto");
 return {ms:performance.now()-t,files:r.files.length,parsed:r.files.filter(f=>f.status==="parsed").length,
  status:r.summary.status,limitReached:r.summary.limitReached,issues:r.summary.issues?.map(x=>x.reason)??[],
  resolvedCalls:r.summary.resolvedCalls,projectionSha256:sha(stable(r)),nodeRssBytes:process.memoryUsage().rss};
}
const graph=[];
for(const n of [4,12,20]){
 const fs=[unit("nested/pkg/__init__.py",""),unit("nested/__init__.py","")];
 for(let i=0;i<n;i++)fs.push(unit(`nested/pkg/m${i}.py`,i===n-1?'from hashlib import sha256 as digest\n':`from .m${i+1} import digest\n`));
 fs.push(unit("main.py","from nested.pkg.m0 import digest\ndigest(payload)\n"));
 const a=await scan(fs),b=await scan(fs);
 graph.push({chain:n,files:fs.length,fixtureSha256:sha(fs.map(f=>[f.path,f.source])),runs:[a,b],deterministic:a.projectionSha256===b.projectionSha256});
}
// Distinct same basename packages, one generated declaration-like inert file.
// Native scanner may treat generated locations as ordinary admitted source;
// no production filtering claim is made.
const dupe=[unit("pkg/__init__.py",""),unit("pkg/mod.py","from hashlib import sha256 as digest\n"),
 unit("pkg/mod/__init__.py","from hashlib import sha512 as digest\n"),
 unit("main.py","from pkg.mod import digest\ndigest(payload)\n"),
 unit("generated/stub.py","# generated fixture\nmarker='SHA-256'\n"),
 unit("other/mod.py","from hashlib import sha224 as digest\n")];
const duplicateRuns=[await scan(dupe),await scan(dupe)];
// Independent synthetic jobs, not partitions of a joint project; bounded pool.
const jobs=Array.from({length:4},(_,j)=>Array.from({length:25},(_,i)=>unit(`pkg${j}/f${i}.py`,i%5===0?'import hashlib\ndef digest(data): return hashlib.sha256(data)\n':'def f(value): return value\n')));
const throughput=[];
for(const order of [[1,2],[2,1],[1,2]])for(const width of order){
 const t=performance.now(),results=[];
 for(let i=0;i<jobs.length;i+=width)results.push(...await Promise.all(jobs.slice(i,i+width).map(scan)));
 const ms=performance.now()-t;
 throughput.push({width,ms,files:results.reduce((s,r)=>s+r.files,0),parsed:results.reduce((s,r)=>s+r.parsed,0),projectionSha256:sha(results.map(r=>r.projectionSha256)),allBounded:results.every(r=>r.status==="parsed"&&!r.limitReached),nodeRssBytes:process.memoryUsage().rss});
}
// Direct controlled process startup and transfer microbenchmarks. Echo test
// transfers only a generated constant, not sampled source or secrets.
const data=JSON.stringify(jobs.flat().map(f=>[f.path,f.source]));
const startup=[],echo=[],codec=[];
for(let i=0;i<7;i++){
 let t=performance.now();const q=spawnSync(python,["-I","-S","-B","-c","pass"],{timeout:5000});startup.push(performance.now()-t);if(q.status!==0)throw Error("startup");
 t=performance.now();const r=spawnSync(python,["-I","-S","-B","-c","import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"],{input:data,encoding:"utf8",timeout:5000,maxBuffer:1024*1024});echo.push(performance.now()-t);if(r.status!==0||r.stdout!==data)throw Error("echo");
 t=performance.now();JSON.parse(JSON.stringify(JSON.parse(data)));codec.push(performance.now()-t);
}
console.log(JSON.stringify({version:1,graph,duplicatePackages:{fixtureSha256:sha(dupe.map(f=>[f.path,f.source])),runs:duplicateRuns,sameProjection:duplicateRuns[0].projectionSha256===duplicateRuns[1].projectionSha256},throughput,throughputMedianMs:{serial:med(throughput.filter(r=>r.width===1).map(r=>r.ms)),parallel2:med(throughput.filter(r=>r.width===2).map(r=>r.ms))},sameParallelProjection:new Set(throughput.map(x=>x.projectionSha256)).size===1,startup:{payloadBytes:Buffer.byteLength(data),processStartupMs:startup,echoRoundTripMs:echo,jsonCodecMs:codec,medianStartupMs:med(startup),medianEchoMs:med(echo),medianCodecMs:med(codec),fidelity:"native CPython empty startup / generated echo transfer microbenchmarks; not an exact decomposition of scanner time"},limits:{maxParallel:2,filesPerJob:25,jobs:4,workerTimeout:5000},measurement:"native worker; Node RSS only; repeat process warm-host under concurrent load; separate independent projects, not rooted partition parity"}));
