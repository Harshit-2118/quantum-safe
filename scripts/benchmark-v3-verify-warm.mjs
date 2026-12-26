// Genuine cold Node processes versus warm Node scanner host. Fresh Python worker
// per request; no reuse of prediction bytes. Inert synthetic cases only.
import {createHash} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {dirname,resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
const [rootArg,python,child]=process.argv.slice(2);
if(!rootArg||!python)throw Error('explicit scanner root and Python executable required');
const root=resolve(rootArg), myself=fileURLToPath(import.meta.url);
const cases=['sha256','sha512','sha256'];
const sha=o=>createHash('sha256').update(JSON.stringify(o)).digest('hex');
if(child==='--cold'){
 const algorithm=process.argv[5];if(!['sha256','sha512'].includes(algorithm))throw Error('bad case');
 console.log(JSON.stringify(await runOne(algorithm)));
}else{
 const cold=[],warm=[];
 for(const algorithm of cases){
  const t=performance.now();
  const q=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',pathToFileURL(join(root,'scripts/pq-test-register.mjs')).href,myself,root,python,'--cold',algorithm],{cwd:root,timeout:120000,encoding:'utf8',maxBuffer:4*1024*1024});
  if(q.status!==0)throw Error('cold invocation failed');
  cold.push({...JSON.parse(q.stdout),wallMs:performance.now()-t});
 }
 const start=performance.now();
 for(const algorithm of cases)warm.push(await runOne(algorithm));
 const warmWallMs=performance.now()-start;
 const tests={
  'exact-cold-warm':cold.every((c,i)=>c.hash===warm[i].hash&&c.parsed===100&&warm[i].parsed===100),
  'changed-case-no-stale':warm[0].hash!==warm[1].hash&&warm[1].names.every(x=>x==='SHA-512')&&warm[1].names.length===20,
  'repeat-isolated':warm[0].hash===warm[2].hash&&warm[2].names.length===20&&warm[2].names.every(x=>x==='SHA-256')
 };
 console.log(JSON.stringify({version:1,tests:Object.fromEntries(Object.entries(tests).map(([k,v])=>[k,v?'pass':'fail'])),cold,warm,warmWallMs,coldWallMs:cold.reduce((s,x)=>s+x.wallMs,0),hostLaunches:{cold:3,warm:1,saved:2},scope:'100 inert Python files per batch; 3 fresh Python child requests each; host only launch savings; no claims about billing or installed stack'}));
 if(Object.values(tests).some(x=>!x))process.exitCode=1;
}
async function runOne(algorithm){
 globalThis.__dirname=join(root,'src/lib');
 const start=performance.now();
 const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')).href);
 const {annotatePythonProject}=await import(pathToFileURL(join(root,'src/lib/python-source-context.ts')).href);
 const files=Array.from({length:100},(_,i)=>{
  const path='f'+String(i).padStart(3,'0')+'.py',source=i%5===0?`import hashlib\nhashlib.${algorithm}(data)\n`:'def f(v): return v\n';
  return {path,source,findings:scanText(source,path)};
 });
 const r=await annotatePythonProject(files,python,false,false,'auto');
 return {hash:sha(r),parsed:r.files.filter(x=>x.status==='parsed').length,names:r.files.flatMap(f=>f.findings.map(x=>x.rule.name)),elapsedMs:performance.now()-start,rssBytes:process.memoryUsage().rss};
}
