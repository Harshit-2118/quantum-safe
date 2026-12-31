// Completion proof only: a closed provider-free CJS callable is admitted,
// never synthesized into a named namespace/default provider. Fixtures inert.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts'))),{annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {createHash as independent} from 'node:crypto';independent('sha512');",rows=[];
for(const lane of ['ordinary','scale'])for(const ext of ['cjs','cts']){
 const entry='entry.'+ext,dep='local.'+ext,q="'./"+dep+"'",direct="const f=require("+q+");f(1);";
 const cases=[
 ['direct-inert',direct,"module.exports=function(x){return x;};",true],
 ['direct-literal',direct,"module.exports=()=>1;",true],
 ['immediate-call',"require("+q+")(1);","module.exports=x=>x;",true],
 ['unused-inert',"const f=require("+q+");","module.exports=()=>false;",true],
 ['missing',direct,null,false],
 ['provider-capture',direct,"const {hash}=require('node:crypto');module.exports=()=>hash;",false],
 ['unknown-return',direct,"module.exports=()=>unbound;",false],
 ['effectful-return',direct,"module.exports=()=>unknown();",false],
 ['pre-init-effect',direct,"unknown();module.exports=()=>1;",false],
 ['post-init-effect',direct,"module.exports=()=>1;unknown();",false],
 ['default-parameter',direct,"module.exports=(x=opaque())=>x;",false],
 ['replaced-export',direct,"module.exports=()=>1;module.exports=()=>2;",false],
 ['namespace-use',"const f=require("+q+");f.hash('sha256');","module.exports=()=>1;",false],
 ['synthetic-default-use',"const f=require("+q+");f.default('sha256');","module.exports=()=>1;",false],
 ['destructure-use',"const {x}=require("+q+");x();","module.exports=()=>1;",false],
 ['escape-use',"const f=require("+q+");opaque(f);f();","module.exports=()=>1;",false],
 ['rebound-source',"let f=require("+q+");f=other;f();","module.exports=()=>1;",false],
 ['shadowed-require',"const require=opaque;"+direct,"module.exports=()=>1;",false],
 ];
 if(ext==='cts'){
  cases.push(['erased-tail',direct,"module.exports=(x:number)=>x;type Other=number;",true],['runtime-tail',direct,"module.exports=(x:number)=>x;enum Other {A}",false]);
 }
 for(const [name,body,child,complete] of cases){
  const id=lane+'-'+ext+'-'+name;if(selection.size&&!selection.has(id))continue;
  const files={[entry]:body,'sentinel.mjs':sentinel,...(child===null?{}:{[dep]:child})};
  try{
   const r=(lane==='scale'?annotateScalableJavaScriptProject:annotateJavaScriptProject)(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
   const incomplete=!!(r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete));
   const control=r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites?.length||0;
   const entryClaims=r.files.find(f=>f.path===entry)?.boundSourceSites?.length||0;
   const issues=[...new Set(r.issues.map(x=>x.reason))].sort();
   const obs={incomplete,control,entryClaims,issues,files:r.files.length,parsed:r.files.every(f=>f.status==='parsed'),limited:r.files.some(f=>f.flowSummary?.limitReached)};
   const ok=obs.files===Object.keys(files).length&&obs.parsed&&!obs.limited&&control===1&&!entryClaims&&incomplete!==complete&&(!complete||issues.length===0);
   rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected:{complete,control:1,entryClaims:0},observed:obs});
  }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
 }
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-project-default-cjs',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
