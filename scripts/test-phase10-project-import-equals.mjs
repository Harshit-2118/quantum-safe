// Inert TS import-equals dependency completeness controls. The graph alone
// must not claim a provider or call from a local runtime import-equals.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selected=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts'))),{annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {createHash as h} from 'node:crypto';h('sha256');";
const bridge="const {createHash}=require('node:crypto');module.exports={make:createHash};";
const rows=[];
const run=(id,files,expected,scale)=>{
 if(selected.size&&!selected.has(id))return;
 try{
  const r=(scale?annotateScalableJavaScriptProject:annotateJavaScriptProject)(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const issues=[...new Set(r.issues.map(i=>i.reason))].sort();
  const obs={issues,incomplete:Boolean(r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete)),fileCount:r.files.length,parsedCount:r.files.filter(f=>f.status==='parsed').length,limit:r.files.some(f=>f.flowSummary?.limitReached),sentinel:r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites?.length||0,otherAnchors:r.files.filter(f=>f.path!=='sentinel.mjs').flatMap(f=>f.boundSourceSites||[]).length};
  const ok=obs.fileCount===Object.keys(files).length&&obs.parsedCount===obs.fileCount&&!obs.limit&&obs.sentinel===1&&obs.otherAnchors===0&&obs.incomplete===expected.incomplete&&expected.reasons.every(x=>issues.includes(x));
  rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected,observed:obs});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
};
for(const lane of ['ordinary','scale']){
 const add=(id,files,reasons=[],incomplete=reasons.length>0)=>run(lane+'-'+id,{...files,'sentinel.mjs':sentinel},{reasons,incomplete},lane==='scale');
 add('type-erasure-missing',{'entry.cts':"import type Api = require('./absent.cjs');type Result=Api;"});
 add('value-missing',{'entry.cts':"import Api = require('./absent.cjs');"},['missing-or-excluded-module','unsupported-commonjs-module']);
 add('value-missing-ts',{'entry.ts':"import Api = require('./absent.cjs');"},['missing-or-excluded-module','unsupported-commonjs-module']);
 add('supported-admitted-bridge',{'entry.cts':"import Api = require('./bridge.cjs');",'bridge.cjs':bridge});
 add('opaque-admitted-bridge',{'entry.cts':"import Api = require('./bridge.cjs');",'bridge.cjs':"module.exports=opaque;"},['unsupported-commonjs-module']);
 add('ambiguous-emitted-source',{'entry.cts':"import Api = require('./bridge.cjs');",'bridge.cjs':bridge,'bridge.cts':"module.exports=opaque;"},['ambiguous-local-module','unsupported-commonjs-module']);
 add('ambiguous-caller-mode',{'entry.ts':"import Api = require('./bridge.cjs');",'bridge.cjs':bridge},['unsupported-commonjs-module']);
 add('cycle',{'entry.cts':"import Api = require('./bridge.cjs');",'bridge.cjs':"const Peer=require('./entry.cjs');module.exports={make:Peer.make};"},['import-cycle','unsupported-commonjs-module']);
 add('unresolved-alias',{'entry.cts':"import Api = require('@/missing');"},['unsupported-path-alias']);
 add('local-qualified-type-is-no-load',{'entry.cts':"namespace Local{export type Shape=string;} import type Shape = Local.Shape;"});
}
// Above-cap index lane must retain a missing runtime edge and preserve all
// owner rows, without turning the deliberately withheld sentinel into proof.
for(const [id,source,incomplete] of [
 ['scaled-above-cap-type-erasure',"import type Api = require('./absent.cjs');type Shape=Api;",false],
 ['scaled-above-cap-value-missing',"import Api = require('./absent.cjs');",true],
]){
 if(selected.size&&!selected.has(id))continue;
 const files={'entry.cts':source,'sentinel.mjs':sentinel};for(let j=0;j<63;j++)files['noise-'+j+'.mts']='export const scalar=1;';
 try{
  const r=annotateScalableJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const q=r.scope,obs={fileCount:r.files.length,graphAnalyzed:q.graphAnalyzed,graphPartial:q.graphPartial,fileOnly:q.fileOnly,unavailable:q.unavailable,incomplete:q.incomplete,reasons:q.reasonCounts,sentinel:r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites?.length||0};
  const ok=obs.fileCount===65&&q.graphAnalyzed+q.graphPartial+q.fileOnly+q.unavailable===65&&q.incomplete===incomplete&&(incomplete?(q.reasonCounts['missing-or-unsupported-module']||0)===1&&q.graphAnalyzed===0&&q.fileOnly===65&&obs.sentinel===1:q.graphAnalyzed===65&&obs.sentinel===1&&!Object.keys(q.reasonCounts).length);
  rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected:{incomplete},observed:obs});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
}
if(selected.size&&rows.length!==selected.size)throw Error('unknown-case-id');
console.log(JSON.stringify({suite:'phase10-project-import-equals',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;
