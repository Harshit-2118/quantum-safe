// Source-only test of a closed explicit CommonJS replacement; never run input.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),chosen=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts'))),{annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {createHash as h} from 'node:crypto';h('sha256');";
const base="const {createHash}=require('node:crypto');module.exports={make:createHash};";
const call="const {make}=require('./helper.cjs');/*site*/make('sha512');";
const rows=[];
for(const lane of ['ordinary','scale']){
 const run=(id,source,positive,reason=null,options={})=>{
  id=lane+'-'+id;if(chosen.size&&!chosen.has(id))return;
  const files={'entry.cts':call,'helper.cts':source,'sentinel.mjs':sentinel,...options.files};
  if(options.entry)files['entry.cts']=options.entry;
  try{
   const r=(lane==='ordinary'?annotateJavaScriptProject:annotateScalableJavaScriptProject)(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
   const target=r.files.find(f=>f.path==='entry.cts'),at=files['entry.cts'].indexOf('/*site*/')+8;
   const prefix=files['entry.cts'].slice(0,at).split('\n'),line=prefix.length,column=prefix.at(-1).length+1;
   const hits=(target.boundSourceSites||[]).filter(x=>x.line===line&&x.column===column).map(x=>({family:target.findings[x.ordinal-1].rule.name,callee:target.findings[x.ordinal-1].dataFlow?.resolvedCallee}));
   const obs={hits,issues:[...new Set(r.issues.map(x=>x.reason))].sort(),incomplete:Boolean(r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete)),fileCount:r.files.length,allParsed:r.files.every(f=>f.status==='parsed'),sentinel:r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites?.length||0,limit:r.files.some(f=>f.flowSummary?.limitReached)};
   const expected=positive?[{family:'SHA-512',callee:'node:crypto.createHash'}]:[];
   const ok=JSON.stringify(hits)===JSON.stringify(expected)&&obs.fileCount===Object.keys(files).length&&obs.allParsed&&!obs.limit&&obs.sentinel===1&&(!reason||obs.issues.includes(reason))&&(positive?!obs.incomplete:obs.incomplete);
   rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected:{hits:expected,complete:positive,reason},observed:obs});
  }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
 };
 run('known-final',base,true);
 run('trailing-type',base+"type Meta={algorithm:string};",true);
 run('trailing-interface',base+"interface Meta{algorithm:string}",true);
 run('trailing-type-import',base+"import type {Meta} from './types-not-admitted';",true);
 run('trailing-type-export',base+"export type {Meta} from './types-not-admitted';",true);
 run('trailing-type-equals',base+"import type Meta = require('./types-not-admitted');",true);
 run('trailing-empty',base+";",true);
 run('multiple-erased',base+"type Meta={algorithm:string};interface Other{value:Meta};import type {Foreign} from './types-not-admitted';",true);
 run('actual-final-write',base+"module.exports={make:evil};",false,'unsupported-commonjs-module');
 run('actual-property-write',base+"module.exports.make=evil;",false,'unsupported-commonjs-module');
 run('runtime-import',base+"import './runtime-not-admitted';",false,'missing-or-excluded-module');
 run('runtime-enum',base+"enum Run{A}",false,'unsupported-commonjs-module');
 run('runtime-call',base+"foreign();",false,'unsupported-commonjs-module');
 run('unknown-namespace',"const foreign=require('./fake.cjs');module.exports={make:foreign.createHash};type Meta=string;",false,'unsupported-commonjs-module',{files:{'fake.cjs':"module.exports={createHash:x=>x};"}});
 run('erased-reference-audit',base+"type Meta=typeof require;",false,'unsupported-commonjs-module');
}
if(chosen.size&&rows.length!==chosen.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase10-project-cjs-erasure',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;
