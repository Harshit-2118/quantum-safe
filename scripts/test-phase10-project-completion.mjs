// Inert synthetic declaration-graph regression and neighbor refusals.
// No fixture module is ever executed or imported by Node.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const {annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {createHash as h} from 'node:crypto';h('sha256');";
const bodyless="export declare function make(a:'sha512'):unknown;\nexport declare function make(a:string):unknown;";
const syntaxBodyless="export function make(a:'sha512'):unknown;\nexport function make(a:string):unknown;";
const typeImport="import type {Shape} from './not-admitted';\n";
const rows=[];
const run=(id,files,expected,scaled=false)=>{
 if(selection.size&&!selection.has(id))return;
 try{
  const input=Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
  const r=(scaled?annotateScalableJavaScriptProject:annotateJavaScriptProject)(input);
  const issues=[...new Set(r.issues.map(i=>i.reason))].sort();
  const obs={issues,incomplete:Boolean(r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete)),files:r.files.length,allParsed:r.files.every(f=>f.status==='parsed'),limited:r.files.some(f=>f.flowSummary?.limitReached),sentinel:(r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites||[]).length,
   otherAnchors:r.files.filter(f=>f.path!=='sentinel.mjs').flatMap(f=>(f.boundSourceSites||[]).map(s=>({file:f.path,callee:f.findings[s.ordinal-1].dataFlow?.resolvedCallee,family:f.findings[s.ordinal-1].rule.name}))),findings:r.files.map(f=>[f.path,f.findings.length]).sort()};
  const ok=obs.incomplete===expected.incomplete&&obs.files===Object.keys(files).length&&obs.allParsed&&!obs.limited&&obs.sentinel===('sentinel.mjs' in files?1:0)&&obs.otherAnchors.length===0&&expected.issues.every(x=>issues.includes(x))&&(expected.incomplete||!issues.length);
  rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),route:scaled?'scale-native':'ordinary-native',expected,observed:obs});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
};
for(const lane of ['ordinary','scale']){
 const scale=lane==='scale';const add=(id,x,e={incomplete:false,issues:[]})=>run(lane+'-'+id,x,e,scale);
 for(const ext of ['d.ts','d.mts','d.cts']){
  add(ext+'-explicit-ambient',{['ambient.'+ext]:typeImport+bodyless});
  add(ext+'-implicit-ambient',{['ambient.'+ext]:syntaxBodyless,'sentinel.mjs':sentinel});
 }
 add('runtime-lacks-implementation',{'helper.mts':syntaxBodyless,'sentinel.mjs':sentinel},{incomplete:true,issues:['duplicate-export']});
 add('nonfunction-conflict',{'ambient.d.ts':"export declare const make:number;\nexport declare const make:string;",'sentinel.mjs':sentinel},{incomplete:true,issues:['duplicate-export']});
 add('mixed-declaration-conflict',{'ambient.d.ts':bodyless+"\nexport declare const make:number;",'sentinel.mjs':sentinel},{incomplete:true,issues:['duplicate-export']});
 add('missing-runtime-edge',{'ambient.d.ts':bodyless+"\nimport './missing-runtime';",'sentinel.mjs':sentinel},{incomplete:true,issues:['unsupported-specifier']});
 add('declaration-consumer',{'ambient.d.ts':bodyless,'consumer.mts':"import {make} from './ambient.d.ts';make('sha512');",'sentinel.mjs':sentinel},{incomplete:true,issues:['unsupported-specifier']});
 add('missing-runtime-edge-neighbor',{'ambient.d.ts':bodyless,'consumer.mts':"import './actual-missing.js';",'sentinel.mjs':sentinel},{incomplete:true,issues:['missing-or-excluded-module']});
 // A real duplicate body remains invalid even in a TS-shaped input.
 add('duplicate-body',{'helper.mts':"export function make(x:string){return x;}\nexport function make(x:number){return x;}",'sentinel.mjs':sentinel},{incomplete:true,issues:['duplicate-export']});
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase10-project-completion',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
