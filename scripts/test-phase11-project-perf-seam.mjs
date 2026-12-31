// Original inert boundary examples for the project parse/partition seam.
// An input file is never executed. Compare full result digests separately.
import assert from 'node:assert/strict';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),chosen=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const {annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sent="import {createHash as h} from 'node:crypto';h('sha256');";
const provider="export {createHash as maker} from 'node:crypto';";
const caller="import {maker} from './api.js';\n/*marker*/maker('sha512');";
const noopProvider="export function maker(name){return name;}";
const common="const {createHash}=require('node:crypto');module.exports={make:createHash};";
const commonCaller="const {make}=require('./bridge.cjs');\n/*marker*/make('sha512');";
const good={'api.ts':provider,'entry.ts':caller,'sentinel.mjs':sent};
const prep=fs=>Object.entries(fs).map(([path,source])=>({path,source,findings:scanText(source,path)}));
const testRows=[];
const allowedFileKeys=new Set(['path','status','findings','flowSummary','boundSourceSites','boundCallerSites']);
const site=(files,p)=>{const prefix=files[p].slice(0,files[p].indexOf('/*marker*/')+10).split('\n');return [prefix.length,prefix.at(-1).length+1];};
const exact=(r,p,loc,family)=>{const f=r.files.find(f=>f.path===p);return (f?.boundSourceSites||[]).filter(s=>s.line===loc[0]&&s.column===loc[1]&&f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee==='node:crypto.createHash'&&f.findings[s.ordinal-1]?.rule?.name===family).length;};
const observed=(r,files,p)=>({resultSha256:sha(r),files:r.files.length,issues:[...new Set(r.issues.map(x=>x.reason))].sort(),statuses:r.files.reduce((acc,f)=>(acc[f.status]=(acc[f.status]||0)+1,acc),{}),incomplete:Boolean(r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete)),sentinel:r.files.find(f=>f.path==='sentinel.mjs')?.boundSourceSites?.length||0,target:p?exact(r,p,site(files,p),'SHA-512'):0,anchors:r.files.reduce((n,f)=>n+(f.boundSourceSites||[]).length,0),callers:r.files.reduce((n,f)=>n+(f.boundCallerSites||[]).length,0),graph:r.scope?{admitted:r.scope.graphAdmitted,analyzed:r.scope.graphAnalyzed,partial:r.scope.graphPartial,fileOnly:r.scope.fileOnly,unavailable:r.scope.unavailable,units:r.scope.units}:undefined});
const validateLocalOrdinals=r=>{
 for(const f of r.files){
   assert(Object.keys(f).every(k=>allowedFileKeys.has(k)),'no parse object leak');
   assert(f.findings.every(x=>x.file===f.path),'per-file ownership');
   for(const list of [f.boundSourceSites||[],f.boundCallerSites||[]]){
     const ordinals=list.map(x=>x.ordinal);assert.equal(new Set(ordinals).size,ordinals.length);
     assert(ordinals.every(x=>Number.isSafeInteger(x)&&x>=1&&x<=f.findings.length));
   }
 }
};
function run(id,fs,fn,expect,opts={}){
 if(chosen.size&&!chosen.has(id))return;
 try {
   const input=prep(fs),inputSha256=sha(input);
   const r=(opts.scale?annotateScalableJavaScriptProject:annotateJavaScriptProject)(input,opts.admissionIncomplete??false);
   const o=observed(r,fs,opts.target);
   validateLocalOrdinals(r);assert.equal(sha(input),inputSha256,'no input mutation');
   assert.equal(o.files,Object.keys(fs).length);fn(o,r);
   for(const [k,v] of Object.entries(expect))assert.deepEqual(o[k],v);
   testRows.push({id,state:'pass',fixtureSha256:sha(fs),observed:o,expected:expect});
 } catch(e){testRows.push({id,state:'fail',fixtureSha256:sha(fs),observed:{error:e.name},expected:expect});}
}
const noop=()=>{};
for(const scale of [false,true]){
 const mode=scale?'scale':'ordinary';
 const add=(id,fs,expect,fn=noop,p='entry.ts')=>run(mode+'-'+id,fs,fn,expect,{scale,target:p});
 add('esm-known',good,{target:1,sentinel:1,incomplete:false},noop);
 add('esm-wrong',{...good,'api.ts':noopProvider},{target:0,sentinel:1,incomplete:false});
 add('missing-sibling',{'entry.ts':caller,'sentinel.mjs':sent},{target:0,sentinel:1,incomplete:true});
 add('malformed-sibling',{...good,'api.ts':"export const x = ;"},{target:0,sentinel:1,incomplete:true},(o)=>assert.equal(o.statuses['parse-error'],1));
 add('ambiguous-sibling',{...good,'api.js':noopProvider},{target:0,sentinel:1,incomplete:true});
 add('root-escape',{'entry.ts':caller.replace('./api.js','../api.js'),'sentinel.mjs':sent},{target:0,sentinel:1,incomplete:true});
 add('typescript-erasure',{'types.d.ts':"export declare function make(n:string):unknown; export declare function make(n:'sha256'):unknown;",'entry.ts':"import type {make} from './types.d.ts';\n"+caller,'api.ts':provider,'sentinel.mjs':sent},{target:1,sentinel:1,incomplete:false});
 add('jsx-tsx',{'entry.tsx':"import {createHash as maker} from 'node:crypto';const view=<div>{1}</div>;\n/*marker*/maker('sha512');",'sentinel.mjs':sent},{target:1,sentinel:1,incomplete:false},noop,'entry.tsx');
 add('js-ts-grammar',{'entry.js':"import {createHash as maker} from 'node:crypto';const typed: string='sha512';\n/*marker*/maker(typed);",'sentinel.mjs':sent},{target:0,sentinel:1,incomplete:true},(o)=>assert.equal(o.statuses['parse-error'],1),'entry.js');
 add('closed-cjs',{'entry.cts':commonCaller,'bridge.cts':common,'sentinel.mjs':sent},{target:1,sentinel:1,incomplete:false},noop,'entry.cts');
 add('overwritten-cjs',{'entry.cts':commonCaller,'bridge.cts':common+"module.exports={make:opaque};",'sentinel.mjs':sent},{target:0,sentinel:1,incomplete:true},noop,'entry.cts');
 add('comment-literal',{'entry.ts':"import {createHash as maker} from 'node:crypto';// SHA-1 reference\nconst diagnostic='SHA-256';\n/*marker*/maker('sha512');",'sentinel.mjs':sent},{target:1,sentinel:1,incomplete:false},(o,r)=>assert(r.files.find(f=>f.path==='entry.ts').findings.some(f=>f.sourceContext?.kind==='comment')));
 add('two-bound-files',{...good,'another.mts':"import {createHash as maker} from 'node:crypto';\n/*marker*/maker('sha512');"},{target:1,sentinel:1,incomplete:false},(o,r)=>assert.equal(exact(r,'another.mts',[2,11],'SHA-512'),1));
 const many={...good};for(let i=0;i<70;i++)many['unused_'+i+'.tsx']='export const val=<span>1</span>;';
 if(scale)add('partitioned-73',many,{target:1,sentinel:1,incomplete:false},(o)=>assert.equal(o.graph.analyzed,73));
 else add('ordinary-limit-73',many,{target:0,incomplete:true},(o)=>assert.equal(o.statuses['project-limit'],73));
}
// An interleaved lexical row and two bound rows in the same owning file
// exercise local ordinals for both terminal and caller coordinates.
const wrap={"adapter.ts":"import {createHash as h} from 'node:crypto';\n// SHA-1 reference\nexport function digestName(name:string){return /*marker*/h(name); }\nh('sha256');",
 "entry.ts":"import {digestName} from './adapter.js';\n/*caller*/digestName('sha512');",
 "sentinel.mjs":sent};
for(const scale of [false,true]){
 const prefix=scale?'scale':'ordinary';
 run(prefix+'-caller-ordinal',wrap,(o,r)=>{
   const f=r.files.find(x=>x.path==='adapter.ts');
   const at=site(wrap,'adapter.ts');const matches=f.boundSourceSites.filter(x=>x.line===at[0]&&x.column===at[1]&&f.findings[x.ordinal-1].rule.name==='SHA-512');
   assert.equal(matches.length,1);
   const caller=f.boundCallerSites.find(x=>x.ordinal===matches[0].ordinal);
   assert(caller.callers.some(x=>x.path==='entry.ts'&&x.line===2&&x.column===11));
   assert(f.findings.some(x=>x.sourceContext?.kind==='comment'));
   assert(f.boundSourceSites.some(x=>x.line===4&&f.findings[x.ordinal-1].rule.name==='SHA-256'));
 },{target:1,sentinel:1,incomplete:false},{scale,target:'adapter.ts'});
 const uncertain={...wrap,'entry.ts':wrap['entry.ts'].replace("'sha512'","unknownSelector")};
 run(prefix+'-opaque-caller-ordinal',uncertain,(o,r)=>{
   const f=r.files.find(x=>x.path==='adapter.ts');
   assert(!f.boundSourceSites.some(x=>x.line===3&&f.findings[x.ordinal-1].rule.name==='SHA-512'));
   assert(f.boundSourceSites.some(x=>x.line===4&&f.findings[x.ordinal-1].rule.name==='SHA-256'));
 },{target:0,sentinel:1,incomplete:false},{scale,target:'adapter.ts'});
 const classic={'first.js':"const maker=opaque;",'entry.js':"/*marker*/maker('sha512');",'sentinel.mjs':sent};
 run(prefix+'-classic-isolation',classic,noop,{target:0,sentinel:1,incomplete:false},{scale,target:'entry.js'});
}
// Inert deep component bound: the refusal must never appear complete.
const deep={'seed.mts':provider,'sentinel.mjs':sent};
for(let i=0;i<81;i++)deep['chain'+i+'.mts']='export {maker} from "./'+(i?'chain'+(i-1):'seed')+'.mjs";';
deep['entry.mts']="import {maker} from './chain80.mjs';\n/*marker*/maker('sha512');";
run('scale-deep-refusal',deep, o=>assert.equal(o.graph.analyzed,0),{target:0,incomplete:true},{scale:true,target:'entry.mts'});
run('scale-explicit-admission-refusal',good, o=>assert.equal(o.graph.analyzed,0),{target:0,incomplete:true},{scale:true,admissionIncomplete:true,target:'entry.ts'});
// Repeated project calls with identical names and changed text must keep no
// bound AST, symbol, issue, or stale provider across invocations.
if(!chosen.size||chosen.has('sequential-project-isolation')){
 const id='sequential-project-isolation';
 try{
  const a=annotateJavaScriptProject(prep(good)),first=sha(a);
  const bad={...good,'api.ts':noopProvider},b=annotateJavaScriptProject(prep(bad));
  const c=annotateJavaScriptProject(prep(good));
  const noedge={'entry.ts':caller,'sentinel.mjs':sent},d=annotateJavaScriptProject(prep(noedge));
  assert.equal(sha(a),first);assert.equal(sha(c),first);
  assert.equal(exact(a,'entry.ts',site(good,'entry.ts'),'SHA-512'),1);
  assert.equal(exact(b,'entry.ts',site(bad,'entry.ts'),'SHA-512'),0);
  assert.equal(exact(d,'entry.ts',site(noedge,'entry.ts'),'SHA-512'),0);
  assert(d.issues.some(i=>i.reason==='missing-or-excluded-module'));
  testRows.push({id,state:'pass',fixtureSha256:sha([good,bad,noedge]),observed:{resultSha256:sha([first,sha(b),sha(c),sha(d)]),firstStable:true,blockedSibling:true},expected:{firstStable:true,blockedSibling:true}});
 }catch(e){testRows.push({id,state:'fail',observed:{error:e.name}});}
}
if(!chosen.size||chosen.has('isolated-api-shape')){
 const id='isolated-api-shape';
 try{
  const a=annotateSource(sent,'sentinel.mjs',scanText(sent,'sentinel.mjs'));
  const syntax=annotateSource(sent,'sentinel.mjs',scanText(sent,'sentinel.mjs'),true);
  assert(a.boundSourceSites.length===1&&syntax.boundSourceSites===undefined);
  assert.equal(syntax.status,'parsed');assert(syntax.findings.every(f=>f.sourceContext));
  assert(!('source' in syntax)&&!('source' in a));
  testRows.push({id,state:'pass',fixtureSha256:sha(sent),observed:{resultSha256:sha([a,syntax]),noParseObject:true},expected:{noParseObject:true}});
 }catch(e){testRows.push({id,state:'fail',observed:{error:e.name}});}
}
if(chosen.size&&testRows.length!==chosen.size)throw Error('unknown assertion');
console.log(JSON.stringify({suite:'phase11-project-perf-seam',passed:testRows.filter(x=>x.state==='pass').length,count:testRows.length,tests:testRows}));
process.exitCode=testRows.some(x=>x.state!=='pass')?1:0;
