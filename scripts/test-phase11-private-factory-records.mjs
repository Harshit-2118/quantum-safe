// Inert factory-record source cases: direct local and supplied project
// context, distinct absent/wrong/opaque controls, unrelated local witness.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),only=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const cases=[];
for(const lang of ['js','ts']){
 const main='main.'+lang,bridge='bridge.'+lang;
 const sourcePrefix="import {createHash as witness} from 'node:crypto';\n";
 const end='\n/*witness*/witness("sha256");';
 const add=(id,body,other,positive,local=false)=>cases.push({id:id+'-'+lang,main,files:{[main]:sourcePrefix+body+end,...other},positive,local});
 const imported=`import {make} from "./${bridge}";\n`;
 const makeBody="import {createHash as actual} from 'node:crypto';export function make(){return {operate:actual};}";
 const use='const service=make();/*site*/service.operate("sha512");';
 add('project-factory',imported+use,{[bridge]:makeBody},true);
 add('project-factory-two-fields',imported+'const service=make();const {operate:run,algorithm}=service;/*site*/run(algorithm);',
    {[bridge]:"import {createHash as actual} from 'node:crypto';export function make(){return {operate:actual,algorithm:'sha512'};}"},true);
 add('project-factory-direct-destructure',imported+'const {operate:run}=make();/*site*/run("sha512");',{[bridge]:makeBody},true);
 add('project-wrong-factory',imported+use,{[bridge]:"const actual=()=>null;export function make(){return {operate:actual};}"},false);
 add('project-opaque-factory',imported+use,{[bridge]:"export function make(){return globalThis.providerFactory();}"},false);
 add('project-missing-factory',imported+use,{},false);
 add('project-effectful-factory-module',imported+use,{[bridge]:"import './unknown.js';"+makeBody},false);
 add('project-effectful-top-level',imported+use,{[bridge]:"foreign();"+makeBody},false);
 add('project-replaced-factory',imported+use,{[bridge]:makeBody+"\nmake=foreign;"},false);
 add('project-async-factory',imported+use,{[bridge]:makeBody.replace('function make','async function make')},false);
 add('project-argument-factory',imported+use,{[bridge]:makeBody.replace('make()','make(x=foreign())')},false);
 add('project-effectful-body',imported+use,{[bridge]:makeBody.replace('return','foreign();return')},false);
 add('project-getter-factory',imported+use,{[bridge]:makeBody.replace('operate:actual','get operate(){return actual}')},false);
 add('project-escaped-record',imported+'const service=make();foreign(service);/*site*/service.operate("sha512");',{[bridge]:makeBody},false);
 add('project-module-escape-member',imported+`import * as ns from "./${bridge}";foreign(ns);`+use,{[bridge]:makeBody},false);
 add('project-module-escape-direct-destructure',imported+`import * as ns from "./${bridge}";foreign(ns);`+'const {operate:run}=make();/*site*/run("sha512");',{[bridge]:makeBody},false);
 add('project-module-mutation-direct-destructure',imported+`import * as ns from "./${bridge}";ns.make=foreign;`+'const {operate:run}=make();/*site*/run("sha512");',{[bridge]:makeBody},false);
 add('project-overwritten-record',imported+'const service=make();service.operate=foreign;/*site*/service.operate("sha512");',{[bridge]:makeBody},false);
 add('project-unknown-field',imported+'const service=make();/*site*/service[globalThis.field]("sha512");',{[bridge]:makeBody},false);
 add('local-factory','function make(){return {operate:witness};}'+use,{},true,true);
 add('local-arrow-factory','const make=()=>({operate:witness});'+use,{},true,true);
 add('local-captured-factory','const callable=witness;function make(){return {operate:callable};}'+use,{},true,true);
 add('local-factory-direct-destructure','function make(){return {operate:witness};}const {operate:run}=make();/*site*/run("sha512");',{},true,true);
 add('local-factory-unknown','function make(){return {operate:globalThis.fake};}'+use,{},false,true);
 add('local-factory-call-argument','function make(x){return {operate:witness};}const service=make(foreign());/*site*/service.operate("sha512");',{},false,true);
 add('local-factory-generator','function* make(){return {operate:witness};}'+use,{},false,true);
 add('local-factory-alias','function make(){return {operate:witness};}const alias=make;const service=alias();/*site*/service.operate("sha512");',{},false,true);
 add('local-factory-mutable','function make(){return {operate:witness};}make=foreign;'+use,{},false,true);
 add('local-factory-hoisted-record','function make(){return {operate:witness};}const service=make();const escaped=()=>foreign(service);/*site*/service.operate("sha512");',{},false,true);
}
const coord=(s,m)=>{const i=s.indexOf(m);const lines=s.slice(0,i+m.length).split('\n');return {line:lines.length,column:lines.at(-1).length+1};};
const eq=(a,b)=>a?.line===b?.line&&a?.column===b?.column;
const rows=[];
for(const c of cases){if(only.size&&!only.has(c.id))continue;
 for(const mode of ['isolated','project']){
  const inputs=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
  const target=inputs.find(x=>x.path===c.main);
  const r=mode==='isolated'?annotateSource(target.source,target.path,target.findings):annotateJavaScriptProject(inputs);
  const f=mode==='isolated'?r:r.files.find(x=>x.path===c.main),site=coord(target.source,'/*site*/'),witness=coord(target.source,'/*witness*/');
  const sites=(f.boundSourceSites||[]).map(a=>({at:a,f:f.findings[a.ordinal-1]})).filter(x=>x.f.dataFlow?.resolvedCallee==='node:crypto.createHash');
  const found=sites.filter(x=>eq(x.at,site)).map(x=>({family:x.f.rule.name,conditional:!!x.f.dataFlow.conditional}));
  const sentinel=sites.filter(x=>eq(x.at,witness)&&x.f.rule.name==='SHA-256').length;
  const rawWitness=f.findings.filter(x=>x.line===witness.line&&x.rule.name==='SHA-256').length;
  const eligible=c.positive&&(mode==='project'||c.local);
  const tainted=mode==='project'&&/^project-module-(?:escape|mutation)-/.test(c.id);
  const obs={found,sentinel,rawWitness,status:f.status,limit:!!f.flowSummary?.limitReached,issues:mode==='project'?r.issues.map(x=>x.reason):[]};
  const ok=eligible?found.length===1&&found[0].family==='SHA-512'&&!found[0].conditional:found.length===0;
  rows.push({id:c.id+'-'+mode,state:ok&&sentinel===(tainted?0:1)&&(!tainted||rawWitness===1&&obs.issues.includes('module-namespace-mutation-or-escape'))&&!obs.limit?'pass':'fail',fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex'),expected:{exact:eligible,sentinel:tainted?0:1,baselineWholeProviderRefusal:tainted},observed:obs});
 }
}
if(only.size&&rows.length!==only.size*2)throw Error('missing case');
const pass=rows.filter(r=>r.state==='pass').length;
console.log(JSON.stringify({suite:'phase11-private-factory-records',count:rows.length,pass,fail:rows.length-pass,rows}));
process.exitCode=pass===rows.length?0:1;
