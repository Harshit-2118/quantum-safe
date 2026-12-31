// Source-only candidate routing tests. All examples are inert and are never imported or run.
import assert from 'node:assert/strict';
import {resolve,join,dirname} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),wanted=new Set(process.argv.slice(3)),rows=[];
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const {annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const call="/*site*/make('sha512');";
function run(id,files,path,expected,opts={}){
 if(wanted.size&&!wanted.has(id))return;
 try{
  const ordered=Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
  const r=opts.scale?annotateScalableJavaScriptProject(ordered):annotateJavaScriptProject(ordered);
  const target=r.files.find(f=>f.path===path),source=files[path],prefix=source.slice(0,source.indexOf('/*site*/')+8);
  assert(source.includes('/*site*/'));
  const line=prefix.split('\n').length,column=prefix.split('\n').at(-1).length+1;
  const matches=(target.boundSourceSites||[]).filter(s=>s.line===line&&s.column===column).map(s=>({family:target.findings[s.ordinal-1].rule.name,callee:target.findings[s.ordinal-1].dataFlow?.resolvedCallee}));
  const issues=[...new Set(r.issues.map(i=>i.reason))].sort(), incomplete=Boolean(r.scope?.incomplete||target.flowSummary?.project?.incomplete);
  const observations={matches,issues,incomplete,limit:Boolean(target.flowSummary?.limitReached),status:target.status};
  const expectedMatch=expected?[{family:opts.family??'SHA-512',callee:opts.callee??'node:crypto.createHash'}]:[];
  let ok=JSON.stringify(matches)===JSON.stringify(expectedMatch)&&(opts.status?target.status===opts.status:target.status==='parsed')&&!observations.limit;
  if(opts.reasons)ok&&=opts.reasons.every(x=>issues.includes(x));
  if(opts.complete!==undefined)ok&&=incomplete===!opts.complete;
  if(opts.sentinel){const sent=r.files.find(f=>f.path===opts.sentinel);ok&&=(sent?.boundSourceSites||[]).length===1;observations.sentinel=sent?.boundSourceSites?.length||0;}
  rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected:{matches:expectedMatch,...opts},observed:observations});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
}
const known="export {createHash as make} from 'node:crypto';";
for(const ext of ['mjs','mts']){
 const entry='entry.'+ext,barrel='barrel.'+ext,other='other.'+ext,knownFile='known.'+ext;
 const ref=f=>'./'+f,im=(name='make',from=barrel)=>"import {"+name+"} from '"+ref(from)+"';";
 const add=(shape,files,expected,opt)=>run(ext+'-'+shape,files,entry,expected,opt);
 add('builtin-star',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'node:crypto';"},true,{complete:true});
 add('builtin-star-barrel',{[entry]:im('createHash as make')+call,[barrel]:"export * from './"+other+"';",[other]:"export * from 'node:crypto';"},true,{complete:true});
 add('builtin-star-repeated-same-owner',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'crypto';export * from 'node:crypto';"},true,{complete:true});
 add('builtin-star-conflict',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'node:crypto';export * from './"+other+"';",[other]:"export const createHash=x=>x;"},false,{reasons:['ambiguous-star-export']});
 add('builtin-star-unresolved',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'node:crypto';export * from 'foreign-owner';"},false,{reasons:['ambiguous-star-export']});
 add('builtin-star-own-precedence',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'foreign-owner';export {createHash} from 'node:crypto';"},true,{complete:true});
 add('builtin-star-no-default',{[entry]:"import make from './"+barrel+"';"+call,[barrel]:"export * from 'node:crypto';"},false);
 add('builtin-namespace',{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},true,{complete:true});
 add('builtin-namespace-mutated',{[entry]:im('engine')+"engine.createHash=evil;/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},false);
 add('builtin-namespace-escaped',{[entry]:im('engine')+"publish(engine);/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},false);
 add('builtin-namespace-reexport-default',{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export {default as engine} from 'node:crypto';"},true,{complete:true});
 add('builtin-default-namespace-mutated',{[entry]:im('engine')+"engine.createHash=evil;/*site*/engine.createHash('sha512');",[barrel]:"export {default as engine} from 'node:crypto';"},false);
 add('builtin-namespace-cross-module-escape',{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';",[other]:im('engine')+"publish(engine);"},false);
 add('builtin-namespace-destructure-escape',{[entry]:"import * as all from './"+barrel+"';const {engine}=all;publish(engine);/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},false);
 add('builtin-namespace-destructure-mutation',{[entry]:"import * as all from './"+barrel+"';const {engine}=all;engine.createHash=evil;/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},false);
 add('builtin-namespace-member-escape',{[entry]:"import * as all from './"+barrel+"';publish(all.engine);/*site*/all.engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';"},false);
 add('builtin-mixed-stars-unknown-competitor',{[entry]:im('createHash as make')+call,[barrel]:"export * from 'node:crypto';export * from 'node:util';"},false,{reasons:['ambiguous-star-export']});
 add('builtin-namespace-foreign-sibling',{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'node:crypto';export * from 'foreign-owner';"},true,{complete:true});
 add('foreign-namespace' ,{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export * as engine from 'foreign-owner';"},false);
 add('destructured-export',{[entry]:im()+call,[barrel]:"import * as engine from 'node:crypto';export const {createHash:make}=engine;"},true,{complete:true});
 add('destructured-local-renamed',{[entry]:im()+call,[barrel]:"import * as engine from 'node:crypto';const {createHash:h}=engine;export {h as make};"},true,{complete:true});
 add('destructured-foreign',{[entry]:im()+call,[barrel]:"import * as engine from 'foreign-owner';export const {createHash:make}=engine;"},false);
 add('destructured-mutated',{[entry]:im()+call,[barrel]:"import * as engine from 'node:crypto';engine.createHash=evil;export const {createHash:make}=engine;"},false);
 add('destructured-default',{[entry]:im()+call,[barrel]:"const engine={};export const {createHash:make=evil}=engine;"},false);
 add('destructured-opaque-shadow-star',{[entry]:im()+call,[barrel]:"export const {make}=foreign;export * from './"+knownFile+"';",[knownFile]:known},false);
 add('class-export-shadow-star',{[entry]:im()+call,[barrel]:"export class make {};export * from './"+knownFile+"';",[knownFile]:known},false);
 add('destructured-competing-star',{[entry]:im()+call,[barrel]:"export * from './"+knownFile+"';export * from './"+other+"';",[knownFile]:known,[other]:"export const {make}=foreign;"},false,{reasons:['ambiguous-star-export']});
 add('typed-string-star-not-namespace',{[entry]:im('engine')+"/*site*/engine.createHash('sha512');",[barrel]:"export {'*' as engine} from 'node:crypto';"},false);
 // This side-effectful empty import/export must never be mistaken for erased type-only syntax.
 add('empty-import-missing',{[entry]:im()+call+"import {} from './absent';",[barrel]:known},true,{reasons:['missing-or-excluded-module'],complete:false});
 add('empty-export-missing',{[entry]:im()+call+"export {} from './absent';",[barrel]:known},true,{reasons:['missing-or-excluded-module'],complete:false});
 const scale={ [entry]:im()+call+"import {} from './absent';",[barrel]:known};
 for(let i=0;i<65;i++)scale['noise'+i+'.'+ext]='export const pad=0;';
 // The above-cap graph must not drop the runtime side effect edge while partitioning.
 add('scaled-empty-import-missing',scale,false,{scale:true,complete:false,status:'project-limit',reasons:['cross-unit-authority-uncertain']});
}
run('cts-type-erasure-cjs',{'entry.cts':"const {make}=require('./c.cjs');"+call,'c.cts':"import type {Foreign} from './missing';type Choice='sha512';const {createHash}=require('node:crypto');exports.make=createHash;"},'entry.cts',true,{complete:true});
run('cts-value-import-cjs',{'entry.cts':"const {make}=require('./c.cjs');"+call,'c.cts':"import {Foreign} from './missing';type Choice='sha512';const {createHash}=require('node:crypto');exports.make=createHash;"},'entry.cts',false,{complete:false});
run('cts-typeonly-export-cjs',{'entry.cts':"const {make}=require('./c.cjs');"+call,'c.cts':"export type {Foreign} from './missing';interface Info {name:string};const {createHash}=require('node:crypto');exports.make=createHash;"},'entry.cts',true,{complete:true});
run('cts-runtime-shadow-cjs',{'entry.cts':"const {make}=require('./c.cjs');"+call,'c.cts':"type Choice='sha512';const require=evil;const {createHash}=require('node:crypto');exports.make=createHash;"},'entry.cts',false,{complete:false});
run('mts-type-only-dependency',{'entry.mts':"import type {Foreign} from './missing';import {make} from './b.mjs';"+call,'b.mts':known},'entry.mts',true,{complete:true});
run('mts-export-import-equals-shadow-star',{'entry.mts':"import {make} from './b.mjs';"+call,'b.mts':"export import make = foreign;export * from './c.mjs';",'c.mts':known},'entry.mts',false);
run('mts-type-alias-erased-star',{'entry.mts':"import {make} from './b.mjs';"+call,'b.mts':"export type make={name:string};export * from './c.mjs';",'c.mts':known},'entry.mts',false);
run('mts-interface-erased-star',{'entry.mts':"import {make} from './b.mjs';"+call,'b.mts':"export interface make {name:string};export * from './c.mjs';",'c.mts':known},'entry.mts',false);
run('mts-type-alias-namespace-shadow',{'entry.mts':"import * as bundle from './b.mjs';/*site*/bundle.make('sha512');",'b.mts':"export type make={name:string};export * from './c.mjs';",'c.mts':known},'entry.mts',false);
run('mts-interface-namespace-shadow',{'entry.mts':"import * as bundle from './b.mjs';/*site*/bundle.make('sha512');",'b.mts':"export interface make {name:string};export * from './c.mjs';",'c.mts':known},'entry.mts',false);
run('mts-type-reexport-namespace-shadow',{'entry.mts':"import * as bundle from './b.mjs';/*site*/bundle.make('sha512');",'b.mts':"export type {make} from './types.mjs';export * from './c.mjs';",'c.mts':known,'types.mts':"export interface make {name:string};"},'entry.mts',false);
run('mts-merged-explicit-type-value',{'entry.mts':"import {make} from './b.mjs';"+call,'b.mts':"export interface make {name:string};export {createHash as make} from 'node:crypto';"},'entry.mts',true);
run('mts-enum-shadow-star' ,{'entry.mts':"import {make} from './b.mjs';"+call,'b.mts':"export enum make{A};export * from './c.mjs';",'c.mts':known},'entry.mts',false);
if(wanted.size&&rows.length!==wanted.size)throw Error('unknown-case-id');
console.log(JSON.stringify({suite:'phase9-project-routing',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
