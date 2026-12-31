// Native source-only project inventory checks; all source strings are inert.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {scanRecoveryJavaScript}=await import(pathToFileURL(join(root,'src/lib/recovery-javascript.mjs')));
const {collectRecoveryFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {randomBytes as fresh} from 'node:crypto';/*control*/fresh(7);";
const cjsSentinel="const {randomBytes:fresh}=require('node:crypto');/*control*/fresh(7);";
const main=(specifier,body,dep='',cjs=false)=> (cjs?cjsSentinel:sentinel)+dep+body+';';
const target="chosen('sha512',payload)";
const direct= "const chosen=pick;/*site*/"+target;
const alias="import {hash as primitive} from 'node:crypto';export const pick=primitive;";
const expected={provider:'node:crypto',family:'SHA-512',operation:'digest',role:'digest',origin:'call',evidenceTier:'source-only'};
const control={provider:'node:crypto',family:'CSPRNG',operation:'randomness',role:'generation',origin:'call',evidenceTier:'source-only'};
const cases=[];
function add(id,files,entry,positive,call=target,needIsolated=false){cases.push({id,files,entry,positive,call,needIsolated});}
for(const [lang,ext] of [['js','js'],['ts','ts']]){
 const entry='main.'+ext,facade='facade.'+ext,load="import {pick} from './facade."+ext+"';",bridge=(id,source,positive,body=direct,extras={})=>add(lang+'-'+id,{[entry]:main('',body,load),[facade]:source,...extras},entry,positive);
 bridge('esm-const-export',alias,true);
 bridge('esm-lexical-chain',"import {hash as base} from 'node:crypto';const a=base,b=a;export {b as pick};",true);
 bridge('esm-order-hoisted-import',"export const pick=primitive;import {hash as primitive} from 'node:crypto';",true);
 bridge('esm-nested-reexport-chain',"import {pick as base} from './inner."+ext+"';export const pick=base;",true,direct,{['inner.'+ext]:alias});
 bridge('esm-alias-collision',alias+" export {primitive as pick};",false);
 bridge('esm-source-tdz',"import {hash as primitive} from 'node:crypto';export const pick=later;const later=primitive;",false);
 bridge('esm-mutability',alias.replace('const','let')+"pick=opaque;",false);
 bridge('esm-not-lexically-closed',alias+"opaque();",false);
 bridge('esm-wrong-provider',alias.replace('node:crypto','foreign'),false);
 bridge('esm-unknown-binding',alias.replace('pick=primitive','pick=unrelated'),false);
 bridge('esm-opaque-default',alias+"export default unknown();",false);
 bridge('esm-missing-dep',"import {hash as primitive} from 'node:crypto';import {other} from './absent."+ext+"';export const pick=primitive;",false);
 bridge('esm-duplicate-binding',"import {hash as primitive} from 'node:crypto';const primitive=unknown;export const pick=primitive;",false);
 bridge('esm-uninitialized-local',"import {hash as primitive} from 'node:crypto';const shadow=shadow;export const pick=primitive;",false);
 bridge('esm-source-missing',null,false);
 cases.at(-1).files=Object.fromEntries(Object.entries(cases.at(-1).files).filter(([,v])=>v!==null));
 bridge('esm-competitor-inert-export',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",true,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export function other(value){return false;}"} );
 bridge('esm-competitor-inert-const',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",true,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export const other=()=>false;"} );
 bridge('esm-competitor-inert-namespace',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",true,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export const other='not-a-provider';"} );
 // Similar appearance, but the competing module can execute effects if
 // imported or if its function is invoked; do not bypass this dependency.
 bridge('esm-competitor-effectful-fn',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",false,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export function other(){mutate();return false;}"} );
 bridge('esm-competitor-effectful-const',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",false,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export const other=mutate();"} );
 bridge('esm-competitor-captured-global',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",false,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export function other(){return foreign;}"} );
 bridge('esm-competitor-missing-module',"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",false,direct,{['inner.'+ext]:alias});
 bridge('esm-competitor-star',"export {pick} from './inner."+ext+"';export * from './decoy."+ext+"';",false,direct,{['inner.'+ext]:alias,['decoy.'+ext]:"export const other=()=>false;"} );
 // The wrong export of a genuinely pure neighboring module never supplies
 // target authority, even though admission and the control are retained.
 add(lang+'-esm-competitor-selected-decoy',{[entry]:main('',direct,"import {other as pick} from './facade."+ext+"';"),[facade]:"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",['inner.'+ext]:alias,['decoy.'+ext]:"export function other(value){return value;}"} ,entry,false);
 add(lang+'-esm-competing-namespace-destructure',{[entry]:main('',"const {pick:chosen}=ns;/*site*/"+target,"import * as ns from './facade."+ext+"';"),[facade]:"export {pick} from './inner."+ext+"';export {other} from './decoy."+ext+"';",['inner.'+ext]:alias,['decoy.'+ext]:"export function other(){return false;}"} ,entry,true);
 add(lang+'-esm-duplicate-case-path',{[entry]:main('',direct,load),[facade]:alias,['FACADE.'+ext]:"export const pick=()=>false;"},entry,false);cases.at(-1).reject=true;
 bridge('esm-table-unused-local',alias,true,"function local(){return false};const values={good:pick,fallback:local};const chosen=values.good;/*site*/"+target);
 bridge('esm-table-selected-local',alias,false,"function local(){return false};const values={good:pick,fallback:local};const chosen=values.fallback;/*site*/"+target);
 bridge('esm-table-foreign-init',alias,false,"const values={good:pick,fallback:opaque()};const chosen=values.good;/*site*/"+target);
 bridge('esm-table-unknown-sibling',alias,false,"const values={good:pick,fallback:unbound};const chosen=values.good;/*site*/"+target);
 bridge('esm-table-escape',alias,false,"const values={good:pick,fallback:()=>false};escape(values);const chosen=values.good;/*site*/"+target);
 bridge('esm-table-mutated',alias,false,"const values={good:pick,fallback:()=>false};values.good=opaque;const chosen=values.good;/*site*/"+target);
 bridge('esm-table-selected-dynamic',alias,false,"const values={good:pick,fallback:()=>false};const chosen=values[flag];/*site*/"+target);
 bridge('esm-table-call-opaque-local',alias,false,"function local(){opaque()};const values={good:pick,fallback:local};values.fallback();const chosen=values.good;/*site*/"+target);
 bridge('esm-table-tdz-local',alias,false,"const values={good:pick,fallback:local};const local=()=>false;const chosen=values.good;/*site*/"+target);
 add(lang+'-local-table-declaration',{[entry]:main('',"function local(){return false};const values={good:pick,fallback:local};const chosen=values.good;/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,true,target,true);
 add(lang+'-local-table-arrow',{[entry]:main('',"const local=()=>false;const values={good:pick,fallback:local};const chosen=values.good;/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,true,target,true);
 add(lang+'-local-table-inline',{[entry]:main('',"const values={good:pick,fallback:()=>false};const chosen=values.good;/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,true,target,true);
 add(lang+'-local-table-fixed-selector',{[entry]:main('',"const local=()=>false;const values={good:pick,fallback:local};const which='good';const chosen=values[which];/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,true,target,true);
 add(lang+'-local-table-fallback-getter',{[entry]:main('',"const values={good:pick,get fallback(){return foreign()}};const chosen=values.good;/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,false);
 add(lang+'-local-table-fallback-shadow',{[entry]:main('',"let local=()=>false;local=foreign;const values={good:pick,fallback:local};const chosen=values.good;/*site*/"+target,"import {hash as pick} from 'node:crypto';")},entry,false);
 if(lang==='ts'){
  bridge('esm-ts-erased-neighbor',alias+"export interface Meta{x:string};import type {Thing} from './missing.ts';",true);
  bridge('esm-ts-erased-members',alias+"import {type Meta} from './missing.ts';export {type X} from './missing2.ts';",true);
  bridge('esm-ts-erased-assertion',alias.replace('pick=primitive','pick=(primitive as typeof primitive)'),true);
  bridge('esm-ts-ambient-value',alias+"declare const q:unknown;",false);
 }
}
const rows=[];
function coords(s,call,mark){const start=s.indexOf(mark)+mark.length;return [Array.from(s.slice(0,start)).length,Array.from(s.slice(0,start)+call).length];}
function obs(report,entry,s,call){
 const f=report.files.find(x=>x.path===entry), at=coords(s,call,'/*site*/'), sr=coords(s,'fresh(7)','/*control*/');
 const exact=(startEnd,truth)=>f?.facts.filter(x=>x.start===startEnd[0]&&x.end===startEnd[1]&&Object.keys(truth).every(k=>x[k]===truth[k])).length??0;
 return {exact:exact(at,expected),control:exact(sr,control),overlap:f?.facts.filter(x=>x.start<at[1]&&x.end>at[0]).map(x=>[x.provider,x.family,x.operation,x.role,x.origin,x.evidenceTier])??[],status:f?.status??'absent',reasons:f?.reasons??[]};
}
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 const inputs=Object.entries(c.files).map(([path,source],i)=>({id:'unit-'+i,path,group:'unit',source}));
 try{
  const s=c.files[c.entry];
  if(c.reject){
    let rejection=null;try{await collectRecoveryFacts(inputs,{mode:'project'});}catch(e){rejection=e.message;}
    const r=scanRecoveryJavaScript(s,c.entry.endsWith('.ts')?'typescript':'javascript',{modulePath:c.entry,moduleSources:new Map(Object.entries(c.files))});
    const low=obs({files:[{path:c.entry,...r}]},c.entry,s,c.call);
    rows.push({id:c.id,state:rejection==='duplicate-path'&&low.overlap.length===0&&low.control===1?'pass':'fail',fixtureSha256:sha(c.files),expected:{admissionRejection:'duplicate-path',directTarget:false,control:true},observed:{rejection,direct:low}});
    continue;
  }
  const project=obs(await collectRecoveryFacts(inputs,{mode:'project'}),c.entry,s,c.call),isolated=obs(await collectRecoveryFacts(inputs.filter(x=>x.path===c.entry),{mode:'isolated'}),c.entry,s,c.call);
  const ok=project.control===1&&isolated.control===1&&(c.positive?project.exact===1:project.overlap.length===0)&&(!c.needIsolated||isolated.exact===1);
  rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha(c.files),expected:{target:c.positive,isolated:c.needIsolated,control:true},observed:{project,isolated}});
 }catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha(c.files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-project-context',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
