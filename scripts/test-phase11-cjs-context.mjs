// Source-only explicit CommonJS bridge checks; never execute fixture modules.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {collectRecoveryFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="const {randomBytes:fresh}=require('node:crypto');/*control*/fresh(7);";
const bridge="const {hash:primitive}=require('node:crypto');module.exports={pick:primitive};";
const target="chosen('sha512',payload)",tail="const chosen=pick;/*site*/"+target+';';
const expected={provider:'node:crypto',family:'SHA-512',operation:'digest',role:'digest',origin:'call',evidenceTier:'source-only'};
const control={provider:'node:crypto',family:'CSPRNG',operation:'randomness',role:'generation',origin:'call',evidenceTier:'source-only'};
const cases=[];
for(const ext of ['cjs','cts']){
 const entry='main.'+ext,dep='bridge.'+ext,literal="'./"+dep+"'",load="const {pick}=require("+literal+");";
 const add=(id,src,positive,body=load+sentinel+tail,extras={})=>cases.push({id:ext+'-'+id,files:{[entry]:body,[dep]:src,...extras},entry,positive});
 add('closed',bridge,true);
 add('direct-const-member',"const picked=require('node:crypto').hash;module.exports={pick:picked};",true);
 add('direct-export-member',"module.exports={pick:require('node:crypto').hash};",true);
 add('inert-neighbor-field',bridge.replace('pick:primitive','pick:primitive,label:()=>false'),true);
 add('foreign-neighbor-field',bridge.replace('pick:primitive','pick:primitive,label:unproved'),false);
 add('getter-neighbor-field',bridge.replace('pick:primitive','pick:primitive,get label(){return false}'),false);
 add('overridden-export',bridge+"module.exports.pick=foreign;",false);
 add('computed-export-key',bridge.replace('pick:primitive',"['pick']:primitive"),false);
 add('provider-sibling-collision',bridge,false,load+sentinel+tail,{['sibling.'+ext]:"const mod=module;const q=mod.require('./"+dep+"');q.pick=foreign;"});
 add('after-capture-host-data',bridge,true,load+sentinel+"const payload="+(ext==='cts'?"(globalThis as any).raw":"globalThis.raw")+";"+tail);
 add('before-capture-host-data',bridge,false,"const payload=globalThis.raw;"+load+sentinel+tail);
 add('capture-before-conditional',bridge,true,load+sentinel+"const chosen=globalThis.flag?pick:pick;/*site*/"+target+";");
 add('global-as-object',bridge,false,load+sentinel+"const opaque=globalThis;"+tail);
 add('global-computed',bridge,false,load+sentinel+"const payload=globalThis[name];"+tail);
 add('global-call',bridge,false,load+sentinel+"const payload=globalThis.getData();"+tail);
 add('global-write',bridge,false,load+sentinel+"globalThis.raw=opaque;"+tail);
 add('global-prototype-read',bridge,false,load+sentinel+"const payload=globalThis.constructor;"+tail);
 add('global-namespace-reload',bridge,false,load+sentinel+"const payload=globalThis.raw;const other=require("+literal+");"+tail);
 add('global-late-namespace-read',bridge,false,"const ns=require("+literal+");"+sentinel+"const payload=globalThis.raw;const chosen=ns.pick;/*site*/"+target+";");
 add('table-private-unused-fn',bridge,true,load+sentinel+"function fallback(){return false};const routes={ready:pick,skip:fallback};const chosen=routes.ready;/*site*/"+target+";");
 add('table-wrong-fn',bridge,false,load+sentinel+"function fallback(){return false};const routes={ready:pick,skip:fallback};const chosen=routes.skip;/*site*/"+target+";");
 add('table-field-rewrite',bridge,false,load+sentinel+"function fallback(){return false};const routes={ready:pick,skip:fallback};routes.ready=other;const chosen=routes.ready;/*site*/"+target+";");
 add('table-escape',bridge,false,load+sentinel+"function fallback(){return false};const routes={ready:pick,skip:fallback};opaque(routes);const chosen=routes.ready;/*site*/"+target+";");
 add('opaque-actual-provider-override',bridge,false,load+sentinel+"const c=require('node:crypto');c.hash=opaque;"+tail);
 if(ext==='cts'){
  add('erased-declarations',bridge+"type Stamp={s:string};interface Stamp2{n:number};import type {Shape} from './missing.cts';",true);
  add('erased-special-name',bridge+"type Stamp=typeof require;",false);
  add('runtime-enum-tail',bridge+"enum Mode {A}",false);
  add('emitted-spelling-unique',bridge,true,load.replace('bridge.cts','bridge.cjs')+sentinel+tail);
  add('emitted-spelling-rival',bridge,false,load.replace('bridge.cts','bridge.cjs')+sentinel+tail,{'bridge.cjs':"module.exports={pick:value};"});
 }
}
const rows=[];
function coords(s,call,mark){const start=s.indexOf(mark)+mark.length;return [Array.from(s.slice(0,start)).length,Array.from(s.slice(0,start)+call).length];}
function obs(report,entry,s){
 const f=report.files.find(x=>x.path===entry),at=coords(s,target,'/*site*/'),sr=coords(s,'fresh(7)','/*control*/');
 const exact=(startEnd,truth)=>f?.facts.filter(x=>x.start===startEnd[0]&&x.end===startEnd[1]&&Object.keys(truth).every(k=>x[k]===truth[k])).length??0;
 return {exact:exact(at,expected),control:exact(sr,control),overlap:f?.facts.filter(x=>x.start<at[1]&&x.end>at[0]).map(x=>[x.provider,x.family,x.operation,x.role,x.origin,x.evidenceTier])??[],status:f?.status??'absent',reasons:f?.reasons??[]};
}
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 const inputs=Object.entries(c.files).map(([path,source],i)=>({id:'unit-'+i,path,group:'unit',source}));
 try{
  const s=c.files[c.entry],project=obs(await collectRecoveryFacts(inputs,{mode:'project'}),c.entry,s),isolated=obs(await collectRecoveryFacts(inputs.filter(x=>x.path===c.entry),{mode:'isolated'}),c.entry,s);
  const ok=project.control===1&&isolated.control===1&&isolated.overlap.length===0&&(c.positive?project.exact===1:project.overlap.length===0);
  rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha(c.files),expected:{target:c.positive,isolated:false,control:true},observed:{project,isolated}});
 }catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha(c.files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-cjs-context',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
