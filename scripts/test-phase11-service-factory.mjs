// Inert service-factory record context; actual optional native inventory.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {collectRecoveryFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {randomBytes as fresh} from 'node:crypto';/*control*/fresh(7);";
const control={provider:'node:crypto',family:'CSPRNG',operation:'randomness',role:'generation',origin:'call',evidenceTier:'source-only'};
const cases=[];
for(const ext of ['js','ts'])for(const api of ['createHash','createHmac','pbkdf2Sync','verify']){
 const entry='input.'+ext,dependency='factory.'+ext;
 const provider="import {"+api+" as native} from 'node:crypto';";
 const factory="function make(){return {operate:native,algorithm:'sha512'};}";
 const imported="import {make} from './"+dependency+"';";
 const expected={provider:'node:crypto',family:api==='createHash'?'SHA-512':api==='createHmac'?'HMAC-SHA512':api==='pbkdf2Sync'?'PBKDF2':'Signature API',operation:api==='createHash'?'digest':api==='createHmac'?'mac':api==='pbkdf2Sync'?'kdf':'verification',role:api==='createHash'?'digest':api==='createHmac'?'mac':api==='pbkdf2Sync'?'key-derivation':'verification',origin:'call',evidenceTier:'source-only'};
 const call=(fn,alg)=>api==='createHash'?fn+'('+alg+').update(payload).digest()':api==='createHmac'?fn+'('+alg+',key).update(payload).digest()':api==='pbkdf2Sync'?fn+'(payload,salt,3,32,'+alg+')':fn+'('+alg+',payload,key,tag)';
 const direct=call('table.operate','table.algorithm'),captured=call('chosen','algorithm');
 const add=(id,main,dep,target,want,isolated=false)=>cases.push({id:ext+'-'+api+'-'+id,entry,files:{[entry]:sentinel+main+"/*site*/"+target+";",...(dep===null?{}:{[dependency]:dep})},target,expected,want,isolated});
 add('local-table',provider+factory+"const table=make();",null,direct,true,true);
 add('local-destructure',provider+factory+"const {operate:chosen,algorithm}=make();",null,captured,true,true);
 add('project-table',imported+"const table=make();",provider+"export "+factory,direct,true);
 add('project-destructure',imported+"const {operate:chosen,algorithm}=make();",provider+"export "+factory,captured,true);
 add('project-record-destructure',imported+"const table=make();const {operate:chosen,algorithm}=table;",provider+"export "+factory,captured,true);
 add('project-captured',imported+"const table=make();const chosen=table.operate;const algorithm=table.algorithm;",provider+"export "+factory,captured,true);
 add('project-absent',imported+"const table=make();",null,direct,false);
 add('project-effectful',imported+"const table=make();",provider+"opaque();export "+factory,direct,false);
 add('project-getter',imported+"const table=make();",provider+"export function make(){return {get operate(){return native},algorithm:'sha512'};}",direct,false);
 add('project-unknown-provider',imported+"const table=make();",provider.replace('node:crypto','foreign')+"export "+factory,direct,false);
 add('project-runtime-parameter',imported+"const table=make();",provider+"export function make(x=opaque()){return {operate:native,algorithm:'sha512'};}",direct,false);
 add('project-mutated-table',imported+"const table=make();table.operate=opaque;",provider+"export "+factory,direct,false);
 add('project-exposed-table',imported+"const table=make();opaque(table);",provider+"export "+factory,direct,false);
 add('local-arbitrary-body',provider+"function make(){opaque();return {operate:native,algorithm:'sha512'};}const table=make();",null,direct,false);
}
const rows=[];
function span(s,m,t){const start=s.indexOf(m)+m.length;return [Array.from(s.slice(0,start)).length,Array.from(s.slice(0,start)+t).length];}
function obs(report,c){const source=c.files[c.entry],f=report.files.find(x=>x.path===c.entry),a=span(source,'/*site*/',c.target),b=span(source,'/*control*/','fresh(7)');
 const exact=(at,truth)=>f?.facts.filter(x=>x.start===at[0]&&x.end===at[1]&&Object.keys(truth).every(k=>truth[k]===x[k])).length??0;
 return {exact:exact(a,c.expected),control:exact(b,control),overlap:f?.facts.filter(x=>x.start<a[1]&&x.end>a[0]).map(x=>[x.provider,x.family,x.operation,x.role,x.origin])??[],status:f?.status??'absent',reasons:f?.reasons??[]};
}
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 try{const inputs=Object.entries(c.files).map(([path,source],i)=>({id:'example-'+i,path,source,group:'example'})),project=obs(await collectRecoveryFacts(inputs,{mode:'project'}),c),isolated=obs(await collectRecoveryFacts(inputs.filter(x=>x.path===c.entry),{mode:'isolated'}),c);
 const ok=project.control===1&&isolated.control===1&&(c.isolated?isolated.exact===1:isolated.overlap.length===0)&&(c.want?project.exact===1:project.overlap.length===0);
 rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha(c.files),expected:{target:c.want,isolated:c.isolated,control:true},observed:{project,isolated}});}catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha(c.files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-service-factory',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
