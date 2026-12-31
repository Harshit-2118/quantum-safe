// Independent context-neighbor controls; no fixture source is executed.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {collectRecoveryFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {randomBytes as fresh} from 'node:crypto';/*control*/fresh(7);";
const control={provider:'node:crypto',family:'CSPRNG',operation:'randomness',role:'generation',origin:'call',evidenceTier:'source-only'};
const cases=[];
for(const ext of ['js','ts'])for(const api of ['createHash','createHmac']){
 const entry='main.'+ext,bridge='bridge.'+ext,leaf='leaf.'+ext,decoy='decoy.'+ext;
 const target=api==='createHash'?"chosen('sha512').update(payload).digest('hex')":"chosen('sha512',key).update(payload).digest('hex')";
 const expected={provider:'node:crypto',family:api==='createHash'?'SHA-512':'HMAC-SHA512',operation:api==='createHash'?'digest':'mac',role:api==='createHash'?'digest':'mac',origin:'call',evidenceTier:'source-only'};
 const body=sentinel+"import * as ns from './"+bridge+"';const {operate:chosen}=ns;/*site*/"+target+";";
 const add=(id,source,want)=>cases.push({id:ext+'-'+api+'-'+id,entry,files:{[entry]:body,[bridge]:"export {operate} from './"+leaf+"';export {other} from './"+decoy+"';",[leaf]:"export {"+api+" as operate} from 'node:crypto';",[decoy]:source},target,expected,want});
 add('inert-return-record',"export function other(){return {next(){return this;},finish(){return 'fixed';}};}",true);
 add('inert-return-record-property',"export const other=(x)=>({value:x,nested:{state:true}});",true);
 add('effectful-method',"export function other(){return {next(){overwrite();return this;},finish(){return 'fixed';}};}",false);
 add('method-opaque-read',"export function other(){return {next(){return globalThis;}};}",false);
 add('record-getter',"export function other(){return {get next(){return 1;}};}",false);
 add('record-proto',"export function other(){return {__proto__:null, state:true};}",false);
 add('record-dynamic-key',"export function other(){return {[select()]:true};}",false);
 add('record-captured-value',"const value=1;export function other(){return {value};}",false);
}
const rows=[];
function span(s,m,t){const start=s.indexOf(m)+m.length;return [Array.from(s.slice(0,start)).length,Array.from(s.slice(0,start)+t).length];}
function obs(report,c){const source=c.files[c.entry],f=report.files.find(x=>x.path===c.entry),a=span(source,'/*site*/',c.target),b=span(source,'/*control*/','fresh(7)');
 const exact=(at,truth)=>f?.facts.filter(x=>x.start===at[0]&&x.end===at[1]&&Object.keys(truth).every(k=>truth[k]===x[k])).length??0;
 return {exact:exact(a,c.expected),control:exact(b,control),overlap:f?.facts.filter(x=>x.start<a[1]&&x.end>a[0]).map(x=>[x.provider,x.family,x.operation,x.role,x.origin])??[],status:f?.status??'absent'};
}
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 try{const inputs=Object.entries(c.files).map(([path,source],i)=>({id:'sample-'+i,path,source,group:'sample'})),project=obs(await collectRecoveryFacts(inputs,{mode:'project'}),c),isolated=obs(await collectRecoveryFacts(inputs.filter(x=>x.path===c.entry),{mode:'isolated'}),c);
 const ok=project.control===1&&isolated.control===1&&isolated.overlap.length===0&&(c.want?project.exact===1:project.overlap.length===0);
 rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha(c.files),expected:{target:c.want,control:true},observed:{project,isolated}});}catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha(c.files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-context-neighbors',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
