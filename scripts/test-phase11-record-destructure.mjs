// Independent inert, source-only mixed-record destructuring controls.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {collectRecoveryFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const sentinel="import {randomBytes as fresh} from 'node:crypto';/*control*/fresh(7);";
const control={provider:'node:crypto',family:'CSPRNG',operation:'randomness',role:'generation',origin:'call',evidenceTier:'source-only'};
const roles=[
 {id:'hash',api:'hash',family:'SHA-512',operation:'digest',role:'digest',call:'chosen(algorithm,payload)'},
 {id:'hash-final',api:'createHash',family:'SHA-512',operation:'digest',role:'digest',call:'chosen(algorithm).update(payload).digest()'},
 {id:'mac-final',api:'createHmac',family:'HMAC-SHA512',operation:'mac',role:'mac',call:'chosen(algorithm,key).update(payload).digest()'},
 {id:'kdf',api:'pbkdf2Sync',family:'PBKDF2',operation:'kdf',role:'key-derivation',call:"chosen(payload,salt,3,32,algorithm)"},
 {id:'verify',api:'verify',family:'Signature API',operation:'verification',role:'verification',call:'chosen(algorithm,payload,key,tag)'}
];
const cases=[];
for(const ext of ['js','ts']){
 const entry='app.'+ext;
 for(const role of roles){
  const pre=sentinel+"import {"+role.api+" as native} from 'node:crypto';";
  const expect={provider:'node:crypto',family:role.family,operation:role.operation,role:role.role,origin:'call',evidenceTier:'source-only'};
  const add=(id,src,want,extras={})=>cases.push({id:ext+'-'+role.id+'-'+id,entry,files:{[entry]:pre+src+"/*site*/"+role.call+";",...extras},want,expect,call:role.call});
  add('direct', "const {operate:chosen,algorithm}={operate:native,algorithm:'sha512'};",true);
  add('private-record', "const spec={operate:native,algorithm:'sha512'};const {operate:chosen,algorithm}=spec;",true);
  add('private-shorthand', "const algorithmSource='sha512';const spec={native,algorithmSource};const {native:chosen,algorithmSource:algorithm}=spec;",true);
  add('computed-fixed', "const selector='operate';const spec={operate:native,algorithm:'sha512'};const {[selector]:chosen,algorithm}=spec;",true);
  add('multiple-closed-read', "const spec={operate:native,algorithm:'sha512'};const {operate:chosen}=spec;const {algorithm}=spec;",true);
  add('written-record', "const spec={operate:native,algorithm:'sha512'};spec.operate=foreign;const {operate:chosen,algorithm}=spec;",false);
  add('record-escape', "const spec={operate:native,algorithm:'sha512'};opaque(spec);const {operate:chosen,algorithm}=spec;",false);
  add('computed-dynamic', "const spec={operate:native,algorithm:'sha512'};const {[which]:chosen,algorithm}=spec;",false);
  add('getter', "const {operate:chosen,algorithm}={get operate(){return native},algorithm:'sha512'};",false);
  add('spread', "const {operate:chosen,algorithm}={operate:native,algorithm:'sha512',...opaque};",false);
  add('default-binding', "const {operate:chosen=foreign,algorithm}={operate:native,algorithm:'sha512'};",false);
  add('rest-binding', "const {operate:chosen,algorithm,...other}={operate:native,algorithm:'sha512'};",false);
  add('later-const', "const {operate:chosen,algorithm}=spec;const spec={operate:native,algorithm:'sha512'};",false);
  add('duplicate-key', "const {operate:chosen,algorithm}={operate:native,operate:foreign,algorithm:'sha512'};",false);
  add('rebound-const-record', "let spec={operate:native,algorithm:'sha512'};spec=opaque;const {operate:chosen,algorithm}=spec;",false);
  add('unused-fn-neighbor', "const fallback=()=>false;const {operate:chosen,algorithm}={operate:native,algorithm:'sha512',fallback};",true);
  add('selected-fn-neighbor', "const fallback=()=>false;const {operate:chosen,algorithm,fallback:other}={operate:native,algorithm:'sha512',fallback};other();",false);
 }
}
const rows=[];
function span(s,marker,target){const start=s.indexOf(marker)+marker.length;return [Array.from(s.slice(0,start)).length,Array.from(s.slice(0,start)+target).length];}
function obs(report,c){
 const source=c.files[c.entry],f=report.files.find(x=>x.path===c.entry),a=span(source,'/*site*/',c.call),b=span(source,'/*control*/','fresh(7)');
 const exact=(at,truth)=>f?.facts.filter(x=>x.start===at[0]&&x.end===at[1]&&Object.keys(truth).every(k=>truth[k]===x[k])).length??0;
 return {exact:exact(a,c.expect),control:exact(b,control),overlap:f?.facts.filter(x=>x.start<a[1]&&x.end>a[0]).map(x=>[x.provider,x.family,x.operation,x.role,x.origin])??[],status:f?.status??'absent',reasons:f?.reasons??[]};
}
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 try{
  const inputs=Object.entries(c.files).map(([path,source],i)=>({id:'sample-'+i,path,source,group:'sample'}));
  const project=obs(await collectRecoveryFacts(inputs,{mode:'project'}),c),isolated=obs(await collectRecoveryFacts(inputs.filter(x=>x.path===c.entry),{mode:'isolated'}),c);
  const ok=[project,isolated].every(x=>x.control===1&&(c.want?x.exact===1:x.overlap.length===0));
  rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha(c.files),expected:{target:c.want,control:true},observed:{project,isolated}});
 }catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha(c.files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-record-destructure',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
