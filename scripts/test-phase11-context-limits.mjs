// Boundaries for re-entrant computed keys and the ordered CJS capture lane.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {scanRecoveryJavaScript}=await import(pathToFileURL(join(root,'src/lib/recovery-javascript.mjs')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const es="import {hash as native,randomBytes as fresh} from 'node:crypto';/*control*/fresh(7);";
const call="chosen('sha512',payload)";
const rec=(key)=>"const opts={operate:native,algorithm:'sha512'};const {["+key+"]:chosen}=opts;/*target*/"+call+";";
const directAliases=n=>["const k0='operate';",...Array.from({length:n-1},(_,i)=>"const k"+(i+1)+"=k"+i+";")].join('');
const earlierRecords=n=>["const {field:k0}={field:'operate'};",...Array.from({length:n-1},(_,i)=>"const {[k"+i+"]:k"+(i+1)+"}={operate:'operate'};")].join('');
const cs="const {randomBytes:fresh}=require('node:crypto');/*control*/fresh(7);";
const dep="const {hash:native}=require('node:crypto');module.exports={pick:native};";
const load="const {pick:chosen}=require('./bridge.cjs');";
const cases=[
 {id:'fixed-literal-chain',source:es+directAliases(3)+rec('k2'),path:'main.js',want:true,cap:false},
 {id:'long-literal-chain',source:es+directAliases(64)+rec('k63'),path:'main.js',want:false,cap:true},
 {id:'many-computed-binding-chain',source:es+earlierRecords(128)+rec('k127'),path:'main.js',want:false,cap:false},
 {id:'host-before-capture-main-absent-map',source:"const payload=globalThis.raw;"+load+cs+"/*target*/"+call+";",path:'main.cjs',modules:[['bridge.cjs',dep]],want:false,cap:false},
 {id:'host-after-capture-main-absent-map',source:load+cs+"const payload=globalThis.raw;/*target*/"+call+";",path:'main.cjs',modules:[['bridge.cjs',dep]],want:true,cap:false},
 {id:'host-capture-hoisted-import',source:load+cs+"import {hash as otherHash} from 'node:crypto';const payload=globalThis.raw;/*target*/"+call+";",path:'main.cjs',modules:[['bridge.cjs',dep]],want:false,cap:false},
 {id:'host-capture-loader-property',source:load+cs+"const payload=globalThis.require;/*target*/"+call+";",path:'main.cjs',modules:[['bridge.cjs',dep]],want:false,cap:false},
];
const rows=[];
for(const c of cases){
 if(selection.size&&!selection.has(c.id))continue;
 try{
 const options={modulePath:c.path,...(c.modules?{moduleSources:new Map(c.modules)}:{})};
 const r=scanRecoveryJavaScript(c.source,'javascript',options),a=c.source.indexOf('/*target*/')+10,b=a+call.length,controlAt=c.source.indexOf('/*control*/')+11;
 const target=r.facts.filter(f=>f.start===a&&f.end===b&&f.family==='SHA-512'&&f.operation==='digest'&&f.role==='digest'&&f.origin==='call'&&f.provider==='node:crypto'&&f.evidenceTier==='source-only').length;
 const overlaps=r.facts.filter(f=>f.start<b&&f.end>a).length,control=r.facts.filter(f=>f.start===controlAt&&f.family==='CSPRNG'&&f.role==='generation').length;
 const actual={target,overlaps,control,status:r.status,reasons:r.reasons},ok=control===1&&(c.want?target===1:overlaps===0)&&(!c.cap||r.status==='partial'&&r.reasons.includes('selector-analysis-cap'));
 rows.push({id:c.id,state:ok?'pass':'fail',fixtureSha256:sha([c.source,c.modules]),expected:{target:c.want,cap:c.cap,control:1},observed:actual});
 }catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:sha([c.source,c.modules]),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase11-context-limits',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,tests:rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
