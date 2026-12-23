import assert from 'node:assert/strict';
import { analyzeJavaScriptTls, type JavaScriptTlsObservation } from '../src/lib/javascript-tls';
import { TlsProjectGraph } from '../src/lib/tls-project-graph';

type Inputs=Record<string,string>;
type Check={ trust:string; provider?:string; caller?:string; line?:number; column?:number; consumer?:string; field?:string };
type Case=[id:string,title:string,files:Inputs,expected:Check[],partial?:string];
const https="import {request} from 'node:https';\n";
const tls="import {connect} from 'node:tls';\n";
const hp=https+"export function send(ok:boolean){return request({rejectUnauthorized:ok});}";
const tp=tls+"export function go(ok:boolean){return connect({rejectUnauthorized:ok});}";
const app=(text:string,lib=hp):Inputs=>({'lib.ts':lib,'app.ts':text});
const via=(trust:string,caller='app.ts',provider='lib.ts'):Check=>({trust,caller,provider});
const direct=(trust:string,provider='app.ts'):Check=>({trust,provider});
const fixtures:Case[]=[
 ['TLS-JP01','named import and opposite contexts',app("import {send} from './lib'; send(false); send(true);"),[via('disabled'),via('enabled')]],
 ['TLS-JP02','default export and default import',app("import start from './lib'; start(false);",https+"export default function send(ok:boolean){return request({rejectUnauthorized:ok});}"),[via('disabled')]],
 ['TLS-JP03','anonymous default exported function',app("import start from './lib'; start(true);",https+"export default function(ok:boolean){return request({rejectUnauthorized:ok});}"),[via('enabled')]],
 ['TLS-JP04','local named export aliases preserve caller origin',app("import {transmit as start} from './lib'; start(false);",https+"const send=(ok:boolean)=>request({rejectUnauthorized:ok}); export {send as transmit};"),[via('disabled')]],
 ['TLS-JP05','namespace binding and immutable alias',app("import * as lib from './lib'; const x=lib; x.send(true);"),[via('enabled')]],
 ['TLS-JP06','explicit barrel re-export is followed',{'lib.ts':hp,'barrel.ts':"export {send as start} from './lib';",'app.ts':"import {start} from './barrel'; start(false);"},[via('disabled')]],
 ['TLS-JP07','explicit default re-export is followed',{'lib.ts':https+"export default (x:boolean)=>request({rejectUnauthorized:x});",'barrel.ts':"export {default as start} from './lib';",'app.ts':"import {start} from './barrel'; start(true);"},[via('enabled')]],
 ['TLS-JP08','wildcard barrel is unsupported',{'lib.ts':hp,'barrel.ts':"export * from './lib';",'app.ts':"import {send} from './barrel'; send(false);"},[],'local-unsupported'],
 ['TLS-JP09','static CommonJS namespace member',{'lib.cjs':"const h=require('node:https'); module.exports={send:(x)=>h.request({rejectUnauthorized:x})};",'app.cjs':"const m=require('./lib.cjs'); m.send(false);"},[via('disabled','app.cjs','lib.cjs')]],
 ['TLS-JP10','CommonJS named assignment with require destructuring',{'lib.cjs':"const h=require('https'); const start=x=>h.request({rejectUnauthorized:x}); exports.send=start;",'app.cjs':"const {send:start}=require('./lib.cjs'); start(true);"},[via('enabled','app.cjs','lib.cjs')]],
 ['TLS-JP11','CommonJS module.exports direct function',{'lib.cjs':"const t=require('node:tls'); module.exports=x=>t.connect({rejectUnauthorized:x});",'app.cjs':"const start=require('./lib.cjs'); start(false);"},[via('disabled','app.cjs','lib.cjs')]],
 ['TLS-JP12','CommonJS computed constant member import',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x});",'app.cjs':"const start=require('./lib.cjs')['start']; start(false);"},[via('disabled','app.cjs','lib.cjs')]],
 ['TLS-JP13','multiple export assignments fail closed',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x}); exports.start=local;",'app.cjs':"const {start}=require('./lib.cjs'); start(false);"},[],'local-unsupported'],
 ['TLS-JP14','shadowed require does not confer project provenance',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x});",'app.js':"function outer(require){const {start}=require('./lib.cjs'); start(false);} outer(fake);"},[]],
 ['TLS-JP15','unambiguous directory index',{'pkg/index.ts':hp,'app.ts':"import {send} from './pkg'; send(false);"},[via('disabled','app.ts','pkg/index.ts')]],
 ['TLS-JP16','extension versus index competition',{'pkg.ts':hp,'pkg/index.ts':hp,'app.ts':"import {send} from './pkg'; send(false);"},[],'local-ambiguous'],
 ['TLS-JP17','emitted .js can resolve exact unambiguous .ts development source',app("import {send} from './lib.js'; send(false);"),[via('disabled')]],
 ['TLS-JP18','exact .js takes precedence over .ts fallback',{'lib.js':"export function send(ok){return ok;}",'lib.ts':hp,'app.ts':"import {send} from './lib.js'; send(false);"},[]],
 ['TLS-JP19','type-only local import stays excluded',app("import type {send} from './lib'; send(false);"),[]],
 ['TLS-JP20','JSDoc local import stays excluded',{'lib.ts':hp,'app.js':"/** @import {send} from './lib' */\nsend(false);"},[]],
 ['TLS-JP21','absent project module does not hide unrelated direct TLS',{'app.ts':"import {send} from './absent'; send(false);\n"+tls+"connect({rejectUnauthorized:true});"},[direct('enabled')],'local-missing'],
 ['TLS-JP22','absent export does not use similarly named local helper',app("import {sendMissing} from './lib'; sendMissing(false);"),[],'local-missing'],
 ['TLS-JP23','dynamic import remains opaque',app("import('./lib').then(m=>m.send(false));"),[],'local-unsupported'],
 ['TLS-JP24','module-level writes to imported namespace invalidate attribution',app("import * as m from './lib'; m.send=fake; m.send(false);"),[],'local-unsupported'],
 ['TLS-JP25','re-export cycle stays partial',{'lib.ts':"export {send} from './other';",'other.ts':"export {send} from './lib';",'app.ts':"import {send} from './lib'; send(false);"},[],'cycle'],
 ['TLS-JP26','provider file contains lookalike local library',{'local.ts':"export const request=(x:unknown)=>x;",'lib.ts':"import {request} from './local'; export function send(x:boolean){return request({rejectUnauthorized:x});}",'app.ts':"import {send} from './lib'; send(false);"},[]],
 ['TLS-JP27','same basenames and caller lines retain distinct source identity',{'lib.ts':hp,'a/client.ts':"import {send} from '../lib'; send(false);",'b/client.ts':"import {send} from '../lib'; send(true);"},[via('disabled','a/client.ts'),via('enabled','b/client.ts')]],
 ['TLS-JP28','cross-file helper forwarding reaches original consumer',{'lib.ts':tp,'middle.ts':"import {go} from './lib'; export function run(ok:boolean){return go(ok);}",'app.ts':"import {run} from './middle'; run(false);"},[{...via('disabled'),consumer:'node.tls.connect'}]],
 ['TLS-JP29','inline local imported options factory refines direct TLS row',app("import {options} from './lib';\n"+tls+"connect(options(false));","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[{...direct('disabled'),consumer:'node.tls.connect'}]],
 ['TLS-JP30','inline local imported options factory refines HTTPS row',app("import {options} from './lib';\n"+https+"request(options(false));","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[{...direct('disabled'),consumer:'node.https.request'}]],
 ['TLS-JP31','single immutably stored imported factory result',app("import {options} from './lib';\n"+tls+"const opts=options(false); const alias=opts; connect(alias);","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[direct('disabled')]],
 ['TLS-JP32','stored options with outside mutation do not refine',app("import {options} from './lib';\n"+tls+"const opts=options(false); opts.rejectUnauthorized=true; connect(opts);","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[direct('unknown')]],
 ['TLS-JP33','stored options with opaque escape do not refine',app("import {options} from './lib';\n"+https+"const opts=options(false); change(opts); request(opts);","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[direct('unknown')]],
 ['TLS-JP34','fresh factory spread honors late per-request override',app("import {options} from './lib';\n"+https+"request({...options(false),rejectUnauthorized:true});","export const options=(x:boolean)=>({rejectUnauthorized:x});"),[direct('enabled')]],
 ['TLS-JP35','getter or Proxy options do not infer chain policy',app("import {options} from './lib';\n"+https+"request(options(false));","export const options=(x:boolean)=>new Proxy({rejectUnauthorized:x},{});"),[direct('unknown')]],
 ['TLS-JP36','unknown hostname callback is not considered validated',app("import {send} from './lib'; send(false);",https+"export function send(x:boolean){return request({rejectUnauthorized:x,checkServerIdentity:()=>null});}"),[{...via('custom'),field:'hostname-check'}]],
 ['TLS-JP37','CRLF and astral caller mark precise UTF-16 identity',app("import {send} from './lib';\r\nconst x='😀'; send(false);"),[{...via('disabled'),line:2,column:15}]],
 ['TLS-JP38','parsed bad target does not erase good sibling file',{'lib.ts':"export function send( {",'app.ts':"import {send} from './lib'; send(false);",'good.ts':tls+"connect({rejectUnauthorized:true});"},[direct('enabled','good.ts')],'parse-failure'],
 ['TLS-JP39','late imported module provider mismatch does not attribute unrelated methods',app("import {send} from './lib'; const bound=send.bind({}); bound(false);"),[]],
 ['TLS-JP40','private canary occurs only in raw internal provider/caller paths',{'CANARY_NP17.ts':"import {send} from './lib'; send('CANARY_NP17');",'lib.ts':https+"export const send=(x:string)=>request({ca:x,servername:x});"},[{...via('custom','CANARY_NP17.ts'),field:'ca-source'}]],
 ['TLS-JP41','an unsafe path stays opaque while direct source remains readable',{'app.ts':"import {send} from '../private'; send(false);\n"+tls+"connect({rejectUnauthorized:true});"},[direct('enabled')],'local-unsupported'],
 ['TLS-JP42','overlapping known native Agent settings take precedence across helper path',app("import {send} from './lib'; send(true);",https+"import {Agent} from 'node:https';\nconst agent=new Agent({rejectUnauthorized:false}); export function send(x:boolean){return request({agent,rejectUnauthorized:x});}"),[via('disabled')]],
 ['TLS-JP45','CommonJS mutable export alias is not treated as immutable',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x}); const a=exports; a.start=other;",'app.cjs':"const {start}=require('./lib.cjs'); start(false);"},[],'local-unsupported'],
 ['TLS-JP46','opaque escape of whole CommonJS exports invalidates known members',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x}); opaque(exports);",'app.cjs':"const {start}=require('./lib.cjs'); start(false);"},[],'local-unsupported'],
 ['TLS-JP47','mixed canonical aliases are rejected as ambiguous rather than merged',{'lib.ts':hp,'./lib.ts':hp,'app.ts':"import {send} from './lib'; send(false);"},[],'local-ambiguous'],
 ['TLS-JP48','relative path bases with equal member names do not share resolution',{'other/lib.ts':tp,'lib.ts':hp,'other/app.ts':"import {go} from './lib'; go(true);",'app.ts':"import {send} from './lib'; send(false);"},[via('disabled'),{...via('enabled','other/app.ts','other/lib.ts'),consumer:'node.tls.connect'}]],
 ['TLS-JP49','opaque container holding local CommonJS wrapper namespace blocks imported claims',{'lib.cjs':"const t=require('node:tls'); exports.start=x=>t.connect({rejectUnauthorized:x});",'app.cjs':"const m=require('./lib.cjs'); opaque([m]); m.start(false);"},[],'local-unsupported'],
 ['TLS-JP50','disconnected native mutation does not mask an unrelated caller and provider',{'lib.ts':hp,'app.ts':"import {send} from './lib'; send(false);",'noise.ts':"import * as h from 'node:https'; h.request=other;"},[via('disabled')]],
 ['TLS-JP51','import-connected native mutation suppresses affected provider claims',{'lib.ts':"import './noise';\n"+hp,'app.ts':"import {send} from './lib'; send(false);",'noise.ts':"import * as h from 'node:https'; h.request=other;"},[]],
];

const receive=(files:Inputs)=>{
 const parsed=Object.entries(files).map(([path,source])=>({path,source}));
 return analyzeJavaScriptTls(parsed,{project:new TlsProjectGraph(parsed.map(f=>f.path))});
};
const state=(row:JavaScriptTlsObservation,name:string)=>row.settings.find(x=>x.name===name)?.value;
for(const [id,title,files,expected,reason] of fixtures) {
 const hit=receive(files), back=receive(Object.fromEntries(Object.entries(files).reverse()));
 assert.deepEqual(hit,back,id+' deterministic project order');
 if(reason){assert.equal(hit.limited,true,id+' partial');assert.ok(hit.projectReasons?.some(x=>x===reason),id+' scoped reason '+reason);}
 else assert.equal(hit.limited,false,id+' complete');
 const invoked=hit.observations.filter(x=>x.callerFile);
 assert.equal(invoked.length,expected.filter(x=>x.caller).length,id+' cross-file cardinality');
 for(const e of expected){
  const row=hit.observations.find(x=>x.callerFile===e.caller&&x.file===e.provider&&
    (e.consumer===undefined||e.consumer===x.consumer)&&(e.line===undefined||e.line===x.invocation?.line)&&
    (e.column===undefined||e.column===x.invocation?.column)&&state(x,e.field??'trust-chain')===e.trust);
  assert.ok(row,id+' expected setting '+e.trust);
 }
 if(id==='TLS-JP40')for(const row of hit.observations){
  const {file:_,callerFile:__,...closed}=row;
  assert.ok(!JSON.stringify(closed).includes('CANARY_NP17'),id+' no raw value');
 }
 console.log(id+' '+title);
}
const first=app("import {send} from './lib'; send(false);");
const second=app("import {send} from './lib'; send(false);",https+"export const send=()=>request({rejectUnauthorized:true});");
const prior=receive(first);
assert.ok(receive(second).observations.some(x=>x.callerFile==='app.ts'&&state(x,'trust-chain')==='enabled'));
assert.deepEqual(receive(first),prior);
console.log('TLS-JP43 successive same-path projects do not reuse summaries');
const off=analyzeJavaScriptTls(Object.entries(first).map(([path,source])=>({path,source})));
assert.ok(off.observations.every(x=>!x.callerFile));
console.log('TLS-JP44 project flow remains opt-in');
console.log('51 Node project TLS behavior cases passed');
for(const name of ['module','exports']){
 const r=receive({'lib.cjs':"const "+name+"={};const h=require('node:https');"+(name==='module'?'module.exports':'exports.send')+"=x=>h.request({rejectUnauthorized:x});",'app.cjs':"const m=require('./lib.cjs');"+(name==='module'?'m':'m.send')+"(false);"});
 assert(!r.observations.some(o=>o.callerFile),name+' shadow must not export a wrapper');
}
