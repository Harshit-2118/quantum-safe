import assert from 'node:assert/strict';
import { analyzeJavaScriptTls, type JavaScriptTlsObservation, type JavaScriptTlsFileAccounting } from '../src/lib/javascript-tls';
import { TlsProjectGraph } from '../src/lib/tls-project-graph';

const importTls="import {connect} from 'node:tls';\n";
const cjs="const t=require('node:tls'); ";
const def="exports.send=(x)=>t.connect({rejectUnauthorized:x});";
const esm=importTls+"export const send=(x:boolean)=>connect({rejectUnauthorized:x});";
const use="const {send}=require('./lib.cjs'); send(false);";
type Files=Record<string,string>;
type Finding=[value:string,provider:string,caller?:string];
type Case=[id:number,title:string,files:Files,expected:Finding[], project?:false, blocked?:true];
const mod=(body:string,caller=use):Files=>({'lib.cjs':cjs+body,'app.cjs':caller});
const yes:Finding[]=[['disabled','lib.cjs','app.cjs']];
const all:Case[]=[
 [1,'synthetic module.exports object and namespace use',mod("module.exports={send:(x)=>t.connect({rejectUnauthorized:x})};","const h=require('./lib.cjs'); h.send(false);"),yes],
 [2,'synthetic exports member and require destructuring',mod(def),yes],
 [3,'direct function module.exports and default require',mod("module.exports=(x)=>t.connect({rejectUnauthorized:x});","const send=require('./lib.cjs'); send(false);"),yes],
 [4,'static brackets on exports member and require receiver',mod("exports['send']=(x)=>t.connect({rejectUnauthorized:x});","const send=require('./lib.cjs')['send']; send(false);"),yes],
 [5,'static brackets on module exports object',mod("module['exports']={send:(x)=>t.connect({rejectUnauthorized:x})};"),yes],
 [6,'duplicate member assignments have no runtime authority',mod(def+" exports.send=other;"),[],undefined,true],
 [7,'module.exports wholesale replacement is opaque',mod(def+" module.exports={send:other};"),[],undefined,true],
 [8,'dynamic bracket write to module can replace exports',mod(def+" module[key]={send:other};"),[],undefined,true],
 [9,'aliased dynamic module bracket write is also opaque',mod(def+" const indirect=module; indirect[key]={send:other};"),[],undefined,true],
 [10,'nested brace and array capture of real exports poisons authority',mod(def+" const box={inner:[exports]}; opaque(box);"),[],undefined,true],
 [11,'export object used as an unknown receiver is opaque',mod(def+" exports.unknownMethod();"),[],undefined,true],
 [12,'direct opaque export argument invalidates the table',mod(def+" opaque(exports);"),[],undefined,true],
 [13,'Object.defineProperty against real exported object is not a plain assignment',mod(def+" Object.defineProperty(module.exports,'send',{get:other});"),[],undefined,true],
 [14,'conditional initialized export is not unconditional evidence',mod("if(flag) exports.send=(x)=>t.connect({rejectUnauthorized:x});"),[],undefined,true],
 [15,'export reached through a function is not top-level export proof',mod("function setup(){exports.send=(x)=>t.connect({rejectUnauthorized:x});} setup();"),[],undefined,true],
 [16,'module lexical shadow does not export provider wrapper',mod("const module={exports:{}}; module.exports={send:(x)=>t.connect({rejectUnauthorized:x})};"),[],undefined,true],
 [17,'exports lexical shadow does not export provider wrapper',mod("const exports={}; exports.send=(x)=>t.connect({rejectUnauthorized:x});"),[],undefined,true],
 [18,'require parameter cannot resolve a local project',mod(def,"function run(require){const {send}=require('./lib.cjs'); send(false);} run(fake);"),[]],
 [19,'module declared later still shadows earlier syntax',mod("module.exports={send:(x)=>t.connect({rejectUnauthorized:x})}; const module={exports:{}};"),[],undefined,true],
 [20,'bare provider lookalike local lexical function is not Node',{'app.ts':"function connect(x:object){return x}; connect({rejectUnauthorized:false});"},[]],
 [21,'hoisted plain function is a valid immutable later declaration',{'app.ts':importTls+"open(false); function open(x:boolean){connect({rejectUnauthorized:x});}"},[['disabled','app.ts','app.ts']]],
 [22,'bound imported function is outside documented receiver semantics',{'lib.ts':esm,'app.ts':"import {send} from './lib'; const local=send.bind({}); local(false);"},[]],
 [23,'native direct argument with an inline default factory in single-file mode',{'app.ts':importTls+"const options=(x:boolean)=>({rejectUnauthorized:x}); connect(options(false));"},[['disabled','app.ts']],false],
 [24,'HTTPS contextual record honors overlapping static spread in single-file mode',{'app.ts':"import {request} from 'node:https'; const options=(x:boolean)=>({rejectUnauthorized:x}); request({...options(false),rejectUnauthorized:true});"},[['enabled','app.ts']],false],
 [25,'static export alias via local const is recognized without selecting adjacent functions',mod("const a=x=>t.connect({rejectUnauthorized:x}); const m=a; exports.send=m;"),yes],
 [26,'reassigning a visible export alias is not resolved as immutable',mod("let a=x=>t.connect({rejectUnauthorized:x}); exports.send=a; a=other;"),[],undefined,true],
 [27,'mutating CJS namespace via consumer alias blocks imported callback',mod(def,"const n=require('./lib.cjs'); const m=n; m.send=other; n.send(false);"),[],undefined,true],
 [28,'namespace passed as an opaque aggregate does not preserve provider authority',mod(def,"const n=require('./lib.cjs'); opaque([n]); n.send(false);"),[],undefined,true],
 [29,'CJS export getter cannot be invoked or reinterpreted as factory',mod("module.exports={get send(){return x=>t.connect({rejectUnauthorized:x});}};"),[],undefined,true],
 [30,'cyclic CommonJS requires block local caller inference',{'lib.cjs':cjs+"require('./entry.cjs'); "+def,'entry.cjs':use},[],undefined,true],
 [31,'explicit conflicting reexports remain ambiguous',{'lib.ts':esm,'lib2.ts':esm,'barrel.ts':"export {send} from './lib'; export {send} from './lib2';",'app.ts':"import {send} from './barrel'; send(false);"},[],undefined,true],
 [32,'exact JS specifier selects JS over TypeScript-emitted fallback',{'lib.ts':esm,'lib.js':"export function send(x){return x;}",'app.ts':"import {send} from './lib.js'; send(false);"},[]],
 [33,'computed dynamic imported member cannot be proven',{'lib.ts':esm,'app.ts':"import * as lib from './lib'; lib[which](false);"},[]],
 [34,'same-name native provider mutator disconnected from caller does not erase claim',{'lib.ts':esm,'app.ts':"import {send} from './lib'; send(false);",'noise.ts':"import * as t from 'node:tls'; t.connect=other;"},[['disabled','lib.ts','app.ts']]],
 [35,'export ambiguity keeps valid direct evidence in an unrelated file',{'lib.cjs':cjs+def+" module[key]={send:other};",'app.cjs':use,'good.ts':importTls+"connect({rejectUnauthorized:true});"},[['enabled','good.ts']],undefined,true],
];
const trust=(row:JavaScriptTlsObservation)=>row.settings.find(x=>x.name==='trust-chain')?.value;
for(const [n,title,files,expected,project,blocked] of all){
 const input=Object.entries(files).map(([path,source])=>({path,source}));
 const scan=(f:typeof input)=>analyzeJavaScriptTls(f,project===false?{}:{project:new TlsProjectGraph(f.map(x=>x.path))});
 const output=scan(input);
 const id='TLS-NR'+String(n).padStart(2,'0');
 assert.deepEqual(output,scan([...input].reverse()),id+' deterministic on file order');
 const definite=output.observations.flatMap(o=>{
   const value=trust(o);
   if(value!=='disabled'&&value!=='enabled')return [];
   return [[value,o.file,o.invocation?(o.callerFile??o.file):undefined]];
 });
 const key=(x:readonly (string|undefined)[])=>JSON.stringify([x[0],x[1],x[2]??null]);
 assert.deepEqual(definite.map(key).sort(),expected.map(key).sort(),id+' exact definite trust authority');
 if(blocked)assert.equal(output.limited,true,id+' incomplete marker');
 console.log(id+' '+title);
}
const envelope:JavaScriptTlsFileAccounting[]=[];
const mixed=[{path:'bad.ts',source:'export function x( {'},
  {path:'good.ts',source:importTls+'connect({rejectUnauthorized:false});'}];
const mixedOptions={project:new TlsProjectGraph(mixed.map(x=>x.path))};
const reported=analyzeJavaScriptTls(mixed,{...mixedOptions,onFile:x=>envelope.push(x)});
assert.deepEqual(reported,analyzeJavaScriptTls(mixed,{project:new TlsProjectGraph(mixed.map(x=>x.path))}));
assert.deepEqual(envelope,[{path:'bad.ts',parsed:false,analyzed:false,mode:'unavailable',failed:true},
  {path:'good.ts',parsed:true,analyzed:true,mode:'project'}]);
assert.equal(reported.limited,true);
console.log('TLS-NR36 parser outcome and emitted project evidence remain separate');

const large=[{path:'good.ts',source:importTls+'connect({rejectUnauthorized:true});'},
  ...Array.from({length:4},(_,i)=>({path:'neutral-'+i+'.ts',source:'void 0;'.repeat(2300)}))];
const recovery:JavaScriptTlsFileAccounting[]=[];
const directOnly=analyzeJavaScriptTls(large,{project:new TlsProjectGraph(large.map(x=>x.path)),onFile:x=>recovery.push(x)});
assert.ok(directOnly.projectReasons?.includes('graph-budget'));
assert.ok(directOnly.observations.some(o=>o.file==='good.ts'&&trust(o)==='enabled'&&!o.invocation));
assert.equal(recovery.length,large.length);
assert.ok(recovery.every(x=>x.parsed&&x.analyzed&&x.mode==='single-file'));
console.log('TLS-NR37 project AST budget recovers unrelated direct source with truthful accounting');

console.log('37 distinct Node TLS authority and accounting groups passed');
