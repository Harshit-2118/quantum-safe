import assert from 'node:assert/strict';
import { analyzeJavaScriptTls } from '../src/lib/javascript-tls';
import { TlsProjectGraph } from '../src/lib/tls-project-graph';

const pre="const tls=require('node:tls'); ";
const exported="exports.open=(ok)=>tls.connect({rejectUnauthorized:ok});";
const named="const {open}=require('./lib.cjs'); open(false);";
const go=(provider:string,caller=named):Record<string,string>=>({'lib.cjs':pre+provider,'caller.cjs':caller});
const use='disabled|lib.cjs|caller.cjs';
type Gate=[id:string,description:string,files:Record<string,string>,definite:string[],partial?:true];
const cases:Gate[]=[
 ['TLS-NG01','mixed dot and static bracket forms retain real CommonJS authority',go("module['exports']={open:(ok)=>tls.connect({rejectUnauthorized:ok})};","require('./lib.cjs')['open'](false);"),[use]],
 ['TLS-NG02','unknown intermediate module receiver can be exports',go(exported+" module[key].open=other;"),[],true],
 ['TLS-NG03','dynamic receiver preserved through two local aliases is not authoritative',go(exported+" const a=module[key]; const b=a; b.open=other;"),[],true],
 ['TLS-NG04','delete through an unknown intermediate receiver invalidates export',go(exported+" delete module[key].open;"),[],true],
 ['TLS-NG05','Object.assign through a possible exports receiver invalidates export',go(exported+" Object.assign(module[key],{open:other});"),[],true],
 ['TLS-NG06','known unrelated module property structure is not exports',go(exported+" module.internal.open=other;"),[use]],
 ['TLS-NG07','conditional dynamic receiver mutation is not assumed absent',go(exported+" if(flag) module[key].open=other;"),[],true],
 ['TLS-NG08','a computed intermediate receiver inside an escaped aggregate is opaque',go(exported+" const payload={nested:[module[key]]}; consume(payload);"),[],true],
 ['TLS-NG09','carrier named module alone does not bypass lexical declaration',go("function module(){} module.exports={open:(ok)=>tls.connect({rejectUnauthorized:ok})};"),[],true],
 ['TLS-NG10','class declaration named exports never becomes true receiver',go("class exports{} exports.open=(ok)=>tls.connect({rejectUnauthorized:ok});"),[],true],
 ['TLS-NG11','class lexical shadow in a separate block does not rename real exports',go(exported+" { class exports {} exports.open=other; }"),[use]],
 ['TLS-NG12','nested function parameter module cannot export to CommonJS',go("function install(module){module.exports={open:(ok)=>tls.connect({rejectUnauthorized:ok})};} install(fake);"),[],true],
 ['TLS-NG13','later function named require shadows earlier call before declaration',go(exported,"const {open}=require('./lib.cjs'); open(false); function require(x){return {open:fake};}"),[]],
 ['TLS-NG14','chained CommonJS writes stay opaque even with one local value',go("const f=ok=>tls.connect({rejectUnauthorized:ok}); exports.open=module.exports.open=f;"),[],true],
 ['TLS-NG15','imported require namespace written via delete cannot remain authoritative',go(exported,"const m=require('./lib.cjs'); delete m.open; m.open(false);"),[],true],
 ['TLS-NG16','mixed ES and CommonJS export writers do not get a compatible table',go("export const esm=1; "+exported),[],true],
 ['TLS-NG17','uncalled native declaration is never upgraded to a caller policy',
  go(exported,"const {open}=require('./lib.cjs'); const local=open;"),[]],
 ['TLS-NG18','wrapper and unrelated direct TLS survive a dynamically poisoned component',
  {...go(exported+" module[key].open=other;"),'x/m.js':"import {connect} from 'node:tls'; export function start(x){connect({rejectUnauthorized:x});}",'x/main.js':"import {start} from './m.js'; start(true);",'y/direct.ts':"import {connect} from 'node:tls'; connect({rejectUnauthorized:false});"},
  ['enabled|x/m.js|x/main.js','disabled|y/direct.ts|'],true],
 ['TLS-NG19','identical public helper names never merge virtual caller identities',
  {'a/lib.cjs':pre+exported,'a/main.cjs':named,'b/lib.cjs':pre+exported,'b/main.cjs':named.replace('false','true')},
  ['disabled|a/lib.cjs|a/main.cjs','enabled|b/lib.cjs|b/main.cjs']],
 ['TLS-NG20','unknown escaped bracket receiver fails closed with normal positive neighbor',
  {...go(exported+" Object.assign(module[key],{open:other});"),'lib-safe.cjs':pre+exported,'caller-safe.cjs':named.replace('./lib.cjs','./lib-safe.cjs')},
  ['disabled|lib-safe.cjs|caller-safe.cjs'],true],
];
for(const [id,title,source,expected,partial] of cases){
 const input=Object.entries(source).map(([path,source])=>({path,source}));
 const analyze=(files:typeof input)=>analyzeJavaScriptTls(files,{project:new TlsProjectGraph(files.map(x=>x.path))});
 const actual=analyze(input);
 assert.deepEqual(actual,analyze([...input].reverse()),id+' stable on reversed admission');
 assert.equal(actual.limited,Boolean(partial),id+' exact coverage');
 const definite=actual.observations.flatMap(row=>{
   const value=row.settings.find(x=>x.name==='trust-chain')?.value;
   if(value!=='enabled'&&value!=='disabled')return [];
   return [[value,row.file,row.invocation?(row.callerFile??row.file):''].join('|')];
 });
 assert.deepEqual(definite.sort(),[...expected].sort(),id+' exact policies and callers');
 console.log(id+' '+title);
}

const webLike=[{path:'input-1.js',source:"import {request} from 'node:https'; function send(ok){return request({rejectUnauthorized:ok});} send(false);"},
 {path:'input-2.js',source:"import {send} from './input-1.js'; send(true);"}];
const independent=analyzeJavaScriptTls(webLike);
assert.deepEqual(independent,analyzeJavaScriptTls([...webLike].reverse()));
assert.equal(independent.observations.filter(x=>x.invocation).length,1);
assert.equal(independent.observations.find(x=>x.invocation)?.file,'input-1.js');
assert.ok(independent.observations.every(x=>!x.callerFile && x.file==='input-1.js'));
console.log('TLS-NG21 separate upload-shaped inputs are independent; analyzer only, not actual POST');
console.log('21 ReleaseGate Node authority groups passed');
