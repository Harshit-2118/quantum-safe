// Post-first-seal independent adverse source-only controls. No fixture execution.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(join(root,'src/lib/recovery-javascript.mjs')));const sel=new Set(process.argv.slice(3));
const header="import {subtle as engine,hash as independent} from 'node:crypto';independent('sha384',bytes);";
const t="local.digest('SHA-256',bytes)",prologue="const acquire=async()=>engine;const local=await acquire();";
const cases=[
 ['async-closed',prologue+`/*site*/${t};`,t,true],
 ['async-then-own-write',"engine.then=foreign;"+prologue+`/*site*/${t};`,t,false],
 ['async-then-define-property',"Object.defineProperty(engine,'then',{value:foreign});"+prologue+`/*site*/${t};`,t,false],
 ['async-then-inherited-write',"Object.prototype.then=foreign;"+prologue+`/*site*/${t};`,t,false],
 ['async-then-inherited-define',"Object.defineProperty(Object.prototype,'then',{value:foreign});"+prologue+`/*site*/${t};`,t,false],
 ['async-then-proto-alias',"const proto=Object.getPrototypeOf(engine);proto.then=foreign;"+prologue+`/*site*/${t};`,t,false],
 ['async-then-await-escape',"opaque(engine);"+prologue+`/*site*/${t};`,t,false],
 ['inline-callback-closed',"function once(f){return f(engine)}once(local=>{/*site*/"+t+";});",t,true],
 ['inline-callback-escape',"function once(f){return f(engine)}once(local=>{opaque(local);/*site*/"+t+";});",t,false],
 ['inline-callback-direct-rewrite',"function once(f){return f(engine)}once(local=>{local.digest=foreign;/*site*/"+t+";});",t,false],
 ['inline-callback-alias-rewrite',"function once(f){return f(engine)}once(local=>{const alias=local;alias.digest=foreign;/*site*/"+t+";});",t,false],
 ['inline-callback-reflect-write',"function once(f){return f(engine)}once(local=>{Reflect.set(local,'digest',foreign);/*site*/"+t+";});",t,false],
 ['table-factory-picked-mutation',"function make(){return {item:engine}}const box=make();const local=box.item;local.digest=foreign;/*site*/box.item.digest('SHA-256',bytes);","box.item.digest('SHA-256',bytes)",false],
];
const rows=[];for(const [id,s,target,want]of cases){if(sel.size&&!sel.has(id))continue;const src=header+s,r=scan(src,'javascript'),i=src.indexOf('/*site*/')+8,a=[...src.slice(0,i)].length,b=a+[...target].length;if(src.slice(i,i+target.length)!==target)throw Error('bad target');
 const facts=r.facts.filter(f=>f.start<a+target.length&&f.end>a);const found=facts.filter(f=>f.start===a&&f.end===b&&f.provider==='webcrypto'&&f.family==='SHA-256'&&f.role==='digest'&&f.evidenceTier==='source-only');const sent=r.facts.filter(f=>f.provider==='node:crypto'&&f.role==='digest'&&f.family==='SHA-384').length;
 rows.push({id,state:sent===1&&(want?found.length===1:facts.length===0)?'pass':'fail',want,actual:found.length,claims:facts.map(f=>[f.provider,f.family,f.role,f.origin]),sentinel:sent,fixtureSha256:createHash('sha256').update(src).digest('hex')});}
if(sel.size&&rows.length!==sel.size)throw Error('unknown id');console.log(JSON.stringify({suite:'phase10-async-provider-skeptic',count:rows.length,pass:rows.filter(r=>r.state==='pass').length,rows}));process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
