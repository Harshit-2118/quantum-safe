// Phase 7, tracks 01-12: finite lexical/callable ownership matrix.
// Inert text only: neither a target module nor its dependencies are executed.
// Five facets per subject: direct, project transfer, foreign-owner negative,
// uncertainty, and independently rerun order/layout invariance.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
const args=Object.fromEntries(process.argv.slice(2).reduce((a,v,i,x)=>i%2?a:[...a,[v,x[i+1]]],[]));
const selected=args['--only']?new Set(args['--only'].split(',')):null;
const I="import {createHash as h} from 'node:crypto'; ";
const C="const c=require('node:crypto'); ";
const SITE="/*site*/";
const B="node:crypto.createHash", W="webcrypto.subtle.digest";
const defs=new Map();
function one(body,expect='positive',ext='ts',callee=B,boundary='',extra={}){
 const path='entry.'+ext;return {files:{[path]:body},path,expect,callee,boundary,...extra};
}
function project(files,path,expect='positive',boundary='',extra={}){
 return {files,path,expect,callee:B,boundary,...extra};
}
function add(track,index,subject,direct,uncertain){
 const id=track.toString().padStart(2,'0')+'-'+((index-1)*5+1).toString().padStart(2,'0');
 assert(!defs.has(id));defs.set(id,{subject,direct,uncertain});
}
const local=(body,expect='positive',boundary='',ext='ts')=>one(I+body,expect,ext,B,boundary);
const unsafe=(body,boundary,ext='ts')=>local(body,'absent',boundary,ext);
const mod=(entry,provider,ext='mjs',expect='positive',boundary='')=>project({['entry.'+ext]:entry.replaceAll('$EXT',ext),['provider.'+ext]:provider},'entry.'+ext,expect,boundary);
const req=(entry,provider,ext='cjs',expect='positive',boundary='')=>mod(entry,provider,ext,expect,boundary);
// 01: ESM declaration and export authority.
add(1,1,'named alias',local(SITE+"h('sha512');"),one("import {createHash as h} from provider; "+SITE+"h('sha512');",'unparsed','ts',B,'nonliteral import specifier must not produce a bound claim'));
add(1,2,'namespace access',one("import * as c from 'node:crypto'; "+SITE+"c.createHash('sha512');"),one("import * as c from 'node:crypto'; const m=opaque; "+SITE+"c[m]('sha512');",'absent','ts',B,'unknown member'));
add(1,3,'star conflict',project({'entry.mjs':"import {leaf} from './barrel.mjs';"+SITE+"leaf('sha512');",'barrel.mjs':"export * from './a.mjs';export * from './b.mjs';",'a.mjs':"export {createHash as leaf} from 'node:crypto';",'b.mjs':"export const leaf=x=>x;"},'entry.mjs','absent','conflicting star exports'),project({'entry.mjs':"import {leaf} from './barrel.mjs';"+SITE+"leaf('sha512');",'barrel.mjs':"export * from './absent.mjs';"},'entry.mjs','absent','unresolved star target'));
add(1,4,'explicit reexport',mod("import {renamed as run} from './provider.$EXT';"+SITE+"run('sha512');","export {createHash as renamed} from 'node:crypto';"),mod("import {renamed as run} from './provider.$EXT';"+SITE+"run('sha512');","export {leaf as renamed} from './absent.mjs';",'mjs','absent','missing reexport target'));
add(1,5,'default namespace',one("import c from 'node:crypto';"+SITE+"c.createHash('sha512');"),one("import c from 'node:crypto';opaque(c);"+SITE+"c.createHash('sha512');",'absent','ts',B,'namespace escapes'));
add(1,6,'literal computed key',one("import * as c from 'node:crypto';"+SITE+"c['createHash']('sha512');"),one("import * as c from 'node:crypto';"+SITE+"c[unknown()]('sha512');",'absent','ts',B,'nonliteral computed key'));
add(1,7,'type import',one("import type {createHash as h} from 'node:crypto';"+SITE+"h('sha512');",'absent','ts',B,'type-only import gives no runtime authority'),one("import type {createHash as t} from 'node:crypto';const h=opaque(t);"+SITE+"h('sha512');",'absent','ts',B,'type-only origin cannot resolve runtime value'));
add(1,8,'barrel rename',project({'entry.mjs':"import {third} from './barrel.mjs';"+SITE+"third('sha512');",'barrel.mjs':"export {second as third} from './leaf.mjs';",'leaf.mjs':"export {createHash as second} from 'node:crypto';"},'entry.mjs'),project({'entry.mjs':"import {third} from './barrel.mjs';"+SITE+"third('sha512');",'barrel.mjs':"export {second as third} from './leaf.mjs';",'leaf.mjs':"export const other=opaque;"},'entry.mjs','absent','barrel name missing'));
// 02: explicit CommonJS exports, not guessed package-mode .js.
add(2,1,'require member',one(C+SITE+"c.createHash('sha512');",'positive','cjs'),one("const c=require(specifier);"+SITE+"c.createHash('sha512');",'absent','cjs',B,'dynamic require'));
add(2,2,'exports alias',req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"exports.run=c.createHash;"),req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"const out=exports;out.run=c.createHash;",'cjs','absent','escaping exports alias'));
add(2,3,'module.exports literal',req("const {run}=require('./provider.$EXT');"+SITE+"run('sha512');",C+"module.exports={run:c.createHash};"),req("const {run}=require('./provider.$EXT');"+SITE+"run('sha512');",C+"module.exports={...opaque,run:c.createHash};",'cjs','absent','spread export not closed'));
add(2,4,'late replacement',req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"exports.run=c.createHash;module.exports={run:foreign};",'cjs','absent','late replacement invalidates initial export'),req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"module.exports={run:c.createHash};if(flag)module.exports=opaque;",'cjs','absent','conditional late replacement'));
add(2,5,'cyclic import',project({'entry.cjs':"const m=require('./provider.cjs');"+SITE+"m.run('sha512');",'provider.cjs':C+"const p=require('./entry.cjs');exports.run=c.createHash;"},'entry.cjs','absent','cycle has incomplete module initialization'),project({'entry.cjs':"const m=require('./provider.cjs');"+SITE+"m.run('sha512');",'provider.cjs':"const next=require('./missing.cjs');exports.run=next.run;"},'entry.cjs','absent','cycle dependency absent'));
add(2,6,'object getter',req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"module.exports={get run(){return c.createHash}};",'cjs','absent','getter is runtime evaluation, not closed own export'),req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"module.exports={get run(){return flag?c.createHash:opaque}};",'cjs','absent','getter returns conditional owner'));
add(2,7,'conditional export',req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"if(flag)exports.run=c.createHash;",'cjs','absent','conditional export not guaranteed'),req("const c=require('./provider.$EXT');"+SITE+"c.run('sha512');",C+"exports[opaque]=c.createHash;",'cjs','absent','computed export not closed'));
add(2,8,'shadowed require',one("const require=id=>({createHash:fake});const c=require('node:crypto');"+SITE+"c.createHash('sha512');",'absent','cjs',B,'local require is not builtin'),one("function f(require){const c=require('node:crypto');"+SITE+"c.createHash('sha512');}",'absent','cjs',B,'parameter-shadowed require'));
// 03: filename forms and resolution boundaries.
for(const [i,ext] of [[1,'cjs'],[2,'cts']])add(3,i,ext+' leaf',req("const m=require('./provider.$EXT');"+SITE+"m.run('sha512');",C+"module.exports.run=c.createHash;",ext),req("const m=require('./provider.$EXT');"+SITE+"m.run('sha512');",C+"module.exports.run=flag?c.createHash:opaque;",ext,'absent','conditional export value'));
for(const [i,ext] of [[3,'cjs'],[4,'cts']])add(3,i,ext+' index',project({['entry.'+ext]:"const m=require('./dir/index."+ext+"');"+SITE+"m.run('sha512');",['dir/index.'+ext]:C+"module.exports.run=c.createHash;"},'entry.'+ext),project({['entry.'+ext]:"const m=require('./dir');"+SITE+"m.run('sha512');",['dir/index.'+(ext==='cjs'?'cts':'cjs')]:C+"module.exports.run=c.createHash;"},'entry.'+ext,'absent','directory entry without admitted compatible explicit form'));
add(3,5,'adjacent mjs',project({'entry.mjs':"import {leaf} from './provider.mjs';"+SITE+"leaf('sha512');",'provider.mjs':"export {createHash as leaf} from 'node:crypto';",'unrelated.cjs':"exports.leaf=x=>x;"},'entry.mjs'),project({'entry.mjs':"import {leaf} from './provider';"+SITE+"leaf('sha512');",'provider.mjs':"export {createHash as leaf} from 'node:crypto';",'provider.cjs':"exports.leaf=x=>x;"},'entry.mjs','absent','ambiguous adjacent file forms'));
add(3,6,'explicit extension',mod("import {leaf} from './provider.$EXT';"+SITE+"leaf('sha512');","export {createHash as leaf} from 'node:crypto';",'ts'),project({'entry.ts':"import {leaf} from './provider.js';"+SITE+"leaf('sha512');",'provider.js':"export {createHash as leaf} from 'node:crypto';",'provider.ts':"export const leaf=x=>x;"},'entry.ts','absent','duplicate extension resolution is conservative'));
add(3,7,'mixed require import',project({'entry.cts':C+"import {createHash as h} from 'node:crypto';"+SITE+"h('sha512');"},'entry.cts'),project({'entry.mts':"const c=require('node:crypto');"+SITE+"c.createHash('sha512');"},'entry.mts','absent','require in explicit ESM unsupported'));
add(3,8,'duplicate stem',project({'entry.ts':"import {leaf} from './provider';"+SITE+"leaf('sha512');",'provider.ts':"export {createHash as leaf} from 'node:crypto';",'provider.js':"export const leaf=x=>x;"},'entry.ts','absent','ambiguous stem'),project({'entry.ts':"import {leaf} from './Provider';"+SITE+"leaf('sha512');",'provider.ts':"export {createHash as leaf} from 'node:crypto';"},'entry.ts','absent','case mismatch'));
// 04: fresh own destructuring and safe abstention at dynamic keys.
add(4,1,'computed literal',one("import c from 'node:crypto';const {['createHash']:run}=c;"+SITE+"run('sha512');"),one("import c from 'node:crypto';const {[choice]:run}=c;"+SITE+"run('sha512');",'absent','ts',B,'computed unknown'));
add(4,2,'rest spread',local("const {omit,...rest}={omit:1,run:h};"+SITE+"rest.run('sha512');"),unsafe("const {omit,...rest}={omit:1,run:h};opaque(rest);"+SITE+"rest.run('sha512');",'rest receiver escapes'));
add(4,3,'default fallback',unsafe("const {run=h}={};"+SITE+"run('sha512');",'missing own property can consult prototype; default not proven'),unsafe("const {run=h}=opaque;"+SITE+"run('sha512');",'unknown receiver and fallback selection'));
add(4,4,'nested binding',local("const {box:{run}}={box:{run:h}};"+SITE+"run('sha512');"),unsafe("const {box:{run}}={box:opaque};"+SITE+"run('sha512');",'nested owner unknown'));
add(4,5,'aliased key',one("import c from 'node:crypto';const key='createHash';const {[key]:run}=c;"+SITE+"run('sha512');"),one("import c from 'node:crypto';let key='createHash';key=opaque;const {[key]:run}=c;"+SITE+"run('sha512');",'absent','ts',B,'computed key is mutable'));
add(4,6,'index lookup',local("const fields=[7,h];"+SITE+"fields[1]('sha512');"),unsafe("const fields=[7,h];"+SITE+"fields[k]('sha512');",'dynamic array index'));
add(4,7,'parameter pattern',{...local("function f({run}){"+SITE+"run('sha512')}f({run:h});"),callerCount:1},unsafe("function f({run}){"+SITE+"run('sha512')}f(opaque);",'unknown argument pattern'));
add(4,8,'renamed return',local("function give(x){return x}const renamed=give(h);"+SITE+"renamed('sha512');"),unsafe("function give(x){return flag?x:opaque}const renamed=give(h);"+SITE+"renamed('sha512');",'ambiguous return owner'));
// 05: TypeScript wrappers erased at runtime, no authority from types alone.
add(5,1,'as expression',local("const run=h as typeof h;"+SITE+"run('sha512');"),unsafe("const run=opaque as typeof h;"+SITE+"run('sha512');",'type assertion cannot grant runtime owner'));
add(5,2,'satisfies',local("const run=h satisfies typeof h;"+SITE+"run('sha512');"),unsafe("const run=opaque satisfies typeof h;"+SITE+"run('sha512');",'satisfies type is not runtime identity'));
add(5,3,'non-null assertion',local("const run=h!;"+SITE+"run('sha512');"),unsafe("const run=opaque!;"+SITE+"run('sha512');",'non-null operator cannot grant owner'));
add(5,4,'const assertion',local("const box={run:h} as const;"+SITE+"box.run('sha512');"),unsafe("const box={run:h} as const;opaque(box);"+SITE+"box.run('sha512');",'const assertion not runtime freeze'));
add(5,5,'instantiation expression',local("const run=h<string>;"+SITE+"run('sha512');"),unsafe("const run=opaque<string>;"+SITE+"run('sha512');",'generic instantiation of unknown function'));
add(5,6,'generic alias',local("function identity<T>(v:T){return v}const run=identity(h);"+SITE+"run('sha512');"),unsafe("function identity<T>(v:T){return flag?v:opaque}const run=identity(h);"+SITE+"run('sha512');",'generic alias return ambiguous'));
add(5,7,'readonly property',local("const box:Readonly<{run:typeof h}>={run:h};"+SITE+"box.run('sha512');"),unsafe("const box:Readonly<{run:typeof h}> = opaque;"+SITE+"box.run('sha512');",'readonly type is not runtime ownership'));
add(5,8,'overload signature',unsafe("function give(v:typeof h):typeof h;function give(v:unknown){return v}const run=give(h);"+SITE+"run('sha512');",'multiple declaration overload unsupported in lexical binder'),unsafe("declare function give(v:typeof h):typeof h;const run=give(h);"+SITE+"run('sha512');",'ambient signature does not establish implementation'));
// 06: actual receiver, not matching names or prototypes.
add(6,1,'bound receiver',one("import {webcrypto as w} from 'node:crypto';const s=w.subtle;"+SITE+"s.digest('SHA-512',data);",'positive','ts',W),one("import {webcrypto as w} from 'node:crypto';const s=w.subtle;opaque(s);"+SITE+"s.digest('SHA-512',data);",'absent','ts',W,'subtle receiver escapes'));
add(6,2,'detached method',one("import {webcrypto as w} from 'node:crypto';const detached=w.subtle.digest;"+SITE+"detached('SHA-512',data);",'absent','ts',W,'WebCrypto method requires original receiver'),one("import {webcrypto as w} from 'node:crypto';const detached=flag?w.subtle.digest:opaque;"+SITE+"detached('SHA-512',data);",'absent','ts',W,'detached and ambiguous'));
add(6,3,'own property',local("const o={run:h};"+SITE+"o.run('sha512');"),unsafe("const o={run:h,get change(){return opaque}};"+SITE+"o.run('sha512');",'accessor invalidates closed object'));
add(6,4,'namespace copy',unsafe("const n={...require('node:crypto')};"+SITE+"n.createHash('sha512');",'namespace spread is not closed identity'),unsafe("const n={...opaque,...require('node:crypto')};"+SITE+"n.createHash('sha512');",'unknown spread owner'));
add(6,5,'prototype collision',unsafe("const o={__proto__:{run:h}};"+SITE+"o.run('sha512');",'prototype inheritance is not own property proof'),unsafe("const o={run:h};Object.setPrototypeOf(o,opaque);"+SITE+"o.run('sha512');",'prototype mutation invalidates audit'));
add(6,6,'computed access',local("const key='run';const o={run:h};"+SITE+"o[key]('sha512');"),unsafe("const o={run:h};"+SITE+"o[dynamic()]('sha512');",'computed key may invoke arbitrary code'));
add(6,7,'call receiver',one("import {webcrypto as w} from 'node:crypto';"+SITE+"w.subtle.digest.call(w.subtle,'SHA-512',data);",'absent','ts',W,'indirect Function.call identity not modeled'),one("import {webcrypto as w} from 'node:crypto';"+SITE+"w.subtle.digest.call(opaque,'SHA-512',data);",'absent','ts',W,'wrong or absent receiver'));
add(6,8,'apply receiver',one("import {webcrypto as w} from 'node:crypto';"+SITE+"w.subtle.digest.apply(w.subtle,['SHA-512',data]);",'absent','ts',W,'indirect Function.apply identity not modeled'),one("import {webcrypto as w} from 'node:crypto';"+SITE+"w.subtle.digest.apply(opaque,args);",'absent','ts',W,'unknown receiver/argument spread'));
// 07: explicit branch joins and ordered writes.
add(7,1,'identical branch',local("let d;if(flag){d=h}else{d=h};"+SITE+"d('sha512');"),unsafe("let d;if(flag){d=h};"+SITE+"d('sha512');",'missing assignment on alternate path'));
add(7,2,'conflicting branch',unsafe("let d;if(flag){d=h}else{d=foreign};"+SITE+"d('sha512');",'different branch owners'),unsafe("let d;if(flag){d=h}else{d=opaque};"+SITE+"d('sha512');",'unknown alternate branch'));
add(7,3,'early exit',local("function f(x){if(false)return;"+SITE+"x('sha512')}f(h);"),unsafe("function f(x){return;"+SITE+"x('sha512')}f(h);",'syntactically unreachable after return'));
add(7,4,'switch fallthrough',local("let d=h;switch(flag){case 1:d=h;default:d=h};"+SITE+"d('sha512');"),unsafe("let d=h;switch(flag){case 1:d=opaque;default:break};"+SITE+"d('sha512');",'switch path contains unknown assignment'));
add(7,5,'try finally',local("let d=foreign;try{d=foreign}finally{d=h};"+SITE+"d('sha512');"),unsafe("let d=h;try{d=h}finally{if(flag)d=opaque};"+SITE+"d('sha512');",'conditional finally write'));
add(7,6,'short circuit',local("const d=false||h;"+SITE+"d('sha512');"),unsafe("const d=flag||h;"+SITE+"d('sha512');",'effectful/unknown short circuit'));
add(7,7,'nullish fallback',local("const d=null??h;"+SITE+"d('sha512');"),unsafe("const d=opaque??h;"+SITE+"d('sha512');",'unknown nullish branch'));
add(7,8,'loop reassignment',local("let d=h;while(flag){d=h};"+SITE+"d('sha512');"),unsafe("let d=foreign;while(flag){d=h};"+SITE+"d('sha512');",'zero path retains foreign owner'));
// 08: only finite and explicitly rooted wrappers.
add(8,1,'default argument',local("function f(v=h){"+SITE+"v('sha512')}f();"),unsafe("function f(v=h){"+SITE+"v('sha512')}f(opaque);",'explicit argument supersedes fallback'));
add(8,2,'rest parameter',unsafe("function f(...v){"+SITE+"v[0]('sha512')}f(h);",'rest parameter indexing not modeled in frame'),unsafe("function f(...v){"+SITE+"v[k]('sha512')}f(h);",'rest parameter and dynamic index'));
add(8,3,'parameter forwarding',local("function f(v){"+SITE+"v('sha512')}f(h);"),unsafe("function f(v){"+SITE+"v('sha512')}f(opaque);",'unknown caller value'));
add(8,4,'return alias',local("function f(v){return v}const run=f(h);"+SITE+"run('sha512');"),unsafe("function f(v){return opaque(v)}const run=f(h);"+SITE+"run('sha512');",'opaque return transfer'));
add(8,5,'returned closure',local("function f(v){return ()=>v('sha512')}const fn=f(h);"+SITE+"fn();",'absent','wrapper call itself is not a native crypto call; inner site is distinct'),unsafe("function f(v){return ()=>v('sha512')}const fn=f(opaque);"+SITE+"fn();",'unknown captured owner and wrapper site'));
add(8,6,'two callers',local("function f(v){"+SITE+"v('sha512')}f(h);f(h);"),unsafe("function f(v){"+SITE+"v('sha512')}f(opaque);f(foreign);",'no qualified bound caller'));
add(8,7,'nested wrapper',local("function f(v){"+SITE+"v('sha512')}function outer(g){f(g)}outer(h);"),unsafe("function f(v){"+SITE+"v('sha512')}function outer(g){f(opaque(g))}outer(h);",'nested transfer loses identity'));
add(8,8,'recursive boundary',unsafe("function f(v){return f(v)}const run=f(h);"+SITE+"run('sha512');",'recursive expansion budget; no callable identity'),unsafe("function f(v){return flag?f(v):opaque}const run=f(h);"+SITE+"run('sha512');",'recursive branch unknown'));
// 09: own object identity vs unsupported class/factory/escape models.
add(9,1,'const field',local("const box={run:h};"+SITE+"box.run('sha512');"),unsafe("const box={run:h};box.run=opaque;"+SITE+"box.run('sha512');",'field reassigned'));
add(9,2,'class instance',unsafe("class Box{run=h}const box=new Box();"+SITE+"box.run('sha512');",'instance construction not a closed literal proof'),unsafe("class Box{run=opaque}const box=new Box();"+SITE+"box.run('sha512');",'instance field unknown'));
add(9,3,'static method',unsafe("class Box{static run(){return h}}const r=Box.run();"+SITE+"r('sha512');",'class method return not modeled'),unsafe("class Box{static run(){return flag?h:opaque}}const r=Box.run();"+SITE+"r('sha512');",'static method ambiguous'));
add(9,4,'object factory',unsafe("function make(){return {run:h}}const box=make();"+SITE+"box.run('sha512');",'arbitrary object factory is not an own data container proof'),unsafe("const box=opaque({run:h});"+SITE+"box.run('sha512');",'factory result opaque'));
add(9,5,'captured variable',local("function f(v){const run=()=>{"+SITE+"v('sha512')};return run}const g=f(h);g();"),unsafe("function f(v){const run=()=>{"+SITE+"v('sha512')};return run}const g=f(opaque);g();",'capture unknown'));
add(9,6,'property update',unsafe("const box={run:h};box.run=foreign;"+SITE+"box.run('sha512');",'explicit property overwrite'),unsafe("const box={run:h};box[opaque]=foreign;"+SITE+"box.run('sha512');",'dynamic property update'));
add(9,7,'spread overwrite',unsafe("const box={run:h,...opaque};"+SITE+"box.run('sha512');",'spread may overwrite'),unsafe("const box={...opaque,run:h};"+SITE+"box.run('sha512');",'unknown spread and callable field not closed'));
add(9,8,'constructor escape',unsafe("const box={run:h};new Unknown(box);"+SITE+"box.run('sha512');",'constructor may mutate receiver'),unsafe("const box={run:h};const alias=box;new Unknown(alias);"+SITE+"box.run('sha512');",'alias constructor escape'));
// 10: mutation invalidation with no execution.
add(10,1,'await gap',one("import c from 'node:crypto';async function f(){await opaque(c);"+SITE+"c.createHash('sha512');}",'absent','ts',B,'awaited provider escape'),one("import c from 'node:crypto';async function f(){await opaque(flag?c:foreign);"+SITE+"c.createHash('sha512');}",'absent','ts',B,'ambiguous escaped namespace'));
add(10,2,'throw escape',one("import c from 'node:crypto';function leak(){throw c}"+SITE+"c.createHash('sha512');",'absent','ts',B,'throw exposes provider'),one("import c from 'node:crypto';function leak(){throw flag?c:foreign}"+SITE+"c.createHash('sha512');",'absent','ts',B,'conditional throw escape'));
add(10,3,'tagged template',one("import c from 'node:crypto';unknown\`x\${c}\`;"+SITE+"c.createHash('sha512');",'absent','ts',B,'tag receives namespace'),one("import c from 'node:crypto';unknown\`x\${flag?c:foreign}\`;"+SITE+"c.createHash('sha512');",'absent','ts',B,'conditional tag escape'));
add(10,4,'yield escape',one("import c from 'node:crypto';function* leak(){yield c}"+SITE+"c.createHash('sha512');",'absent','ts',B,'yielded namespace escapes'),one("import c from 'node:crypto';function* leak(){yield flag?c:foreign}"+SITE+"c.createHash('sha512');",'absent','ts',B,'conditional yield escape'));
add(10,5,'callback capture',unsafe("const box={run:h};opaque(()=>box.run=foreign);"+SITE+"box.run('sha512');",'callback captures mutable receiver'),unsafe("const box={run:h};opaque(()=>box[dynamic]=foreign);"+SITE+"box.run('sha512');",'dynamic callback write'));
add(10,6,'reflective mutation',unsafe("const box={run:h};Reflect.set(box,'run',foreign);"+SITE+"box.run('sha512');",'reflective writes invalidate local proof'),unsafe("const box={run:h};Reflect.set(box,key,foreign);"+SITE+"box.run('sha512');",'reflective dynamic key'));
add(10,7,'unknown callee',unsafe("const box={run:h};opaque(box);"+SITE+"box.run('sha512');",'unknown consumer may mutate receiver'),unsafe("const box={run:h};opaque(flag?box:foreign);"+SITE+"box.run('sha512');",'conditional escape'));
add(10,8,'closure write',unsafe("let d=h;function change(){d=foreign}opaque(change);"+SITE+"d('sha512');",'captured lexical mutation'),unsafe("let d=h;function change(){d=opaque}opaque(change);"+SITE+"d('sha512');",'captured unknown write'));
// 11: async behavior limited to supported literal imports and no execution.
add(11,1,'async factory',unsafe("async function f(){return h}async function run(){const d=await f();"+SITE+"d('sha512')}",'async wrapper return not a synchronous callable frame'),unsafe("async function f(){return flag?h:opaque}async function run(){const d=await f();"+SITE+"d('sha512')}",'ambiguous awaited value'));
add(11,2,'promise callback',unsafe("Promise.resolve(h).then(d=>{"+SITE+"d('sha512')});",'promise callback transfer not modeled'),unsafe("Promise.resolve(opaque).then(d=>{"+SITE+"d('sha512')});",'unknown promise result'));
add(11,3,'top level await',one("const c=await import('node:crypto');"+SITE+"c.createHash('sha512');",'positive','mjs'),one("const c=await import(specifier);"+SITE+"c.createHash('sha512');",'absent','mjs',B,'nonliteral dynamic import'));
add(11,4,'async method',unsafe("class R{async get(){return h}}async function f(){const d=await new R().get();"+SITE+"d('sha512')}",'async method receiver and return not modeled'),unsafe("class R{async get(){return opaque}}async function f(){const d=await new R().get();"+SITE+"d('sha512')}",'unknown async method value'));
add(11,5,'await conditional',one("const c=flag?await import('node:crypto'):await import('foreign-crypto');"+SITE+"c.createHash('sha512');",'absent','mjs',B,'awaited alternatives differ'),one("const c=await import(choice);"+SITE+"c.createHash('sha512');",'absent','mjs',B,'dynamic awaited owner'));
add(11,6,'callback alias',local("function use(fn){"+SITE+"fn('sha512')}const cb=h;use(cb);"),unsafe("function use(fn){"+SITE+"fn('sha512')}const cb=flag?h:opaque;use(cb);",'callback identity not established'));
add(11,7,'promise chain',unsafe("Promise.resolve(h).then(v=>v).then(v=>{"+SITE+"v('sha512')});",'promise chain not a lexical synchronous call'),unsafe("Promise.resolve(opaque).then(v=>v).then(v=>{"+SITE+"v('sha512')});",'promise chain result unknown'));
add(11,8,'detached callback',one("import {webcrypto as w} from 'node:crypto';const cb=w.subtle.digest;Promise.resolve(data).then(x=>{"+SITE+"cb('SHA-512',x)});",'absent','ts',W,'detached WebCrypto receiver'),one("import {webcrypto as w} from 'node:crypto';const cb=flag?w.subtle.digest:opaque;Promise.resolve(data).then(x=>{"+SITE+"cb('SHA-512',x)});",'absent','ts',W,'detached uncertain callback'));
// 12: conservative module graph limits.
add(12,1,'missing import',project({'entry.mjs':"import {h} from './not-supplied.mjs';"+SITE+"h('sha512');"},'entry.mjs','absent','missing admitted module'),project({'entry.mjs':"import * as n from './not-supplied.mjs';"+SITE+"n[dynamic]('sha512');"},'entry.mjs','absent','missing module plus dynamic symbol'));
add(12,2,'case ambiguity',project({'entry.mjs':"import {h} from './Leaf.mjs';"+SITE+"h('sha512');",'Leaf.mjs':"export {createHash as h} from 'node:crypto';",'leaf.mjs':"export const h=x=>x;"},'entry.mjs','absent','case-colliding admitted names'),project({'entry.mjs':"import {h} from './LEAF.mjs';"+SITE+"h('sha512');",'leaf.mjs':"export {createHash as h} from 'node:crypto';"},'entry.mjs','absent','case-only reference mismatch'));
add(12,3,'cyclic barrel',project({'entry.mjs':"import {h} from './a.mjs';"+SITE+"h('sha512');",'a.mjs':"export {h} from './b.mjs';",'b.mjs':"export {h} from './a.mjs';"},'entry.mjs','absent','cycle with no closed export'),project({'entry.mjs':"import {h} from './a.mjs';"+SITE+"h('sha512');",'a.mjs':"export * from './b.mjs';",'b.mjs':"export * from './a.mjs';"},'entry.mjs','absent','cyclic star expansion'));
add(12,4,'star conflict',project({'entry.ts':"import {h} from './barrel.ts';"+SITE+"h('sha512');",'barrel.ts':"export * from './a.ts';export * from './b.ts';",'a.ts':"export {createHash as h} from 'node:crypto';",'b.ts':"export {createHmac as h} from 'node:crypto';"},'entry.ts','absent','different provider methods share export name'),project({'entry.ts':"import {h} from './barrel.ts';"+SITE+"h('sha512');",'barrel.ts':"export * from './a.ts';export * from './missing.ts';",'a.ts':"export {createHash as h} from 'node:crypto';"},'entry.ts','absent','unavailable star means collision cannot be excluded'));
add(12,5,'dependency boundary',project({'entry.mjs':"import {h} from '../external.mjs';"+SITE+"h('sha512');"},'entry.mjs','absent','root escape not admitted'),project({'entry.mjs':"import {h} from '@foreign/pkg';"+SITE+"h('sha512');"},'entry.mjs','absent','unreviewed package authority'));
add(12,6,'unsupported extension',project({'entry.ts':"import {h} from './source.txt';"+SITE+"h('sha512');",'source.txt':"export {createHash as h} from 'node:crypto';"},'entry.ts','absent','non-JS extension not part of native graph'),project({'entry.ts':"import {h} from './data.json';"+SITE+"h('sha512');",'data.json':'{}'},'entry.ts','absent','JSON cannot establish runtime callable'));
add(12,7,'ambiguous entry',project({'entry.ts':"import {h} from './dir';"+SITE+"h('sha512');",'dir/index.ts':"export {createHash as h} from 'node:crypto';",'dir.ts':"export const h=x=>x;"},'entry.ts','absent','admitted module and directory index compete'),project({'entry.ts':"import {h} from './dir';"+SITE+"h('sha512');",'dir/index.ts':"export {createHash as h} from 'node:crypto';",'dir/index.js':"export const h=x=>x;"},'entry.ts','absent','ambiguous directory entries'));
function cap(n,connected){
 const files={'entry.js':"import {h} from './m0.js';"+SITE+"h('sha512');"};
 for(let i=0;i<n;i++)files['m'+i+'.js']=connected&&i<n-1?"export {h} from './m"+(i+1)+".js';":"export {createHash as h} from 'node:crypto';";
 return project(files,'entry.js','limit','ordinary graph refuses above-cap project');
}
add(12,8,'graph ceiling',cap(64,false),cap(66,true));
assert.equal(defs.size,96);
// Post-exposure oracle clarifications are explicitly selectable. Original
// first-look definitions remain in this script, not overwritten. The two
// unique CJS/CTS directory counterparts are valid under the admitted resolver;
// uncertainty is now the competing two-entry case. The invalid nonliteral
// static-import spelling previously parsed without authority; use a valid
// dynamic import with unknown owner. Mark the actual inner returned-closure
// call rather than passing merely because its outer wrapper is not crypto.
if(args['--first-oracle']!=='yes'){
 // Phase 10 resolves the executable identity overload. Keep the historical
 // oracle above, and require both ambient and foreign controls to stay absent.
 if(args['--overloads']==='implemented'){
   const direct=defs.get('05-36').direct;
   direct.expect='positive';
   direct.boundary='single concrete identity implementation with erased signature';
 }
 // Only a closed single-return own data record qualifies. The historical
 // abstention is still available without the current factory contract.
 if(args['--factory']==='closed'){
   const direct=defs.get('09-16').direct;
   direct.expect='positive';
   direct.boundary='immutable local record with an exact returned callable';
 }
 defs.get('01-01').uncertain=one("const {createHash:h}=await import(provider); "+SITE+"h('sha512');",'absent','mts',B,'unknown dynamic import owner');
 for(const [id,ext] of [['03-11','cjs'],['03-16','cts']]){
   defs.get(id).uncertain=project({['entry.'+ext]:"const m=require('./dir');"+SITE+"m.run('sha512');",'dir/index.cjs':"exports.run=require('node:crypto').createHash;",'dir/index.cts':"exports.run=x=>x;"},'entry.'+ext,'absent','two admitted directory candidates compete',{requiresIssues:['ambiguous-local-module']});
 }
 defs.get('08-21').direct=local("function f(v){return ()=>{"+SITE+"v('sha512')}}const fn=f(h);fn();");
 defs.get('08-21').uncertain=unsafe("function f(v){return ()=>{"+SITE+"v('sha512')}}const fn=f(opaque);fn();",'unknown returned closure capture');
 defs.get('08-26').direct.callerCount=2;
 defs.get('09-21').direct.callerCount=1;
}
const sha=x=>createHash('sha256').update(x).digest('hex');
const clone=c=>({...c,files:{...c.files}});
function replaceOwner(c){
 const q=clone(c);let changed=false;
 for(const [path,src] of Object.entries(q.files)){
   let text=src.replaceAll("'node:crypto'","'foreign-owner'").replaceAll('"node:crypto"','"foreign-owner"');
   if(text!==src)changed=true;
   q.files[path]=text;
 }
 if(!changed){
   // A purely local unresolved/cyclic fixture has no declared Node owner.
   // Replace the consumer's admitted import with an explicit external owner
   // while retaining the competing project declarations.
   const src=q.files[q.path];
   q.files[q.path]=src.replace(/from\s+['"][^'"]+['"]/,"from 'foreign-owner'");
   if(q.files[q.path]===src)q.files[q.path]=src.replace(/require\(['"][^'"]+['"]\)/,"require('foreign-owner')");
 }
 q.expect='absent';q.boundary='wrong provider or removed ownership precondition';return q;
}
function transfer(c){
 const q=clone(c),files={};
 for(const [path,src] of Object.entries(q.files))files['project/'+path]=src;
 q.path='project/'+q.path;q.files=files;
 // A different admitted directory and sibling graph is more than a lexical
 // rename. Add an actual harmless dependency to the target where its file
 // form supports one; the companion's same-named mock must not carry over.
 const path=q.path,ext=path.split('.').at(-1);
 if(q.expect!=='unparsed'&&q.expect!=='limit'){
   if(['cjs','cts'].includes(ext)){
     const peer='project/transfer-peer.cjs';
     q.files[peer]="exports.run=(x)=>x;";
     q.files[path]="const qsTransferPeer=require('./transfer-peer.cjs');\n"+q.files[path];
   }else{
     const peer='project/transfer-peer.mjs';
     q.files[peer]="export const h=(x)=>x; export const run=(x)=>x;";
     q.files[path]="import './transfer-peer.mjs';\n"+q.files[path];
   }
 }else q.files['project/transfer-peer.mjs']="export const h=(x)=>x;";
 return q;
}
function layout(c){
 const q=clone(c);
 q.files=Object.fromEntries(Object.entries(q.files).reverse().map(([path,source])=>[path,"// inert α layout prefix\r\n\r\n"+source.replaceAll('\n','\r\n')+"\r\n// layout sibling sentinel\r\n"]));
 return q;
}
function observe(c){
 const source=c.files[c.path],pos=source.indexOf(SITE)+SITE.length;
 assert(pos>=SITE.length&&source.indexOf(SITE,pos)<0,'one intended site');
 const prefix=source.slice(0,pos),line=prefix.split('\n').length,column=prefix.split('\n').at(-1).length+1;
 const project=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const f=project.files.find(f=>f.path===c.path);
 assert(f,'target report missing');
 const anchors=(f.boundSourceSites??[]).filter(a=>a.line===line&&a.column===column)
  .map(a=>{const v=f.findings[a.ordinal-1];return {family:v.rule.name,callee:v.dataFlow?.resolvedCallee,
    conditional:!!v.dataFlow?.conditional,callers:f.boundCallerSites?.find(x=>x.ordinal===a.ordinal)?.callers.length??0};})
  .sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
 return {status:f.status,limit:!!f.flowSummary?.limitReached,
  issues:[...new Set(project.issues.map(x=>x.reason))].sort(),anchors};
}
function meets(c,o){
 if(c.requiresIssues&&!c.requiresIssues.every(issue=>o.issues.includes(issue)))return false;
 if(c.expect==='positive')return o.status==='parsed'&&!o.limit&&o.anchors.length===1&&o.anchors[0].family==='SHA-512'&&o.anchors[0].callee===c.callee&&(c.callerCount===undefined||o.anchors[0].callers===c.callerCount);
 if(c.expect==='unparsed')return o.status==='parse-error'&&o.anchors.length===0;
 if(c.expect==='limit')return o.status==='project-limit'&&o.issues.includes('project-size-limit')&&o.anchors.length===0;
 if(c.expect==='boundary')return o.anchors.length===0&&o.status==='project-error'&&o.issues.includes('invalid-or-ambiguous-input-path');
 return o.status==='parsed'&&!o.limit&&o.anchors.length===0;
}
// Case-colliding project names fail admission, not successful negative scan.
const collisions=defs.get('12-06');collisions.direct.expect='boundary';
const states=[];
for(const [first,spec] of defs){
 const track=first.slice(0,2),start=Number(first.slice(3));
 for(let i=0;i<5;i++){
   const id=track+'-'+String(start+i).padStart(2,'0');
   if(selected&&!selected.has(id))continue;
   const facet=['direct','transfer','negative','uncertainty','invariance'][i];
   let test=facet==='direct'||facet==='invariance'?clone(spec.direct):facet==='transfer'?transfer(spec.direct):facet==='negative'?replaceOwner(spec.direct):clone(spec.uncertain);
   // Wrong-owner negatives on admission refusal cases need an independently
   // functioning parse. Preserve the refusal as direct/transfer evidence;
   // negative test substitutes an explicit foreign import into a small root.
   if(facet==='negative'&&['limit','boundary'].includes(spec.direct.expect)){
     if(args['--first-oracle']==='yes')test=one("import {createHash as h} from 'foreign-owner';"+SITE+"h('sha512');",'absent','mjs',B,'external owner rejected after admission precondition removed');
     else if(spec.direct.expect==='limit'){
       test=cap(63,false);test.files['m0.js']="export const h=x=>x;";
       test.expect='absent';test.boundary='within ordinary cap, selected admitted provider is a local mock';
     } else test=project({'entry.mjs':"import {h} from './Leaf.mjs';"+SITE+"h('sha512');",'Leaf.mjs':"export const h=x=>x;"},'entry.mjs','absent','case collision removed; sole admitted candidate is a local mock');
   }
   let actual,control,changed,state='partial',reason='';
   try{
     actual=observe(test);
     let valid=meets(test,actual);
     if(facet==='negative'||facet==='uncertainty'||test.expect!=='positive'){
       // The independent positive sibling is an actual binder invocation,
       // not credit duplicated from any passing task row.
       const p=one("import {createHash as counterpart} from 'node:crypto';const qs"+id.replace('-','_')+"=1;"+SITE+"counterpart('sha512');");
       control=observe(p);valid=valid&&meets(p,control);
     }
     if(facet==='invariance'){
       changed=observe(layout(test));
       valid=valid&&meets(test,changed)&&JSON.stringify(actual)===JSON.stringify(changed);
     }
     if(valid)state='pass';
     else if(test.expect!=='positive'&&actual.anchors.length)state='fail';
     else if(test.expect==='positive'&&actual.anchors.some(a=>a.callee!==test.callee||a.family!=='SHA-512'))state='fail';
     if(!valid)reason=state==='fail'?'unexpected definite ownership or family at intended anchor':'required exact anchor, parsed control, admission status, or invariant comparison not established';
   }catch(error){reason='runner exception: '+error.name;actual={status:'runner-exception',anchors:[]};}
   const expected=(test.expect==='positive'?'one exact '+test.callee+' SHA-512 anchor'+(test.callerCount===undefined?'':'; exact caller count '+test.callerCount):test.expect==='limit'?'project size refusal with no bound anchor':test.expect==='boundary'?'ambiguous-input refusal with no bound anchor':test.expect==='unparsed'?'parse rejection with no bound anchor':'no bound anchor: '+test.boundary)+(facet==='invariance'?'; order/layout preserves result':facet==='transfer'?'; independent admitted project context':facet==='negative'||facet==='uncertainty'?'; positive sibling parsed and exact':'');
   states.push({id,subject:spec.subject,facet,expected,observed:{actual,control:control??null,repeated:changed??null},state,reason,
     fixtureDigest:sha(JSON.stringify(Object.entries(test.files).sort(([a],[b])=>a.localeCompare(b))))});
 }
}
assert.equal(states.length,selected?.size??480);
if(args['--out'])writeFileSync(args['--out'],states.map(r=>JSON.stringify(r)).join('\n')+'\n');
const counts={pass:0,partial:0,fail:0};for(const s of states)counts[s.state]++;
console.log(JSON.stringify({fidelity:'native Node / supplied TypeScript adapter ordinary binder',count:states.length,counts,failures:states.filter(r=>r.state==='fail').map(r=>r.id),partial:states.filter(r=>r.state==='partial').map(r=>r.id)}));
if(states.some(r=>r.state!=='pass'))process.exitCode=2;
