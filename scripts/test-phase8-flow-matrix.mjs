// Phase 8: source-only fixtures, never imported or executed. Exact native source anchors.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const selected=process.argv.slice(3), requested=new Set(selected);
if(requested.size!==selected.length)throw Error('duplicate selected ID');
const load=x=>import(pathToFileURL(resolve(root,'src/lib',x)));
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject:scan}=await load('javascript-project.ts');
const I="import {createHash as h} from 'node:crypto'; ";
const W="import {webcrypto as w} from 'node:crypto'; ";
const N="import * as n from 'node:crypto'; ";
const M="/*site*/", S="/*sibling*/";
const B='node:crypto.createHash', D='webcrypto.subtle.digest';
const p=(files,path='entry.ts',expect=true,opts={})=>({files,path,expect,family:'SHA-512',callee:B,...opts});
const one=(body,expect=true,pre=I,ext='ts',opts={})=>p({['entry.'+ext]:pre+body},'entry.'+ext,expect,opts);
const web=(body,expect=true,pre=W,opts={})=>one(body,expect,pre,'ts',{callee:D,...opts});
const g=(src,files,expect=true,path='entry.ts',opts={})=>p({[path]:src,...files},path,expect,opts);
const f=(name,body,expect=true,opts={})=>one("function "+name+"(x){"+M+"h(x)}"+body,expect,I,'ts',opts);
const groups=[];
const add=(track,name,...cases)=>{if(cases.length!==4)throw Error(name);groups.push({track,name,cases})};
const e="import {h} from './leaf.js';"+M+"h('sha512');";
const good="export {createHash as h} from 'node:crypto';";
const mock="export const h=x=>x;";
const foreign="export {createHash as h} from 'foreign-owner';";
const cjs="const {h}=require('./leaf.cjs');"+M+"h('sha512');";
const cg="exports.h=require('node:crypto').createHash;";
const cm="exports.h=x=>x;";
add('09','conflicting counterpart',
 g(e,{'leaf.ts':good}),g(e,{'leaf.ts':good,'leaf.js':mock},false,'entry.ts',{issues:['ambiguous-local-module']}),
 g(cjs,{'leaf.cjs':cg},true,'entry.cjs'),g(cjs,{'leaf.cjs':cm,'leaf.cts':cg},false,'entry.cjs',{issues:['ambiguous-local-module']}));
add('09','invalid sibling',
 g(e,{'leaf.ts':good,'noise.js':'export const v:unknown=opaque;'},true,'entry.ts',{rejected:['noise.js']}),
 g(e,{'leaf.ts':good,'leaf.js':'export const h:unknown=opaque;'},false,'entry.ts',{rejected:['leaf.js'],issues:['ambiguous-local-module']}),
 g(cjs,{'leaf.cjs':cg,'noise.cjs':'const = ;'},true,'entry.cjs',{rejected:['noise.cjs']}),
 g(cjs,{'leaf.cjs':'exports.h:unknown=opaque;', 'leaf.cts':cg},false,'entry.cjs',{rejected:['leaf.cjs'],issues:['ambiguous-local-module']}));
const star="import {h} from './barrel.ts';"+M+"h('sha512');";
add('09','star export',
 g(star,{'barrel.ts':"export * from './leaf.ts';",'leaf.ts':good}),
 g(star,{'barrel.ts':"export * from './leaf.ts';export * from './other.ts';",'leaf.ts':good,'other.ts':foreign},false,'entry.ts',{issues:['ambiguous-star-export']}),
 g("import * as pkg from './barrel.mjs';"+M+"pkg.h('sha512');",{'barrel.mjs':"export * from './leaf.mjs';",'leaf.mjs':good},true,'entry.mjs'),
 g(star,{'barrel.ts':"export * from './leaf.ts';export * from './missing.ts';",'leaf.ts':good},false,'entry.ts',{issues:['missing-or-excluded-module']}));
add('09','named export',
 g("import {v} from './barrel.ts';"+M+"v('sha512');",{'barrel.ts':"export {h as v} from './leaf.ts';",'leaf.ts':good}),
 g("import {v} from './barrel.ts';"+M+"v('sha512');",{'barrel.ts':"export {h as v} from './leaf.ts';",'leaf.ts':mock},false),
 g("const lib=require('./leaf.cjs');"+M+"lib.h('sha512');",{'leaf.cjs':cg},true,'entry.cjs'),
 g("import {v} from './barrel.ts';"+M+"v('sha512');",{'barrel.ts':"export {unknown as v} from './leaf.ts';",'leaf.ts':good},false));
add('09','type import',
 one("import type {Hash} from 'node:crypto';"+M+"h('sha512');"),
 one(M+"h('sha512');",false,"import type {createHash as h} from 'node:crypto';"),
 g("import {h} from './leaf.ts';import type {Shape} from './decl.ts';"+M+"h('sha512');",{'leaf.ts':good,'decl.ts':'export type Shape=string;'}),
 g("import type {h} from './leaf.js';"+M+"h('sha512');",{'leaf.d.ts':'export declare function h(x:string):unknown;'},false));
add('09','cyclic bridge',
 g(e,{'leaf.ts':"export {h} from './bridge.ts';export const x=1;",'bridge.ts':good+"export {x} from './leaf.ts';"}),
 g(e,{'leaf.ts':"export {h} from './bridge.ts';",'bridge.ts':"export {h} from './leaf.ts';"},false),
 g("import {h} from './a.mjs';"+M+"h('sha512');",{'a.mjs':"export * from './b.mjs';",'b.mjs':good+"export * from './a.mjs';"},true,'entry.mjs'),
 g(e,{'leaf.ts':"export {h} from './bridge.ts';",'bridge.ts':"export {h} from './missing.ts';export * from './leaf.ts';"},false,'entry.ts',{issues:['missing-or-excluded-module']}));
add('09','package boundary',
 one(M+"h('sha512');"),
 one(M+"h('sha512');",false,"import {createHash as h} from '@external/crypto';"),
 one(M+"require('node:crypto').createHash('sha512');",true,'','cjs'),
 g("import {h} from '../leaf.ts';"+M+"h('sha512');",{},false,'entry.ts'));
add('09','missing provider',
 g(e,{'leaf.js':good}),
 g(e,{},false,'entry.ts',{issues:['missing-or-excluded-module']}),
 g("const m=require('./nested');"+M+"m.h('sha512');",{'nested/index.cjs':cg},true,'entry.cjs'),
 g("const m=require('./nested');"+M+"m.h('sha512');",{},false,'entry.cjs',{issues:['missing-or-excluded-module']}));
add('10','bound method',
 web("const d=w.subtle.digest.bind(w.subtle);"+M+"d('SHA-512',data);"),
 web("const d=w.subtle.digest.bind(other);"+M+"d('SHA-512',data);",false),
 web("const s=w.subtle;const d=s.digest.bind(s);"+M+"d('SHA-512',data);"),
 web("const d=w.subtle.digest.bind(flag?w.subtle:other);"+M+"d('SHA-512',data);",false));
add('10','detached call',
 web("const d=w.subtle.digest;"+M+"d('SHA-512',data);",false),
 web("const s=w.subtle;const {digest:d}=s;const bound=d.bind(s);"+M+"bound('SHA-512',data);"),
 one("const {createHash:d}=n;"+M+"d('sha512');",true,N),
 web("const {digest:d}=flag?w.subtle:other;"+M+"d('SHA-512',data);",false));
add('10','call expression',
 web(M+"w.subtle.digest.call(w.subtle,'SHA-512',data);"),
 web(M+"w.subtle.digest.call(other,'SHA-512',data);",false),
 one("const d=h;"+M+"d.call(null,'sha512');"),
 web("const s=flag?w.subtle:other;"+M+"w.subtle.digest.call(s,'SHA-512',data);",false));
add('10','apply expression',
 web(M+"w.subtle.digest.apply(w.subtle,['SHA-512',data]);"),
 web(M+"w.subtle.digest.apply(other,['SHA-512',data]);",false),
 one(M+"h.apply(null,['sha512']);"),
 web(M+"w.subtle.digest.apply(w.subtle,args);",false));
add('10','namespace escape',
 one(M+"n.createHash('sha512');",true,N),
 one("opaque(n);"+M+"n.createHash('sha512');",false,N),
 web("const s=w.subtle;"+M+"s.digest('SHA-512',data);"),
 one("const maybe=flag?n:other;opaque(maybe);"+M+"n.createHash('sha512');",false,N));
add('10','object spread',
 one("const box={...{run:h}};"+M+"box.run('sha512');"),
 one("const box={...{run:h},run:foreign};"+M+"box.run('sha512');",false),
 one("const old={run:h};const box={...old,other:1};"+M+"box.run('sha512');"),
 one("const box={run:h,...unknown};"+M+"box.run('sha512');",false));
add('10','computed literal',
 one("const box={['run']:h};"+M+"box['run']('sha512');"),
 one("const box={['other']:h,run:foreign};"+M+"box['run']('sha512');",false),
 one("const k='createHash';"+M+"n[k]('sha512');",true,N),
 one("const k=unknown;"+M+"n[k]('sha512');",false,N));
add('10','property mutation',
 one("const box={run:h};"+M+"box.run('sha512');"),
 one("const box={run:h};box.run=foreign;"+M+"box.run('sha512');",false),
 one("const box={run:foreign};box.run=h;"+M+"box.run('sha512');"),
 one("const box={run:h};box[unknown]=foreign;"+M+"box.run('sha512');",false));
add('11','early exit',
 one("function run(flag){let d=h;if(flag){d=foreign;return}"+M+"d('sha512')}run(false);"),
 one("function run(flag){let d=h;if(flag){d=foreign;}"+M+"d('sha512')}run(flag);",false),
 one("function run(flag){if(flag)throw new Error();"+M+"h('sha512')}run(false);"),
 one("function run(flag){let d=h;if(flag){d=foreign;}opaque(flag);"+M+"d('sha512')}run(flag);",false));
add('11','guard clause',
 one("function run(flag){if(!flag)return;"+M+"h('sha512')}run(true);"),
 one("function run(flag,h){if(!flag)return;"+M+"h('sha512')}run(true,foreign);",false),
 one("function run(flag){let d=foreign;if(flag)d=h;else return;"+M+"d('sha512')}run(true);"),
 one("function run(x){if(!x)return;"+M+"x('sha512')}run(unknown);",false));
add('11','branch join',
 one("let d;if(flag)d=h;else d=h;"+M+"d('sha512');"),
 one("let d;if(flag)d=h;else d=foreign;"+M+"d('sha512');",false),
 one("const box=flag?{run:h}:{run:h};"+M+"box.run('sha512');"),
 one("let d=h;if(unknown)d=other;"+M+"d('sha512');",false));
add('11','finally block',
 one("let d=foreign;try{noop()}finally{d=h}"+M+"d('sha512');"),
 one("let d=h;try{noop()}finally{d=foreign}"+M+"d('sha512');",false),
 one("function run(){try{return 1}finally{"+M+"h('sha512')}}run();"),
 one("let d=h;try{noop()}finally{if(flag)d=other}"+M+"d('sha512');",false));
add('11','loop write',
 one("let d=h;for(let i=0;i<2;i++)d=h;"+M+"d('sha512');"),
 one("let d=h;for(const k of unknown)d=foreign;"+M+"d('sha512');",false),
 one("for(const k of xs){"+M+"h('sha512')}"),
 one("let d=h;while(unknown){d=opaque}"+M+"d('sha512');",false));
add('11','async boundary',
 one("const n=await import('node:crypto');"+M+"n.createHash('sha512');",true,'','mjs'),
 one("const n=await import('foreign-owner');"+M+"n.createHash('sha512');",false,'','mjs'),
 web("async function run(){await noop();"+M+"w.subtle.digest('SHA-512',data)}run();"),
 one("const n=await import(choice);"+M+"n.createHash('sha512');",false,'','mjs'));
add('11','returned closure',
 one("function make(d){return ()=>"+M+"d('sha512')}const run=make(h);run();"),
 one("function make(d){return ()=>"+M+"d('sha512')}const run=make(foreign);run();",false),
 one("function make(){return function run(){"+M+"h('sha512')}}make()();"),
 one("function make(d){return ()=>"+M+"d('sha512')}const run=make(unknown);opaque(run);",false));
add('11','unknown callback',
 one("function invoke(cb){"+M+"cb('sha512')}invoke(h);"),
 one("function invoke(cb){"+M+"cb('sha512')}invoke(foreign);",false),
 one("const box={run(hh){"+M+"hh('sha512')}};box.run(h);"),
 one("function invoke(cb){"+M+"cb('sha512')}opaque(invoke);",false));
const callOpts=(count,conditional=false)=>({count,conditional});
add('12','single forwarding site',
 f('run',"run('sha512');",true,callOpts(1)),
 f('run',"run('unknown');",false),
 one("const run=x=>"+M+"h(x);run('sha512');",true,I,'ts',callOpts(1)),
 f('run',"run(unknown);",false));
add('12','two callers',
 f('run',"run('sha512');run('sha512');",true,callOpts(2)),
 f('run',"run('sha512');run(unknown);",true,callOpts(1,true)),
 one("const a=x=>"+M+"h(x);function q(){a('sha512')}function r(){a('sha512')}q();r();",true,I,'ts',callOpts(4)),
 f('run',"run(unknown);run(other);",false));
add('12','two providers',
 one("function run(fn){"+M+"fn('sha512')}run(h);run(h);",true,I,'ts',callOpts(2)),
 one("function run(fn){"+M+"fn('sha512')}run(h);run(foreign);",true,I,'ts',callOpts(1,true)),
 one("function run(fn){"+M+"fn('sha512')}const alt=n.createHash;run(alt);run(n.createHash);",true,N,'ts',callOpts(2)),
 one("function run(fn){"+M+"fn('sha512')}run(flag?h:foreign);",false));
add('12','alias rename',
 one("function run(x){"+M+"h(x)}const alias=run;alias('sha512');",true,I,'ts',callOpts(1)),
 one("function run(x){"+M+"h(x)}const alias=foreign;alias('sha512');",false),
 one("const box={invoke:x=>"+M+"h(x)};const alias=box.invoke;alias('sha512');",true,I,'ts',callOpts(1)),
 one("function run(x){"+M+"h(x)}const alias=flag?run:foreign;alias('sha512');",false));
add('12','callback wrapper',
 one("function use(fn){"+M+"fn('sha512')}function wrap(){use(h)}wrap();",true,I,'ts',callOpts(2)),
 one("function use(fn){"+M+"fn('sha512')}function wrap(){use(foreign)}wrap();",false),
 one("function use(x){"+M+"h(x)}function wrap(cb){cb('sha512')}wrap(use);",true,I,'ts',callOpts(2)),
 one("function use(fn){"+M+"fn('sha512')}opaque(()=>use(unknown));",false));
add('12','method forwarding',
 one("const box={run(x){"+M+"h(x)}};box.run('sha512');",true,I,'ts',callOpts(1)),
 one("const box={run(x){"+M+"h(x)}};box.run(unknown);",false),
 one("const box={run:x=>"+M+"h(x)};const alias=box;alias.run('sha512');",true,I,'ts',callOpts(1)),
 one("const box={run(x){"+M+"h(x)}};opaque(box);box.run(unknown);",false));
const helper=I+"export function run(x){"+M+"h(x)}";
add('12','cross-file proxy',
 p({'entry.ts':"import {run} from './helper.ts';run('sha512');",'helper.ts':helper},'helper.ts',true,callOpts(1)),
 p({'entry.ts':"import {run} from './helper.ts';run(unknown);",'helper.ts':helper},'helper.ts',false),
 p({'main.mjs':"import {run} from './barrel.mjs';run('sha512');",'barrel.mjs':"export {run} from './lib.mjs';",'lib.mjs':helper},'lib.mjs',true,callOpts(1)),
 p({'entry.ts':"import {run} from './absent.ts';run('sha512');",'helper.ts':helper},'helper.ts',false));
add('12','overload declaration',
 one("function run(x:string):unknown;function run(x:any){"+M+"h(x)}run('sha512');",true,I,'ts',callOpts(1)),
 one("function run(x:string):unknown;function run(x:any){"+M+"h(x)}run(unknown);",false),
 one("function run(x:string):unknown;function run(x:number):unknown;function run(x:any){"+M+"h(x)}const alias=run;alias('sha512');",true,I,'ts',callOpts(1)),
 one("function run(x:string):unknown;function run(x:any){"+M+"h(x)}opaque(run);",false));
add('27','foreign import',
 one(M+"h('sha512');",false,"import {createHash as h} from 'foreign-owner';"),
 one("const v=require('node:crypto');"+M+"v.createHash('sha512');",true,"","cjs"),
 one("const v=require('foreign-owner');"+M+"v.createHash('sha512');",false,'','cjs'),
 one("const v=await import(choice);"+M+"v.createHash('sha512');",false,'','mjs'));
add('27','shadowed name',
 one("function run(h){"+M+"h('sha512')}run(foreign);",false),
 one("function run(other){"+M+"h('sha512')}run(foreign);"),
 one("{const h=x=>x;"+M+"h('sha512');}",false),
 one("function run(h){"+M+"h('sha512')}run(unknown);",false));
add('27','synthetic mock',
 one("const mock={createHash:x=>x};"+M+"mock.createHash('sha512');",false,''),
 one("const mock={createHash:h};"+M+"mock.createHash('sha512');"),
 g("import {h} from './local.ts';"+M+"h('sha512');",{'local.ts':mock},false),
 one("const mock=opaque();"+M+"mock.createHash('sha512');",false,''));
add('27','invalid module',
 g("import {h} from './bad.js';"+M+"h('sha512');",{'bad.js':'export const h:string=unknown;'},false,'entry.ts',{rejected:['bad.js']}),
 g("import {h} from './bad.js';"+M+"h('sha512');",{'bad.js':good}),
 g("const {h}=require('./bad.cjs');"+M+"h('sha512');",{'bad.cjs':'exports.h=(x:string)=>x;'},false,'entry.cjs',{rejected:['bad.cjs']}),
 g("import {h} from './bad.js';"+M+"h('sha512');",{},false,'entry.ts',{issues:['missing-or-excluded-module']}));
add('27','wrong owner',
 web("const s=other.subtle;"+M+"s.digest('SHA-512',data);",false),
 web("const obj={s:w.subtle};"+M+"obj.s.digest('SHA-512',data);"),
 one("const n={createHash:x=>x};"+M+"n.createHash('sha512');",false),
 web("const s=flag?w.subtle:foreign;"+M+"s.digest('SHA-512',data);",false));
add('27','mutable binding',
 one("let d=h;d=foreign;"+M+"d('sha512');",false),
 one("let d=foreign;d=h;"+M+"d('sha512');"),
 one("const box={run:h};const alias=box;alias.run=foreign;"+M+"box.run('sha512');",false),
 one("let d=h;function change(){d=foreign}opaque(change);"+M+"d('sha512');",false));
add('27','ambiguous caller',
 one("const run=fn=>"+M+"fn('sha512');run(h);run(foreign);",true,I,'ts',callOpts(1,true)),
 one("function run(fn){"+M+"fn('sha512')}run(h);",true,I,'ts',callOpts(1)),
 f('go',"go('sha512');go(unknown);",true,callOpts(1,true)),
 one("function run(fn){"+M+"fn('sha512')}opaque(run);",false));
add('27','opaque transport',
 one("import tls from 'node:tls';"+M+"opaque(tls);",false),
 one("const fn=h;"+M+"fn('sha512');"),
 one("const net=require('node:https');"+M+"opaque(net);",false,'','cjs'),
 one("const net=await import(choice);"+M+"opaque(net);",false,'','mjs'));
function anchors(file,src,mark){
 const at=src.indexOf(mark)+mark.length;
 if(at<mark.length||src.indexOf(mark,at)!==-1)throw Error('anchor definition');
 const prefix=src.slice(0,at),line=prefix.split('\n').length,column=prefix.split('\n').at(-1).length+1;
 return (file.boundSourceSites??[]).filter(a=>a.line===line&&a.column===column).map(a=>{
   const x=file.findings[a.ordinal-1],cs=file.boundCallerSites?.find(c=>c.ordinal===a.ordinal)?.callers??[];
   return {family:x.rule.name,callee:x.dataFlow?.resolvedCallee,conditional:Boolean(x.dataFlow?.conditional),role:x.assessment,callers:cs.map(c=>({path:c.path,line:c.line,column:c.column}))}
 });
}
const callerSource={
 '12-01':[['entry.ts',"run('sha512')"]],
 '12-03':[['entry.ts',"run('sha512')"]],
 '12-05':[['entry.ts',"run('sha512')"],['entry.ts',"run('sha512')",1]],
 '12-06':[['entry.ts',"run('sha512')"]],
 '12-07':[['entry.ts',"a('sha512')"],['entry.ts',"a('sha512')",1],['entry.ts',"q();r()",0],['entry.ts',"r();\n",0]],
 '12-09':[['entry.ts','run(h)'],['entry.ts','run(h)',1]],
 '12-10':[['entry.ts','run(h)']],
 '12-11':[['entry.ts','run(alt)'],['entry.ts','run(n.createHash)']],
 '12-13':[['entry.ts',"alias('sha512')"]],
 '12-15':[['entry.ts',"alias('sha512')"]],
 '12-17':[['entry.ts','use(h)'],['entry.ts','wrap();']],
 '12-19':[['entry.ts',"cb('sha512')"],['entry.ts','wrap(use)']],
 '12-21':[['entry.ts',"box.run('sha512')"]],
 '12-23':[['entry.ts',"alias.run('sha512')"]],
 '12-25':[['entry.ts',"run('sha512')"]],
 '12-27':[['main.mjs',"run('sha512')"]],
 '12-29':[['entry.ts',"run('sha512')"]],
 '12-31':[['entry.ts',"alias('sha512')"]],
 '27-25':[['entry.ts','run(h)']],
 '27-26':[['entry.ts','run(h)']],
 '27-27':[['entry.ts',"go('sha512')"]]
};
function identity(files,[path,needle,n=0]){
 let at=-1;for(let i=0;i<=n;i++)at=files[path].indexOf(needle,at+1);
 if(at<0)throw Error("caller anchor absent "+needle);
 const prefix=files[path].slice(0,at);return {path,line:prefix.split('\n').length,column:prefix.split('\n').at(-1).length+1};
}
const normalize=arr=>JSON.stringify(arr.map(x=>[x.path,x.line,x.column]).sort());
const rows=[],seen=new Set(),offset={};
for(const {track,name,cases} of groups){
 const start=offset[track]??0;offset[track]=start+4;
 for(let i=0;i<4;i++){
  const id=track+'-'+String(start+i+1).padStart(2,'0'),facet=['canonical','counterexample','transfer','uncertainty'][i];
  if(requested.size&&!requested.has(id))continue;
  const c=cases[i],files={...c.files};
  // An unrelated, concrete positive remains present in the same input graph.
  // A distinct direct SHA-256 operation in the target preserves parse and local binding checks.
  files[c.path]+=(c.path.endsWith('.cjs')?"\nconst qsPeer=require('node:crypto').createHash;":"\nimport {createHash as qsPeer} from 'node:crypto';")+"\n"+S+"qsPeer('sha256');";
  // Unique source contents are enforced; duplicate cases must not be reported twice.
  const digest=createHash('sha256').update(JSON.stringify([c.path,Object.entries(files).sort()])).digest('hex');
  let state='partial',reason='',observed={};
  const expected={positive:c.expect,callee:c.callee,family:c.family,role:'inventory-only',count:c.count??null,conditional:c.conditional??null,issues:c.issues??[],rejected:c.rejected??[],sibling:'SHA-256 node:crypto.createHash inventory-only'};
  if(seen.has(digest)){rows.push({id,subject:name,facet,state:'partial',reason:'duplicate fixture withheld',fixtureDigest:digest,expected,observed});continue}seen.add(digest);
  try{
   const r=scan(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
   const file=r.files.find(f=>f.path===c.path);
   const hit=anchors(file,files[c.path],M),sibling=anchors(file,files[c.path],S);
   const issues=[...new Set(r.issues.map(x=>x.reason))].sort(),rejected=(c.rejected??[]).map(path=>r.files.find(f=>f.path===path)?.status);
   observed={status:file.status,limit:!!file.flowSummary?.limitReached,hit,sibling,issues,rejected};
   const authority=hit.length===1&&hit[0].callee===c.callee&&hit[0].family===c.family&&hit[0].role==='inventory-only';
   const expectedCallers=callerSource[id]?.map(x=>identity(files,x));if(expectedCallers)expected.callers=expectedCallers;
   const callerOk=c.count===undefined||(hit[0]?.callers.length===c.count&&expectedCallers&&normalize(hit[0].callers)===normalize(expectedCallers));
   const conditionalOk=c.conditional===undefined||hit[0]?.conditional===c.conditional;
   const peer=sibling.length===1&&sibling[0].callee===B&&sibling[0].family==='SHA-256'&&sibling[0].role==='inventory-only';
   const coverage=file.status==='parsed'&&!file.flowSummary?.limitReached&&(c.issues??[]).every(x=>issues.includes(x))&&rejected.every(x=>x==='parse-error');
   if(c.expect?authority&&callerOk&&conditionalOk:hit.length===0){
    if(peer&&coverage){
     if(facet==='uncertainty'&&!c.expect&&!c.issues?.length&&!issues.length){reason='withheld decisive input; no affirmative coverage reason emitted by native graph';}
     else state='pass';
    }else reason='required positive sibling or graph/parse coverage not established';
   }else if(hit.length&&(!c.expect||!authority||!callerOk||!conditionalOk)){state='fail';reason='unexpected definite authority/family/role or caller identity at marked site';}
   else reason='intended positive native authority not established';
  }catch(error){reason='runner exception: '+error.name;}
  rows.push({id,subject:name,facet,state,reason,fixtureDigest:digest,expected,observed});
 }
}
if(rows.length!==(requested.size||160)||[...requested].some(id=>!rows.some(row=>row.id===id)))throw Error('matrix size or unknown selected ID');
for(const row of rows)console.log(JSON.stringify(row));
process.exitCode=rows.every(x=>x.state==='pass')?0:2;
