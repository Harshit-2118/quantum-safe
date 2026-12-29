import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=resolve(process.argv[2]??fileURLToPath(new URL('..',import.meta.url)));
const {annotateSource}=await import(pathToFileURL(root+'/src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const p="import * as c from 'node:crypto'; ";
const rows=[];
const A=(id,source,want,path='main.ts')=>({id,files:{[path]:source},want});
const P=(id,lib,want,main="const a=require('./lib.cjs'); a.h('sha256')")=>({id,files:{'lib.cjs':lib,'main.cjs':main},want,project:true});
const C="const c=require('crypto'); ";
const sigP="import * as c from 'node:crypto'; import {promisify} from 'node:util'; ";
const S=(id,mid,want,computed=true)=>({...A(id,sigP+(computed?"const {['sign']:s}=c; ":"const {sign:s}=c; ")+mid+"const adapted=promisify(s); adapted(null,data,key)",want),needle:"(null,data,key)",rule:"Signature API",callee:"node:crypto.sign"});

const cases=[
A('COMPUTED-LITERAL',p+"const {['createHash']:h}=c; h('sha256')",1),
A('COMPUTED-NAMESPACE-STATIC',p+"const {createHash:h}=c; h('sha256')",1),
A('COMPUTED-NAMESPACE-SHADOW',p+"function f(c){const {['createHash']:h}=c;h('sha256')}",0),
A('COMPUTED-NAMESPACE-MUTATION',p+"const {['createHash']:h}=c; c.createHash=x; h('sha256')",0),
A('COMPUTED-NAMESPACE-DYNAMIC',p+"const {[unknown]:h}=c; h('sha256')",0),
A('COMPUTED-FALLBACK',p+"const {['createHash']:h=foreign}=c; h('sha256')",0),
A('COMPUTED-FOREIGN',"import * as c from './crypto'; const {['createHash']:h}=c; h('sha256')",0),
P('CJS-DIRECT-MEMBER',C+"module.exports.h=c.createHash",1),
P('CJS-EXPORTS-ALIAS',C+"const h=c.createHash; exports.h=h",1),
P('CJS-MODULE-BASE',C+"const h=c.createHash; module.exports.h=h",1),
P('CJS-NAMESPACE-SHADOW',"const c=foreign; module.exports.h=c.createHash",0),
P('CJS-MUTATION',C+"c.createHash=foreign; module.exports.h=c.createHash",0),
P('CJS-EXPORTS-REASSIGN',C+"exports=foreign; exports.h=c.createHash",0),
P('CJS-AMBIGUOUS-EXPORT',C+"exports.h=c.createHash; module.exports.h=c.createHash",0),
P('CJS-OPTIONAL-MEMBER',C+"module.exports.h=c?.createHash",0),
P('CJS-FUNCTION-SHADOW',C+"function h(exports){exports.h=c.createHash} exports.h=c.createHash",0),
P('CJS-TYPE-WRONG-ROOT',C+"module.exports.h=c.createHash",0,"const a=require('./other.cjs'); a.h('sha256')"),
P('CJS-DESTRUCTURE', "const {createHash:h}=require('crypto'); module.exports.h=h",1),
P('CJS-DESTRUCTURE-WRONG-PROVIDER', "const {createHash:h}=require('./crypto'); module.exports.h=h",0),
P('CJS-DESTRUCTURE-DEFAULT', "const {createHash:h=foreign}=require('crypto'); module.exports.h=h",0),
P('CJS-EXPORTS-DIRECT',C+"exports.h=c.createHash",1),
P('CJS-EXPORTS-UNDOCUMENTED-REFERENCE',C+"const e=exports; e.h=c.createHash; exports.h=c.createHash",0),
P('CJS-EXPORTS-MODULE-REASSIGN',C+"module.exports=foreign; exports.h=c.createHash",0),
P('CJS-DESTRUCTURE-REST', "const {createHash:h,...rest}=require('crypto'); module.exports.h=h",0),
P('CJS-DESTRUCTURE-DYNAMIC', "const {[key]:h}=require('crypto'); module.exports.h=h",0),
P('CJS-DESTRUCTURE-NAMESPACE-ESCAPE', "const c=require('crypto'); const {createHash:h}=c; opaque(c); module.exports.h=h",0),
P('CJS-COMPUTED-EXPORT',C+"exports[k]=c.createHash; exports.h=c.createHash",0),
P('CJS-DIRECT-FOREIGN', "const c=require('./foreign'); exports.h=c.createHash",0),
A('COMPUTED-TYPED',p+"const {[(('createHash' as const))]:h}=c; h('sha256')",1),
A('COMPUTED-EXPRESSION',p+"const {['create'+'Hash']:h}=c; h('sha256')",0),
A('COMPUTED-NAMESPACE-ESCAPE',p+"const {['createHash']:h}=c; opaque(c); h('sha256')",0),
A('COMPUTED-CONSTRUCTOR-ESCAPE',p+"const {['createHash']:h}=c; new Opaque(c); h('sha256')",0),
A('COMPUTED-TAGGED-ESCAPE',p+"const {['createHash']:h}=c; tag`${c}`; h('sha256')",0),
A('COMPUTED-YIELD-ESCAPE',p+"const {['createHash']:h}=c; function* f(){yield c}; h('sha256')",0),
A('COMPUTED-CONSTRUCTOR-UNRELATED',p+"const {['createHash']:h}=c; new Opaque(other); h('sha256')",1),
A('COMPUTED-TAGGED-UNRELATED',p+"const {['createHash']:h}=c; tag`${other}`; h('sha256')",1),
A('COMPUTED-YIELD-UNRELATED',p+"const {['createHash']:h}=c; function* f(){yield other}; h('sha256')",1),
A('LEGACY-CONSTRUCTOR-ESCAPE',p+"new Opaque(c); c.createHash('sha256')",0),
A('LEGACY-TAGGED-ESCAPE',p+"tag`${c}`; c.createHash('sha256')",0),
A('LEGACY-YIELD-ESCAPE',p+"function* f(){yield c}; c.createHash('sha256')",0),
A('LEGACY-CONSTRUCTOR-UNRELATED',p+"new Opaque(other); c.createHash('sha256')",1),
A('LEGACY-TAGGED-UNRELATED',p+"tag`${other}`; c.createHash('sha256')",1),
A('LEGACY-YIELD-UNRELATED',p+"function* f(){yield other}; c.createHash('sha256')",1),
S('COMPUTED-ADAPTED-SIGN','',1),
S('COMPUTED-ADAPTED-CONSTRUCTOR','new Opaque(s); ',0),
S('COMPUTED-ADAPTED-TAG','tag`${s}`; ',0),
S('COMPUTED-ADAPTED-YIELD','function* f(){yield s}; ',0),
S('LEGACY-ADAPTED-CONSTRUCTOR','new Opaque(s); ',0,false),
S('LEGACY-ADAPTED-TAG','tag`${s}`; ',0,false),
S('LEGACY-ADAPTED-YIELD','function* f(){yield s}; ',0,false),
S('COMPUTED-ADAPTED-CONSTRUCTOR-UNRELATED','new Opaque(other); ',1),
S('COMPUTED-ADAPTED-TAG-UNRELATED','tag`${other}`; ',1),
S('COMPUTED-ADAPTED-YIELD-UNRELATED','function* f(){yield other}; ',1),



A('CALLABLE-OBJECT-ASSERTION', "import {createHash as h} from 'node:crypto'; const d={key:h} as const; d.key('sha256')",1),
A('CALLABLE-OBJECT-SATISFIES', "import {createHash as h} from 'node:crypto'; const d={key:h} satisfies {key:unknown}; d.key('sha256')",1),
A('CALLABLE-OBJECT-PAREN', "import {createHash as h} from 'node:crypto'; const d={key:h}; (d).key('sha256')",1),
A('CALLABLE-OBJECT-COMPUTED', "import {createHash as h} from 'node:crypto'; const d={key:h}; d['key']('sha256')",1),
A('CALLABLE-OBJECT-UNKNOWN-GETTER', "import {createHash as h} from 'node:crypto'; const d={get key(){return h}}; d.key('sha256')",0),
A('CALLABLE-OBJECT-PROTOTYPE', "import {createHash as h} from 'node:crypto'; const d={key:h}; Object.setPrototypeOf(d,other); d.key('sha256')",0),
A('CALLABLE-OBJECT-REASSIGN', "import {createHash as h} from 'node:crypto'; const d={key:h}; d.key=foreign; d.key('sha256')",0),
A('CALLABLE-OBJECT-ALIAS', "import {createHash as h} from 'node:crypto'; const d={key:h}; const x=d; x.key=foreign; d.key('sha256')",0),
A('CALLABLE-OBJECT-ESCAPE', "import {createHash as h} from 'node:crypto'; const d={key:h}; opaque(d); d.key('sha256')",0),
A('CALLABLE-OBJECT-SPREAD', "import {createHash as h} from 'node:crypto'; const d={...other,key:h}; d.key('sha256')",0),
A('CALLABLE-OBJECT-DYNAMIC', "import {createHash as h} from 'node:crypto'; const d={key:h}; d[unknown]('sha256')",0),
A('CALLABLE-OBJECT-EXPORT', "import {createHash as h} from 'node:crypto'; export const d={key:h}; d.key('sha256')",0),
A('CALLABLE-OBJECT-FUNCTION', "import {createHash as h} from 'node:crypto'; const d={key:h}; function f(){d.key('sha256')}",0),
A('CALLABLE-OBJECT-OPTIONAL', "import {createHash as h} from 'node:crypto'; const d={key:h}; d.key?.('sha256')",0),
A('CALLABLE-OBJECT-LOCAL-FOREIGN', "const h=foreign; const d={key:h}; d.key('sha256')",0),
A('CALLABLE-OBJECT-SHADOW', "import {createHash as h} from 'node:crypto'; const d={key:h}; function f(d){d.key('sha256')}",0),
A('GENERIC-INSTANTIATION', "import {createHash as h} from 'node:crypto'; function id<T>(v:T){return v}; const identity=id<typeof h>; const d=identity(h); d('sha256')",1),
A('GENERIC-INSTANTIATION-SHADOW', "import {createHash as h} from 'node:crypto'; function id<T>(v:T){return v}; function f(id){const identity=id<typeof h>; const d=identity(h); d('sha256')}",0),
A('GENERIC-INSTANTIATION-REASSIGN', "import {createHash as h} from 'node:crypto'; function id<T>(v:T){return v}; let identity=id<typeof h>; identity=foreign; const d=identity(h); d('sha256')",0),
A('CALLABLE-OBJECT-PLAIN-JS', "import {createHash as h} from 'node:crypto'; const d={key:h}; d.key('sha256')",1,'main.js'),
A('CALLABLE-OBJECT-AS-INVALID-JS', "import {createHash as h} from 'node:crypto'; const d={key:h} as const; d.key('sha256')",0,'main.js'),
A('CALLABLE-OBJECT-NONNULL-INVALID-JS', "import {createHash as h} from 'node:crypto'; const d={key:h}; d!.key('sha256')",0,'main.js'),
A('GENERIC-INVALID-JS', "import {createHash as h} from 'node:crypto'; function id(v){return v}; const identity=id<typeof h>; const d=identity(h); d('sha256')",0,'main.js'),
A('CALLABLE-OBJECT-TYPE-ONLY', "import type {createHash as h} from 'node:crypto'; const d={key:h}; d.key('sha256')",0),
A('CALLABLE-OBJECT-UTF16-CRLF', "// inert 😀\r\nimport {createHash as h} from 'node:crypto';\r\nconst d={key:h}; /*😀*/ d.key('sha256')",1),
{...P('CJS-CTS-EXPORTS-DIRECT',C+"exports.h=c.createHash",1),files:{'lib.cts':C+"exports.h=c.createHash",'main.cts':"const a=require('./lib.cts'); a.h('sha256')"}},




];
for (const c of cases){
 const fs=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const result=c.project?annotateJavaScriptProject(fs):{files:fs.map(f=>({...annotateSource(f.source,f.path,f.findings),path:f.path})),issues:[]};
 const facts=result.files.flatMap(f=>f.findings.flatMap((x,i)=>x.dataFlow?[{path:f.path,rule:x.rule.name,callee:x.dataFlow.resolvedCallee,sourceSite:f.boundSourceSites?.find(s=>s.ordinal===i+1)}]:[]));
 // Independent lexical anchor expectation for these deliberately small
 // inert fixtures. Count UTF-16 columns using JS source indices, including
 // the astral/CRLF control; do not reconstruct unnamed public mappings.
 const needle=c.needle??"('sha256')";
 const target=Object.entries(c.files).find(([name,source])=>name.startsWith('main.')&&source.includes(needle));
 const src=target?.[1]??'',arg=src.lastIndexOf(needle);
 let start=src.lastIndexOf(';',arg)+1;
 while(start<arg){
   if(/\s/.test(src[start])){start++;continue}
   if(src.startsWith('/*',start)){const end=src.indexOf('*/',start+2);if(end>=0){start=end+2;continue}}
   break;
 }
 const preceding=src.slice(0,start).split(/\r\n|\r|\n/),expectedAnchor={line:preceding.length,column:preceding.at(-1).length+1};
 const actual=facts.length;const pass=actual===c.want&&facts.every(f=>f.path===target?.[0]&&f.rule===(c.rule??'SHA-256')&&f.callee===(c.callee??'node:crypto.createHash')&&f.sourceSite?.line===expectedAnchor.line&&f.sourceSite?.column===expectedAnchor.column);
 rows.push({id:c.id,want:c.want,actual,pass,...(actual?{facts,expectedAnchor}:{}),issues:result.issues.map(i=>i.reason)});
}
console.log(JSON.stringify({rows,pass:rows.filter(x=>x.pass).length,total:rows.length}));
process.exitCode=rows.some(r=>!r.pass)?1:0;
