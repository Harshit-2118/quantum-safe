import assert from 'node:assert/strict';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]??fileURLToPath(new URL('..',import.meta.url));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const tests=[
 ['ESC01-provider-prior',"const c=require('crypto'); c.createHash('sha256'); opaque(c); c.createHash('sha512');",['SHA-256']],
 ['ESC02-provider-alias',"const c=require('crypto'); const a=c; opaque(a); c.createHash('sha512');",[]],
 ['ESC03-snapshot-before',"const c=require('crypto'); const h=c.createHash; opaque(c); h('sha512');",['SHA-512']],
 ['ESC04-snapshot-after',"const c=require('crypto'); opaque(c); const h=c.createHash; h('sha512');",[]],
 ['ESC05-unrelated-provider',"const c=require('crypto'); const j=require('jws'); opaque(c); j.verify(x,y,z);",['Signature API']],
 ['ESC06-receiver-escape',"const c=require('crypto'); const h=c.createHash('sha256'); opaque(h); h.digest();",['SHA-256']],
 ['ESC07-receiver-unrelated',"const c=require('crypto'); const h=c.createHash('sha256'), j=c.createHash('sha512'); opaque(h); h.digest(); j.digest();",['SHA-256','SHA-512','SHA-512']],
 ['ESC08-receiver-namespace-mutation',"const c=require('crypto'); const h=c.createHash('sha256'); opaque(c); h.digest();",['SHA-256','SHA-256']],
 ['ESC09-webcrypto-subtle',"const c=require('crypto'); opaque(c.webcrypto.subtle); c.webcrypto.subtle.digest('SHA-256',d); c.createHash('sha512');",['SHA-512']],
 ['ESC10-literal-contained-escape',"const c=require('crypto'); opaque({c}); c.createHash('sha512');",[]],
 ['ESC11-branch-exclusive',"const c=require('crypto'); if(x)opaque(c); else c.createHash('sha512');",['SHA-512']],
 ['ESC12-branch-joined',"const c=require('crypto'); if(x)opaque(c); c.createHash('sha512');",[]],
 ['ESC13-function-local',"const c=require('crypto'); function a(){opaque(c); c.createHash('sha512')} function b(){c.createHash('sha256')}",['SHA-256']],
 ['ESC14-promisify-explicit',"const c=require('crypto'); const {promisify}=require('util'); const sign=promisify(c.sign); sign(a,b,cursor);",['Signature API']],
 ['ESC15-named-import',"import {createHash as h} from 'crypto'; opaque(h); h('sha512');",['SHA-512']],
 ['ESC16-foreign-receiver',"const c=require('crypto'); const h=other(); opaque(h); c.createHash('sha512');",['SHA-512']],
 ['ESC17-namespace-array',"const c=require('crypto'); opaque([c]); c.createHash('sha512');",[]],
 ['ESC18-direct-constructor-arg',"const c=require('crypto'); opaque(c.createHash('sha256'));",['SHA-256']],
 ['ESC19-namespace-wrapper',"const c=require('crypto'); const get=()=>c; opaque(get()); c.createHash('sha512');",[]],
 ['ESC20-local-namespace',"import * as b from './bridge.js'; opaque(b); b.h('sha256');",[],{modulePath:'main.js',moduleSources:new Map([['bridge.js',"export {createHash as h} from 'crypto';"]])}],
];
const rows=tests.map(([id,source,expected,options])=>{
 const r=scan(source,'javascript',options); const got=r.facts.map(f=>f.family);
 try{assert.deepEqual(got,expected);return{id,status:'pass',coverage:r.status,count:got.length};}
 catch{return{id,status:'fail',coverage:r.status,count:got.length,families:got};}
});
console.log(JSON.stringify({tests:rows,passed:rows.filter(x=>x.status==='pass').length,total:rows.length}));
process.exitCode=rows.some(x=>x.status==='fail')?1:0;
