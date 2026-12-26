import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const c="const c=require('node:crypto'); ";
const cases=[
 ['JC01-alias-called-poison',c+"const get=x=>c.createHash;const alias=get;function poison(){opaque(c)};poison();alias(0)('sha256')",[]],
 ['JC02-computed-called-poison',c+"const meth='create'+'Hash';function poison(){opaque(c)};poison();c[meth]('sha256')",[]],
 ['JC03-default-called-poison',"import c from './bridge.js';function poison(){opaque(c)};poison();c.createHash('sha256')",[],{modulePath:'main.js',moduleSources:new Map([['bridge.js',"export {default} from 'node:crypto';"]])}],
 ['JC04-snapshot-before-poison',c+"const h=c.createHash; function poison(){opaque(c)} poison(); h('sha256')",['SHA-256']],
 ['JC05-poison-after-operation',c+"function poison(){opaque(c)} c.createHash('sha256'); poison()",['SHA-256']],
 ['JC06-uninvoked-other-function',c+"function poison(){opaque(c)}; function good(){c.createHash('sha256')}",['SHA-256']],
 ['JC07-chained-call',c+"function poison(){opaque(c)} function a(){poison()} a(); c.createHash('sha256')",[]],
 ['JC08-function-alias-call',c+"const poison=()=>{opaque(c)};const p=poison;p();c.createHash('sha256')",[]],
 ['JC09-parameter-shadow-call',c+"function poison(){opaque(c)};function f(poison){poison(); c.createHash('sha256')} ",['SHA-256']],
 ['JC10-unrelated-provider',c+"const j=require('jws');function poison(){opaque(c)};poison();j.verify(t,'RS256',k)",['RSA']],
 ['JC11-exclusive-called-poison',c+"function poison(){opaque(c)};if(x)poison();else c.createHash('sha256')",['SHA-256']],
 ['JC12-joined-called-poison',c+"function poison(){opaque(c)};if(x)poison();c.createHash('sha256')",[]],
 ['JC13-captured-receiver',c+"const h=c.createHash('sha256');function poison(){opaque(h)};poison();h.digest()",['SHA-256']],
 ['JC14-other-receiver',c+"const h=c.createHash('sha256'),i=c.createHash('sha256');function poison(){opaque(h)};poison();i.digest()",['SHA-256','SHA-256','SHA-256']],
 ['JC15-nested-argument-poison',c+"function poison(){opaque(c)} const f=x=>c.createHash; f(poison())('sha256')",[]],
 ['JC16-recursive-call-cycle',c+"function a(){opaque(c);b()} function b(){a()} b(); c.createHash('sha256')",[]],
];
const tests=cases.map(([id,source,want,options])=>{const r=scan(source,'javascript',options),got=r.facts.map(f=>f.family);try{assert.deepEqual(got,want);return{id,status:'pass',coverage:r.status,count:got.length};}catch{return{id,status:'fail',coverage:r.status,got};}});
console.log(JSON.stringify({tests,passed:tests.filter(r=>r.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(r=>r.status==='fail')?1:0;
