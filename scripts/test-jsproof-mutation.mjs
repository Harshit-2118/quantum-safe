import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const c="const c=require('node:crypto'); ";
const h="const h=c.createHash('sha256'); ";
const cases=[
 ['JM01-object-target',c+"({x:c.createHash}=foreign); c.createHash('sha256');",[]],
 ['JM02-array-target',c+"[c.createHash]=foreign; c.createHash('sha256');",[]],
 ['JM03-nested-target',c+"({x:[c.createHash]}=foreign); c.createHash('sha256');",[]],
 ['JM04-default-target',c+"[c.createHash=foreign]=values; c.createHash('sha256');",[]],
 ['JM05-snapshot-before-destructure',c+"const h=c.createHash; ({x:c.createHash}=foreign); h('sha256');",['SHA-256']],
 ['JM06-unrelated-destructure',c+"({x:c.randomUUID}=foreign); c.createHash('sha256');",['SHA-256']],
 ['JM07-loop-of-target',c+"for(c.createHash of values){} c.createHash('sha256');",[]],
 ['JM08-loop-in-target',c+"for(c.createHash in values){} c.createHash('sha256');",[]],
 ['JM09-loop-body-target',c+"for(c.createHash of values){c.createHash('sha256')}",[]],
 ['JM10-loop-array-target',c+"for([c.createHash] of values){c.createHash('sha256')}",[]],
 ['JM11-loop-object-target',c+"for({x:c.createHash} of values){c.createHash('sha256')}",[]],
 ['JM12-loop-carried-write',c+"while(flag){c.createHash('sha256'); c.createHash=foreign}",[]],
 ['JM13-loop-carried-branch',c+"while(flag){if(x)c.createHash=foreign; else c.createHash('sha256')}",[]],
 ['JM14-loop-outer-carried',c+"while(flag){c.createHash('sha256'); while(x){c.createHash=foreign}}",[]],
 ['JM15-loop-snapshot',c+"const h=c.createHash; for(c.createHash of values){h('sha256')}",['SHA-256']],
 ['JM16-loop-unrelated',c+"for(c.randomUUID of values){c.createHash('sha256')}",['SHA-256']],
 ['JM17-loop-before-write',c+"c.createHash('sha256'); while(flag){c.createHash=foreign}",['SHA-256']],
 ['JM18-receiver-object-target',c+h+"({x:h.digest}=foreign); h.digest();",['SHA-256']],
 ['JM19-receiver-array-target',c+h+"[h.digest]=foreign; h.digest();",['SHA-256']],
 ['JM20-receiver-loop-target',c+h+"for(h.digest of values){h.digest()}",['SHA-256']],
 ['JM21-unrelated-receiver-target',c+h+"const i=c.createHash('sha256'); ({x:h.digest}=foreign); i.digest()",['SHA-256','SHA-256','SHA-256']],
 ['JM22-loop-carried-escape',c+"while(flag){c.createHash('sha256'); opaque(c)}",[]],
 ['JM23-loop-escape-snapshot',c+"const h=c.createHash; while(flag){h('sha256'); opaque(c)}",['SHA-256']],
 ['JM24-loop-receiver-escape',c+h+"while(flag){h.digest(); opaque(h)}",['SHA-256']],
 ['JM25-branch-exclusive-nonloop',c+"if(flag)c.createHash=foreign; else c.createHash('sha256');",['SHA-256']],
 ['JM26-inherited-prototype-destructure',c+"({x:c[unknown]}=foreign); c.createHash('sha256');",[]],
];
const tests=cases.map(([id,source,expected])=>{
 const r=scan(source,'javascript'),got=r.facts.map(f=>f.family);
 try{assert.deepEqual(got,expected);return{id,status:'pass',coverage:r.status,count:got.length};}
 catch{return{id,status:'fail',coverage:r.status,got};}
});
console.log(JSON.stringify({tests,passed:tests.filter(x=>x.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(x=>x.status==='fail')?1:0;
