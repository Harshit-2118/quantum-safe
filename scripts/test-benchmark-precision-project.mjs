import assert from 'node:assert/strict';
import {projectPrecision} from './benchmark-precision-project.mjs';
const p={id:'p',file:'f',start:0,end:2,anchorStart:0,anchorEnd:1,provider:'node:crypto',operation:'constant-time-compare',family:'constant-time comparison',evidenceTier:'source-only',raw:{nativeOperation:'comparison'},recommendation:{status:'none'}};
const r=predictions=>({recoveryVersion:1,predictions,files:[{id:'f',language:'python'}]});
const tests={
 'exact-closed-alias':()=>{let a=projectPrecision(r([p]));assert.equal(a.predictions[0].family,'constant-time-compare');assert.equal(a.precisionTransforms.length,1);assert.equal(a.predictions[0].raw.nativeFamily,p.family)},
 'hyphen-alias':()=>assert.equal(projectPrecision(r([{...p,family:'constant-time-comparison'}])).predictions[0].family,'constant-time-compare'),
 'unknown-not-promoted':()=>assert.deepEqual(projectPrecision(r([{...p,family:'Digest API'}])).predictions,[{...p,family:'Digest API'}]),
 'wrong-operation-unchanged':()=>assert.deepEqual(projectPrecision(r([{...p,operation:'digest'}])).predictions,[{...p,operation:'digest'}]),
 'bound-tier-unchanged':()=>assert.deepEqual(projectPrecision(r([{...p,evidenceTier:'bound-static'}])).predictions,[{...p,evidenceTier:'bound-static'}]),
 'raw-operation-required':()=>assert.deepEqual(projectPrecision(r([{...p,raw:{}}])).predictions,[{...p,raw:{}}]),
 'exact-site-authority':()=>{let a=projectPrecision(r([p])).predictions[0];for(let k of ['id','file','start','end','anchorStart','anchorEnd','provider','operation','evidenceTier','recommendation'])assert.deepEqual(a[k],p[k]);assert.equal(p.family,'constant-time comparison')},
 'duplicate-id-rejected':()=>assert.throws(()=>projectPrecision(r([p,p]))),
 'explicit-pyopenssl-package':()=>{const q={...p,provider:'OpenSSL.SSL',family:'TLS',operation:'tls-policy',origin:'configuration',raw:{nativeOperation:'tls-policy'}};const v=projectPrecision(r([q])).predictions[0];assert.equal(v.provider,'OpenSSL');assert.equal(v.raw.nativeProvider,'OpenSSL.SSL');assert.deepEqual([v.start,v.end,v.evidenceTier],[q.start,q.end,q.evidenceTier]);},
 'foreign-openssl-unchanged':()=>{const q={...p,provider:'other.OpenSSL.SSL',family:'TLS',operation:'tls-policy',origin:'configuration',raw:{nativeOperation:'tls-policy'}};assert.deepEqual(projectPrecision(r([q])).predictions,[q]);},
 'js-openssl-unchanged':()=>{const q={...p,provider:'OpenSSL.SSL',family:'TLS',operation:'tls-policy',origin:'configuration',raw:{nativeOperation:'tls-policy'}};assert.deepEqual(projectPrecision({...r([q]),files:[{id:'f',language:'javascript'}]}).predictions,[q]);},
 'unadmitted-prediction-rejected':()=>assert.throws(()=>projectPrecision(r([{...p,file:'not-admitted'}]))),
 'duplicate-files-rejected':()=>assert.throws(()=>projectPrecision({...r([p]),files:[{id:'f'},{id:'f'}]})),
 'wrong-version-rejected':()=>assert.throws(()=>projectPrecision({...r([p]),recoveryVersion:2})),
};
for(let [id,fn] of Object.entries(tests)){fn();console.log(id,'pass')}
