// Inert synthetic controls for digest parameter evidence and classifier boundaries.
// Native parser controls explicitly skip when the installed parser is absent.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {classifyNodeApi,nodeDigestParameterIndex} from '../src/lib/crypto-api.ts';
const req=createRequire(import.meta.url);
let pure=0;const results=[];
const passed=(id)=>results.push({id,status:"pass",fidelity:"native-pure-classifier"});
const parserIds=["signature","verification","direct-sign","direct-verify","hmac","pbkdf2","hkdf","raw-hash","shadowed","non-digest-argument","spread"];
for(const [callee,index] of Object.entries({createSign:0,createVerify:0,sign:0,verify:0,createHmac:0,hkdf:0,hkdfSync:0,pbkdf2:4,pbkdf2Sync:4})){
 assert.equal(nodeDigestParameterIndex(callee),index);pure++;passed("index-"+callee);
}
for(const callee of ['createHash','hash','scrypt','scryptSync','constructor','toString','__proto__','hasOwnProperty']){
 assert.equal(nodeDigestParameterIndex(callee),undefined);pure++;passed("non-index-"+callee);
}
for(const callee of ['constructor','toString','__proto__','hasOwnProperty','valueOf']){
 assert.equal(classifyNodeApi(callee,undefined),undefined);pure++;passed("prototype-"+callee);
}
assert.equal(classifyNodeApi('sign',undefined)?.operation,'signing');pure++;passed('ordinary-sign');
let available=true;
try{req.resolve('typescript')}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;available=false;}
if(!available){
 results.push(...parserIds.map(id=>({id,status:'skip',fidelity:'native-node-parser'})));
 console.log(JSON.stringify({pureClassifier:{pass:pure,fail:0},parser:{state:'skip',reason:'missing-typescript',nativeSemanticCredit:0},results}));process.exitCode=2;
}else{
 const {annotateSource}=await import('../src/lib/source-context.ts');
 const {scanText}=await import('../src/lib/scanner.ts');
 const bind='import * as c from "node:crypto";\n';
 const cases=[
  ['signature',bind+'c.createSign("RSA-SHA1");','SHA-1','Signature API'],
  ['verification',bind+'c.createVerify("RSA-SHA1");','SHA-1','Signature API'],
  ['direct-sign',bind+'c.sign("sha1", data, key);','SHA-1','Signature API'],
  ['direct-verify',bind+'c.verify("sha1", data, key, sig);','SHA-1','Signature API'],
  ['hmac',bind+'c.createHmac("sha1", key);','SHA-1','HMAC-SHA1'],
  ['pbkdf2',bind+'c.pbkdf2("pw", salt, 1000, 32, "sha1", cb);','SHA-1','PBKDF2 API'],
  ['hkdf',bind+'c.hkdf("sha1", ikm, salt, info, 32, cb);','SHA-1','HKDF API'],
 ];
 for(const [id,source,token,anchor] of cases){
   const r=annotateSource(source,'fixture.ts',scanText(source,'fixture.ts'));
   assert.equal(r.status,'parsed',id);
   const raw=r.findings.find(f=>f.rule.name===token);
   assert(raw,id);assert.equal(raw.assessment,'inventory-only',id);assert.equal(raw.sourceContext.kind,'reference',id);assert(!raw.dataFlow,id);
   assert.equal(r.findings.filter(f=>f.rule.name===anchor&&f.dataFlow).length,1,id);results.push({id,status:'pass',fidelity:'native-node-parser'});
 }
 for(const [id,source] of [
    ['raw-hash',bind+'c.createHash("sha1");'],
    ['shadowed',bind+'function f(c){c.createSign("RSA-SHA1");}'],
    ['non-digest-argument',bind+'c.sign("sha256", "sha1", key);'],
    ['spread',bind+'c.sign(...args, "sha1", key);']
 ]){
   const r=annotateSource(source,'fixture.ts',scanText(source,'fixture.ts'));
   assert.equal(r.status,'parsed',id);
   const raw=r.findings.find(f=>f.rule.name==='SHA-1');assert(raw,id);assert.notEqual(raw.sourceContext.kind,'reference',id);results.push({id,status:'pass',fidelity:'native-node-parser'});
 }
 console.log(JSON.stringify({pureClassifier:{pass:pure,fail:0},parser:{state:'pass',pass:cases.length+4},results}));
}
