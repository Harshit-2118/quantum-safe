import assert from 'node:assert/strict';
import {scanRecoveryJavaScript as recover} from '../src/lib/recovery-javascript.mjs';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {readCanonicalJavascriptHmac} from '../src/lib/hmac-source-evidence.ts';
import {auditFieldFinding} from '../src/lib/field-purpose.ts';
const cases=[];
function test(id,fn){try{cases.push({id,observed:fn(),state:'pass'})}catch(e){cases.push({id,observed:e.message.slice(0,200),state:'fail'})}}
const src="import {webcrypto as w} from 'node:crypto';\nconst key=await w.subtle.generateKey({name:'HMAC',hash:'SHA-256'},false,['sign','verify']);\nawait w.subtle.sign('HMAC',key,data);\nawait w.subtle.verify('HMAC',key,sig,data);";
test('minimal-typed-pair',()=>{
 const facts=annotateJavaScriptProject([{path:'inert.ts',source:src,findings:scanText(src,'inert.ts')}]).files[0].findings.filter(f=>f.dataFlow?.evidence?.some(e=>e.kind==='webcrypto-hmac-algorithm'));
 const observed=facts.map(f=>({family:f.rule.name,algorithm:f.dataFlow.algorithm,operation:f.dataFlow.operation,source:f.sourceContext.kind,role:readCanonicalJavascriptHmac(f)?.role,purpose:auditFieldFinding(f).reason,credit:auditFieldFinding(f).scoreCredit}));
 assert.deepEqual(observed.map(f=>[f.family,f.algorithm,f.operation,f.source,f.role,f.purpose,f.credit]),[
 ['HMAC-SHA256','HMAC-SHA256','symmetric-key-generation','resolved-call','mac-key-generation','authentication-purpose',0],
 ['HMAC-SHA256','HMAC-SHA256','signing','resolved-call','mac-signing','authentication-purpose',0],
 ['HMAC-SHA256','HMAC-SHA256','verification','resolved-call','mac-verification','authentication-purpose',0]]);
 return observed;
});
test('minimal-source-only-pair',()=>{
 const facts=recover(src,'typescript').facts.map(f=>({family:f.family,operation:f.operation,role:f.role,origin:f.origin,tier:f.evidenceTier,uncertainty:f.uncertainty}));
 assert.deepEqual(facts.map(f=>[f.operation,f.role]),[['key-generation','key-generation'],['mac','mac-signing'],['mac','mac-verification']]);
 assert.equal(facts[0].family,'HMAC-SHA256');assert(facts.slice(1).every(f=>['HMAC','HMAC-SHA256'].includes(f.family)));
 assert(facts.every(f=>f.origin==='call'&&f.tier==='source-only'&&f.uncertainty==='provider-runtime-unverified'));
 return facts;
});
test('hash-in-operation-dictionary-not-proof',()=>{
 const s="import {subtle as s} from 'node:crypto';s.sign({name:'HMAC',hash:'SHA-256'},unknownKey,data);s.verify({name:'HMAC',hash:'SHA-384'},unknownKey,sig,data)";
 const facts=recover(s,'javascript').facts.map(f=>[f.family,f.operation,f.role,f.evidenceTier]);
 assert.deepEqual(facts,[['HMAC','mac','mac-signing','source-only'],['HMAC','mac','mac-verification','source-only']]);return facts;
});
test('node-mac-not-signature',()=>{
 const s="import {createHmac} from 'node:crypto';createHmac('sha256',key).update(data).digest();";
 const facts=recover(s,'javascript').facts.sort((a,b)=>a.end-b.end).map(f=>[f.family,f.operation,f.role,f.origin]);
 assert.deepEqual(facts,[['HMAC-SHA256','mac','mac-configuration','configuration'],['HMAC-SHA256','mac','update','call'],['HMAC-SHA256','mac','mac','call']]);return facts;
});
console.log(JSON.stringify({cases,pass:cases.filter(x=>x.state==='pass').length,fail:cases.filter(x=>x.state==='fail').length}));process.exitCode=cases.some(x=>x.state==='fail')?1:0;
