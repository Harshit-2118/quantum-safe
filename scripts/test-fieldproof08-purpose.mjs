import {resolve,join} from 'node:path';import {pathToFileURL,fileURLToPath} from 'node:url';const root=resolve(process.argv[2]??fileURLToPath(new URL("../",import.meta.url)));const {auditFieldFinding}=await import(pathToFileURL(join(root,'src/lib/field-purpose.ts')).href);
const H='webcrypto-hmac-algorithm',K='webcrypto-hmac-key-provenance';const fact=(callee,operation,trace,rule='SHA-256',algorithmStatus='known-family')=>({rule:{name:rule},sourceContext:{kind:'resolved-call'},dataFlow:{resolvedCallee:callee,algorithm:rule,operation,algorithmStatus,method:'bounded-javascript-static-flow',evidence:trace.map(kind=>({kind,line:1}))}});
const cases=[
 ['FP08-HMAC-01',fact('webcrypto.subtle.generateKey','symmetric-key-generation',[H]),'authentication-purpose'],
 ['FP08-HMAC-02',fact('webcrypto.subtle.sign','signing',[H,K]),'authentication-purpose'],
 ['FP08-HMAC-03',fact('webcrypto.subtle.verify','verification',[H,K],'SHA-512'),'authentication-purpose'],
 ['FP08-HMAC-04',fact('webcrypto.subtle.sign','signing',[H]),'purpose-unresolved'],
 ['FP08-HMAC-05',fact('webcrypto.subtle.verify','verification',[K]),'purpose-unresolved'],
 ['FP08-HMAC-06',fact('webcrypto.subtle.sign','verification',[H,K]),'purpose-unresolved'],
 ['FP08-HMAC-07',fact('webcrypto.subtle.sign','signing',[H,K],'SHA-256','unresolved-key-type'),'purpose-unresolved'],
 ['FP08-HMAC-08',fact('webcrypto.subtle.sign','signing',['call-anchor'],'SHA-256'),'purpose-unresolved'],
 ['FP08-HMAC-09',fact('node:crypto.sign','signing',['call-anchor'],'Signature API'),'signature-purpose'],
 ['FP08-HMAC-10',fact('webcrypto.subtle.generateKey','symmetric-key-generation',['call-anchor'],'AES-GCM'),'encryption-purpose'],
 ['FP08-HMAC-11',fact('webcrypto.subtle.digest',undefined,['webcrypto-digest-algorithm']),'digest-purpose'],
 ['FP08-HMAC-12',{rule:{name:'SHA-256'},sourceContext:{kind:'comment'}},'reference-only']
];const rows=cases.map(([id,input,expected])=>{const a=auditFieldFinding(input);return {id,expected,actual:a.reason,scoreCredit:a.scoreCredit,runtimeEvidence:a.runtimeEvidence,pass:a.reason===expected&&a.scoreCredit===0&&a.runtimeEvidence==='not-collected'};});console.log(JSON.stringify({results:rows,pass:rows.filter(x=>x.pass).length,fail:rows.filter(x=>!x.pass).length}));process.exitCode=rows.some(x=>!x.pass)?1:0;
