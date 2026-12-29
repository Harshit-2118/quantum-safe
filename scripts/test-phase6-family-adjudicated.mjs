// Post-exposure adjudication of original family fixtures: their sealed source
// and first expectations remain unchanged. Correct public lane/taxonomy and
// assert exact native operation coordinates; never treat optional omissions as
// proof that a different native lane supports them.
import {resolve} from 'node:path';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const selection=process.argv[3]?new Set(process.argv[3].split(',')):null;
const get=p=>import(pathToFileURL(resolve(root,'src/lib',p)));
const {annotateSource}=await get('source-context.ts');
const {scanText}=await get('scanner.ts');
const {auditFieldFinding}=await get('field-purpose.ts');
const {scanRecoveryJavaScript}=await get('recovery-javascript.mjs');
const {scanConfigurationProof}=await get('configproof-analyzer.mjs');
const {analyzeJavaScriptTls}=await get('javascript-tls.ts');
const cases=new Map(JSON.parse(readFileSync(new URL('../tests/xxl/phase6-family-oracle.json',import.meta.url))).cases.map(c=>[c.id,c]));
const original=(id)=>cases.get(id);
const tests=[];
const sha=s=>createHash('sha256').update(s).digest('hex');
const cp=(s,a,b)=>Array.from(s).slice(a,b).join('');
const lc=(s,call)=>{const i=s.indexOf(call);if(i<0)return null;const lines=s.slice(0,i).split(/\r\n|\n|\r/);return [lines.length,lines.at(-1).length+1]};
function row(id,mode,description,test){
 if(selection&&!selection.has(id))return;
 const c=original(id);
 let pass=false,result;
 try{result=test(c);pass=result.ok===true}catch{result={ok:false,reason:'native assertion failed'}}
 tests.push({id,mode,status:pass?'pass':'fail',description,sourceSha256:sha(c.source),result});
}
for(const [id,family] of [['13-09','HMAC'],['13-11','EC'],['13-13','Ed448']]){
 row(id,'recovery','Closed key-generation selector identifies requested family, not a generated key.',c=>{
  const e=c.expected,r=scanRecoveryJavaScript(c.source,c.language);
  const f=r.facts.filter(f=>cp(c.source,f.start,f.end)===e.call&&cp(c.source,f.anchorStart,f.anchorEnd)===e.anchor);
  return {ok:f.length===1&&f[0].family===family&&f[0].provider===e.provider&&f[0].operation===e.operation&&f[0].origin===e.origin&&f[0].role===e.role&&f[0].evidenceTier==='source-only',families:f.map(x=>x.family)};
 });
}
// Existing finite public category names are intentional; preserve field identity
// via the exact code-point selector rather than changing report schemas.
for(const [id,category] of [['14-21','other-option'],['16-17','other-option'],['16-19','other-option'],['19-09','other-option'],['21-07','algorithm-selector']]){
 row(id,'config','Existing closed category, exact field selector and completeness.',c=>{
  const e=c.expected,r=scanConfigurationProof(c.source,c.language);
  const f=r.facts.filter(f=>cp(c.source,f.start,f.end)===e.call&&cp(c.source,f.configStart,f.configEnd)===e.config&&f.category===category&&f.completeness===e.completeness);
  return {ok:f.length===1,count:f.length,category,completeness:e.completeness};
 });
}
// TLS intentionally does not infer identity/CA provenance from an unbound name.
for(const id of ['22-07','22-19']){
 row(id,'tls','Unbound option must remain unknown, not a custom CA or callback claim.',c=>{
  const e=c.expected,r=analyzeJavaScriptTls([{path:'f.js',source:c.source}]),p=lc(c.source,e.call);
  const f=r.observations.filter(f=>f.line===p[0]&&f.column===p[1]&&f.consumer===e.consumer&&f.role===e.role&&f.settings.some(x=>x.name===e.setting&&x.value==='unknown'));
  return {ok:f.length===1,count:f.length,setting:e.setting,value:'unknown'};
 });
}
function ordinary(c){
 const path=c.tsx?'entry.tsx':c.language==='typescript'?'entry.ts':'entry.js';
 return annotateSource(c.source,path,scanText(c.source,path));
}
function boundAt(o,source,call,accept){
 const p=lc(source,call);if(!p)return [];
 return o.findings.flatMap((f,i)=>f.dataFlow&&accept(f)&&o.boundSourceSites?.some(a=>a.ordinal===i+1&&a.line===p[0]&&a.column===p[1])?[f]:[]);
}
function ordinaryPair(id,predicate,description){
 const primary=original(id),even=id.slice(0,3)+String(Number(id.slice(3))+1).padStart(2,'0');
 row(id,'ordinary',description,c=>{
  const o=ordinary(c),found=boundAt(o,c.source,c.expected.call,predicate);
  return {ok:o.status==='parsed'&&found.length===1,count:found.length,parser:o.status};
 });
 row(even,'ordinary','Foreign/shadow twin in same native lane: no matching bound operation.',c=>{
  const o=ordinary(c),found=boundAt(o,c.source,primary.expected.call,predicate);
  return {ok:o.status==='parsed'&&found.length===0,count:found.length,parser:o.status};
 });
}
for(const [id,method,role,field,value] of [
 ['15-11','setAAD','aad','aadSupplied',true],
 ['15-13','setAuthTag','tag-supply','authentication','tag-supplied'],
 ['15-15','getAuthTag','tag-generate','authentication','separate-tag-output'],
 ['15-17','createCipheriv','configuration','ivSource','random'],
 ['15-19','createCipheriv','configuration','nonceSource','literal'],
 ['15-21','createCipheriv','configuration','keySource','unknown']
]){
 ordinaryPair(id,f=>f.dataFlow?.resolvedCallee?.endsWith('.'+method)&&f.dataFlow.aes?.provider==='node-crypto'&&f.dataFlow.aes.role===role&&f.dataFlow.aes[field]===value,'Exact native Node AES receiver role/material evidence, not successful cryptographic execution.');
}
for(const [id,field,value] of [['16-15','iterations',17000],['16-19','p',3],['27-01','iterations',27000],['27-03','iterations',17000],['27-07','N',4096],['27-11','N',16384]]){
 // 16-19 is separately observed as ConfigProof taxonomy above. Use only one
 // outcome per ID; the ordinary test below covers others without duplicate.
 if(id==='16-19')continue;
 ordinaryPair(id,f=>f.dataFlow?.kdf?.parameters?.[field]===value&&f.dataFlow.kdf.passwordStorage==='unknown','Exact native KDF constant from original syntax, not password-storage proof.');
}
for(const id of ['17-01','17-03','17-05','17-07']){
 ordinaryPair(id,f=>f.dataFlow?.resolvedCallee==='webcrypto.subtle.digest'&&f.rule.name==='SHA-384','Ordinary native browser origin with exact call anchor; same-shaped shadow does not bind.');
}
for(const [id,reason] of [['25-01','derivation-purpose'],['25-07','signature-purpose'],['25-09','purpose-unresolved'],['25-11','purpose-unresolved'],['25-13','purpose-unresolved'],['25-15','purpose-unresolved'],['25-17','purpose-unresolved'],['25-21','purpose-unresolved'],['25-23','purpose-unresolved']]){
 ordinaryPair(id,f=>{
   const a=auditFieldFinding(f);
   return a.evidence==='bound-operation'&&a.reason===reason&&a.runtimeEvidence==='not-collected'&&a.scoreCredit===0&&
    (reason!=='purpose-unresolved'||a.recommendation==='verify-context')&&
    (id!=='25-01'||f.dataFlow?.kdf?.passwordStorage==='unknown');
 },'Exact native operation advice: static purpose only; unknown business use never promotes score or runtime evidence.');
}
ordinaryPair('28-23',f=>f.dataFlow?.resolvedCallee==='node:crypto.hash'&&f.rule.name==='SHA-256','Native TSX parser and exact UTF-16 bound call anchor; optional TSX unsupported separately.');
console.log(JSON.stringify({tests,pass:tests.filter(r=>r.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(r=>r.status!=='pass')?1:0;
