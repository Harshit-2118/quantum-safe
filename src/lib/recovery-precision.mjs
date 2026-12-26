// Opt-in precision view over actual source-only native facts. All coordinate
// units refer to the exact admitted UTF-8 bytes; no source text or values
// exported. Package normalization is provenance, not runtime binding.
import {collectRecoveryFacts,restrictRecoveryReport,RECOVERY_LIMITS} from './recovery-inventory.mjs';
import {createHash} from 'node:crypto';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function coordinateIndex(source){
 if(typeof source!=='string'||Buffer.byteLength(source,'utf8')>RECOVERY_LIMITS.fileBytes)throw Error('invalid-coordinate-source');
 if(Buffer.from(source,'utf8').toString('utf8')!==source)throw Error('invalid-coordinate-source');
 const len=Array.from(source).length,byte=new Uint32Array(len+1),utf16=new Uint32Array(len+1),line=new Uint32Array(len+1),column=new Uint32Array(len+1);
 let cp=0,u=0,b=0,l=1,col=1;
 for(const s of source){byte[cp]=b;utf16[cp]=u;line[cp]=l;column[cp]=col;cp++;u+=s.length;b+=Buffer.byteLength(s);if(s==='\n'){l++;col=1;}else col+=s.length;}
 byte[cp]=b;utf16[cp]=u;line[cp]=l;column[cp]=col;
 const point=n=>{if(!Number.isSafeInteger(n)||n<0||n>len)throw Error('invalid-coordinate');return {codepoint:n,utf8:byte[n],utf16:utf16[n],line:line[n],column:column[n]};};
 const span=(a,z)=>{if(!Number.isSafeInteger(a)||!Number.isSafeInteger(z)||a>=z)throw Error('invalid-span');return {start:point(a),end:point(z)};};
 return {point,span,length:len};
}
// Exact package root correspondence, not an arbitrary alias table. A literal
// internal module request is NOT proof of a runtime built-in caller/owner.
export function precisionOrigin(f,language){
 const packageProvider=language==='python'&&f.provider==='OpenSSL.SSL'&&['tls-policy','certificate','certificate-validation','configuration'].includes(f.operation)?'OpenSSL':f.provider;
 const comparable=['constant-time comparison','constant-time-comparison','constant-time-compare'].includes(f.family)&&['comparison','constant-time-compare'].includes(f.operation);
 return {lexicalProvider:f.provider,canonicalProvider:packageProvider,
   packageMapping:packageProvider!==f.provider?'explicit-pyopenssl-package-root':'identity',
   providerEvidence:f.provider.startsWith('internal/crypto/')?'literal-module-request':f.explanation==='Exact admitted re-export chain and provider API syntax; no execution or effective protection claim.'?'admitted-explicit-reexport':'recognized-source-owner',
   canonicalFamily:comparable?'constant-time-compare':f.family,
   canonicalOperation:comparable?'constant-time-compare':f.operation,
   evidenceTier:'source-only',runtimeOwnership:'not-established'};
}
export async function collectPrecisionFacts(entries,options={}){
 const report=await collectRecoveryFacts(entries,options);
 const inputs=new Map(entries.map(e=>[e.id,e]));
 return {version:2,mode:report.mode,scope:'local-source-precision',files:report.files.map(f=>{
  const entry=inputs.get(f.id);if(!entry||sha(entry.source)!==f.sha256)throw Error('source-identity');
  const idx=coordinateIndex(entry.source);
  return {...f,facts:f.facts.map(o=>{
   if(o.start>o.anchorStart||o.anchorEnd>o.end)throw Error('anchor-outside-operation');
   return {...o,provenance:precisionOrigin(o,f.language),coordinates:{operation:idx.span(o.start,o.end),selector:idx.span(o.anchorStart,o.anchorEnd)}};
  })};
 })};
}
export function restrictPrecisionReport(report){
 if(report?.version!==2||report.scope!=='local-source-precision'||!Array.isArray(report.files))throw Error('invalid-precision-report');
 // Reuse the closed v1 metadata validator before constructing any groups.
 restrictRecoveryReport({version:1,scope:'local-source-only',mode:report.mode,files:report.files});
 const groups=new Map(),statuses={};let total=0;
 for(const f of report.files){statuses[f.status]=(statuses[f.status]??0)+1;
  for(const fact of f.facts){
   // Derive from actual v1 metadata, do not trust a supplied provenance object.
   const p=precisionOrigin(fact,f.language);
   if(JSON.stringify(p)!==JSON.stringify(fact.provenance))throw Error('contradictory-provenance');
   const key=JSON.stringify([f.language,p.lexicalProvider,p.canonicalProvider,p.canonicalFamily,p.canonicalOperation,fact.role,fact.origin]);
   if(++total>RECOVERY_LIMITS.reportFacts)throw Error('precision-limit');
   groups.set(key,(groups.get(key)??0)+1);
  }
 }
 return {version:2,mode:report.mode,scope:'restricted-source-precision',files:report.files.length,statuses,groups:[...groups].sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0).map(([k,count])=>{const [language,lexicalProvider,canonicalProvider,family,operation,role,origin]=JSON.parse(k);return {language,lexicalProvider,canonicalProvider,family,operation,role,origin,count};})};
}
