// Opt-in, non-authoritative source inventory. Never infer runtime deployment,
// migration credit or cryptographic protection from syntax. No label inputs.
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {isAbsolute} from 'node:path';

export const RECOVERY_VERSION=1;
export const RECOVERY_LIMITS=Object.freeze({files:128,fileBytes:1024*1024,totalBytes:16*1024*1024,factsPerFile:4096,workerMs:15000,reportFacts:16000});
const sha=s=>createHash('sha256').update(s).digest('hex');
const safeText=v=>typeof v==='string'&&v.length>0&&v.length<=120&&/^[\x20-\x7e]+$/.test(v);
const idToken=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(v);
const relativePath=v=>typeof v==='string'&&v.length<=1024&&!v.includes('\\')&&!v.includes('\0')&&!isAbsolute(v)&&!v.includes(':')&&v.split('/').every(p=>p&&p!=='.'&&p!=='..');
const sorted=(a,b)=>a<b?-1:a>b?1:0;
const fields=['provider','family','operation','role','evidenceTier','origin','uncertainty','explanation'];
const statuses=new Set(['parsed','partial','rejected','unsupported','unavailable']);
const declaration=p=>/\.d\.[cm]?ts$/i.test(p);
export const recoveryLanguage=p=>/\.py$/i.test(p)?'python':/\.(?:[cm]?ts|tsx)$/i.test(p)?'typescript':/\.(?:[cm]?js|jsx)$/i.test(p)?'javascript':'unsupported';
const acceptedOrigins=new Set(['call','configuration','declaration']);
// Restricted outputs expose only closed product vocabulary, not arbitrary
// strings that a supplied report (or malformed worker) could smuggle.
const vocab = {
 provider:new Set(('django.utils.crypto django.core.signing django.contrib.auth.hashers mitmproxy.net.tls mitmproxy.proxy.layers.quic cryptography.x509 argon2 bcrypt secrets os hmac hashlib ssl OpenSSL.SSL OpenSSL requests urllib3 node:crypto webcrypto jws jsonwebtoken jose '+
 'internal/crypto/rsa internal/crypto/ec internal/crypto/cfrg internal/crypto/mac internal/crypto/aes internal/crypto/chacha20_poly1305 internal/crypto/ml_dsa internal/crypto/ml_kem internal/crypto/kem_hybrids internal/crypto/diffiehellman internal/crypto/hkdf internal/crypto/pbkdf2 internal/crypto/argon2 internal/crypto/keys internal/crypto/hash internal/crypto/random internal/crypto/util internal/crypto/webcrypto_util').split(' ')),
 operation:new Set('digest mac kdf signing verification password-hashing password-hash password-verification randomness comparison constant-time-compare tls-policy configuration key-import key-export key-generation key-wrap key-unwrap signature cipher encryption decryption certificate certificate-validation key-exchange key-agreement key-management encapsulate decapsulate token-decoding'.split(' ')),
 role:new Set(('generation verification signing mac derivation digest-configuration context-construction minimum-version maximum-version verification-options key-exchange-configuration hostname-verification cipher-configuration options trust-configuration certificate-loading key-loading alpn-configuration keylog-configuration server-name-configuration client-configuration server-configuration configuration mac-configuration signature-configuration verification-configuration comparison private-key-import public-key-import secret-key-import key-generation key-derivation digest update key-import key-export key-wrap key-unwrap sign-or-verify cipher-or-wrap encryption decryption creation finalization import export key-type-check key-preparation key-usage-validation key-validation algorithm-validation key-length-validation algorithm-allowlist trust-configuration-read keylog-configuration-read mac-signing mac-verification encapsulation decapsulation token-decoding').split(' ')),
 family:new Set(['CSPRNG','HMAC','PBKDF2','password-hash','constant-time-comparison','constant-time comparison','constant-time-compare','scrypt','unknown','MD5','SHA-1','SHA-224','SHA-256','SHA-384','SHA-512','SHA3-224','SHA3-256','SHA3-384','SHA3-512','BLAKE2b','BLAKE2s','TLS','TLS/QUIC','X.509','Digest API','Signature API','Key API','Cipher API','KDF API','Crypto API','HKDF','RSA','RSA-PSS','RSA-OAEP','EC','CFRG','EdDSA','Ed25519','Ed448','ECDSA','ECDH','X25519','X448','AES','AES-GCM','AES-CBC','AES-CTR','AES-KW','ChaCha20-Poly1305','ML-DSA','ML-DSA-65','ML-KEM','ML-KEM-768','Hybrid KEM','Argon2','Argon2id','bcrypt','MAC','KMAC','HMAC-MD5','HMAC-SHA1','HMAC-SHA224','HMAC-SHA256','HMAC-SHA384','HMAC-SHA512','HMAC-SHA3-224','HMAC-BLAKE2b','HMAC-BLAKE2s','HMAC-SHA3-256','HMAC-SHA3-384','HMAC-SHA3-512'])
};
const knownGroup=g=>['python','javascript','typescript'].includes(g.language)&&acceptedOrigins.has(g.origin)&&['provider','family','operation','role'].every(k=>vocab[k].has(g[k]));
function checkRestricted(r){
 if(r?.version!==1||r.scope!=='restricted-source-only'||!['project','isolated'].includes(r.mode)||!Number.isSafeInteger(r.files)||r.files<1||r.files>RECOVERY_LIMITS.files||!r.statuses||!Array.isArray(r.groups)||r.groups.length>RECOVERY_LIMITS.reportFacts)throw Error('invalid-restricted-report');
 const seen=new Set();let total=0;
 if(Object.entries(r.statuses).some(([s,n])=>!statuses.has(s)||!Number.isSafeInteger(n)||n<0)||Object.values(r.statuses).reduce((a,b)=>a+b,0)!==r.files)throw Error('invalid-restricted-coverage');
 for(const g of r.groups){
  const k=JSON.stringify([g.language,g.provider,g.family,g.operation,g.role,g.origin]);
  if(!knownGroup(g)||seen.has(k)||!Number.isSafeInteger(g.count)||g.count<1||(total+=g.count)>RECOVERY_LIMITS.reportFacts)throw Error('invalid-restricted-group');
  seen.add(k);
 }
 return r;
}
function checkedFact(f,entry,length,hash){
 if(!f||typeof f!=='object'||Array.isArray(f)||fields.some(k=>!safeText(f[k]))||f.evidenceTier!=='source-only'||!acceptedOrigins.has(f.origin))throw Error('invalid-fact');
 const {start,end,anchorStart,anchorEnd}=f;
 if(![start,end,anchorStart,anchorEnd].every(Number.isSafeInteger)||start<0||start>=end||end>length||anchorStart<start||anchorEnd>end||anchorStart>=anchorEnd)throw Error('invalid-span');
 if(!knownGroup({...f,language:entry.language}))throw Error('unknown-fact-taxonomy');
 const out={start,end,anchorStart,anchorEnd};for(const k of fields)out[k]=f[k];
 // Only stable, source-local operation identity; caller-supplied file IDs and
 // absolute root paths never affect it. Project labels are not input.
 out.id='rec1-'+sha(JSON.stringify([entry.group??"root",entry.path,hash,start,end,anchorStart,anchorEnd,f.provider,f.family,f.operation,f.role,f.origin])).slice(0,40);
 return out;
}
function boundedResult(r,entry,length,hash){
 if(!r||!statuses.has(r.status)||!Array.isArray(r.reasons)||r.reasons.length>64||r.reasons.some(x=>!safeText(x))||!Array.isArray(r.facts)||r.facts.length>RECOVERY_LIMITS.factsPerFile)throw Error('invalid-worker-result');
 if(['rejected','unsupported','unavailable'].includes(r.status)&&r.facts.length)throw Error('invalid-worker-result');
 const seen=new Set(),facts=[];
 for(const f of r.facts){const x=checkedFact(f,entry,length,hash);if(seen.has(x.id))continue;seen.add(x.id);facts.push(x);}
 facts.sort((a,b)=>a.start-b.start||a.end-b.end||sorted(a.id,b.id));
 return {status:r.status,reasons:[...new Set(r.reasons)].sort(sorted),facts};
}
function runPython(entry,python){
 if(!python||!isAbsolute(python))return {status:'unavailable',reasons:['python-syntax-unavailable'],facts:[]};
 const p=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./recovery-python.py',import.meta.url))],{input:JSON.stringify({source:entry.source}),encoding:'utf8',timeout:RECOVERY_LIMITS.workerMs,maxBuffer:8*1024*1024,windowsHide:true});
 if(p.error||p.status!==0)return {status:'partial',reasons:[p.error?.code==='ETIMEDOUT'?'python-worker-timeout':'python-worker-failed'],facts:[]};
 try{return JSON.parse(p.stdout);}catch{return {status:'partial',reasons:['python-worker-invalid-json'],facts:[]};}
}
export async function collectRecoveryFacts(entries,{python,mode='isolated'}={}){
 if(!Array.isArray(entries)||!entries.length||entries.length>RECOVERY_LIMITS.files||!['isolated','project'].includes(mode))throw Error('invalid-admission');
 let bytes=0;const ids=new Set(),paths=new Set();
 const prepared=entries.map(e=>{
   if(!e||!idToken(e.id)||ids.has(e.id)||!relativePath(e.path)||typeof e.source!=='string'||!idToken(e.group??'root'))throw Error('invalid-admission');
   const pkey=(e.group??'root')+'\0'+e.path.toLowerCase();if(paths.has(pkey))throw Error('duplicate-path');
   const language=recoveryLanguage(e.path);if(e.language&&e.language!==language)throw Error('language-mismatch');
   const n=Buffer.byteLength(e.source,'utf8');if(n>RECOVERY_LIMITS.fileBytes||(bytes+=n)>RECOVERY_LIMITS.totalBytes)throw Error('input-limit');
   if(Buffer.from(e.source,'utf8').toString('utf8')!==e.source)throw Error('invalid-unicode');
   paths.add(pkey);ids.add(e.id);return {...e,language,sha256:sha(e.source)};
 });
 const files=[];let total=0,js;
 const groups=new Map();
 if(mode==='project')for(const e of prepared){
   const g=e.group??'root';if(!groups.has(g))groups.set(g,new Map());
   if(e.language==='javascript'||e.language==='typescript')groups.get(g).set(e.path,e.source);
 }
 for(const e of prepared){
   let r;
   if(declaration(e.path))r={status:'parsed',reasons:['declaration-only-no-execution'],facts:[]};
   else if(e.language==='python')r=runPython(e,python);
   else if(['javascript','typescript'].includes(e.language)){
     try{js??=(await import('./recovery-javascript.mjs')).scanRecoveryJavaScript;r=await js(e.source,e.language,{declaration:false,...(mode==='project'?{moduleSources:groups.get(e.group??'root'),modulePath:e.path}:{})});}
     catch{r={status:'unavailable',reasons:['native-typescript-parser-unavailable-or-failed'],facts:[]};}
   } else r={status:'unsupported',reasons:['language-unsupported'],facts:[]};
   let checked;try{checked=boundedResult(r,e,Array.from(e.source).length,e.sha256);}
   catch{checked={status:'partial',reasons:['source-worker-contract-rejected'],facts:[]};}
   if((total+=checked.facts.length)>RECOVERY_LIMITS.reportFacts)throw Error('report-fact-limit');
   // Only exact named ESM re-export chains may be followed in an admitted root.
   // Do not infer a complete graph or equate syntax parse with complete coverage.
   // Preserve native per-file status, explicitly disclose project incompleteness.
   if(mode==='project'&&checked.status==='parsed'){checked.status='partial';checked.reasons=[...checked.reasons,'project-cross-file-authority-bounded'].sort(sorted);}
   files.push({id:e.id,path:e.path,language:e.language,sha256:e.sha256,...checked});
 }
 return {version:RECOVERY_VERSION,mode,scope:'local-source-only',files};
}
export function restrictRecoveryReport(report){
 if(report?.version!==1||report.scope!=='local-source-only'||!Array.isArray(report.files))throw Error('invalid-report');
 const statuses={},groups=new Map();
 for(const f of report.files){
   statuses[f.status]=(statuses[f.status]??0)+1;
   for(const fact of f.facts){
    // Fixed extractor taxonomy only. Never include paths, digests, site IDs,
    // coordinates, reasons, explanations, values or source in restricted mode.
    const key=JSON.stringify([f.language,fact.provider,fact.family,fact.operation,fact.role,fact.origin]);
    groups.set(key,(groups.get(key)??0)+1);
   }
 }
 return checkRestricted({version:RECOVERY_VERSION,mode:report.mode,scope:'restricted-source-only',files:report.files.length,statuses,groups:[...groups].sort((a,b)=>sorted(a[0],b[0])).map(([k,count])=>{const [language,provider,family,operation,role,origin]=JSON.parse(k);return {language,provider,family,operation,role,origin,count};})});
}
export function compareRecoveryReports(before,after){
 checkRestricted(before);checkRestricted(after);
 if(before?.scope!=='restricted-source-only'||after?.scope!=='restricted-source-only'||before.version!==1||after.version!==1||before.mode!==after.mode)throw Error('incomparable-reports');
 const key=g=>JSON.stringify([g.language,g.provider,g.family,g.operation,g.role,g.origin]);
 const a=new Map(before.groups.map(g=>[key(g),g.count])),b=new Map(after.groups.map(g=>[key(g),g.count]));
 const groups=[...new Set([...a.keys(),...b.keys()])].sort(sorted).filter(k=>(a.get(k)??0)!==(b.get(k)??0)).map(k=>{const [language,provider,family,operation,role,origin]=JSON.parse(k);return{language,provider,family,operation,role,origin,before:a.get(k)??0,after:b.get(k)??0};});
 return {version:1,scope:'source-only-comparison',mode:before.mode,comparableCoverage:before.files===after.files&&before.statuses.parsed===before.files&&after.statuses.parsed===after.files,direction:'not-a-security-assessment',groups};
}

// The native CBOM's asset semantics cannot express unbound syntax without
// promoting it to a component. Export a separate explicitly source-only
// provenance graph. Edges are generated from source-local containment only.
export function makeRecoveryGraph(report){
 if(report?.version!==1||report.scope!=='local-source-only'||!Array.isArray(report.files))throw Error('invalid-graph-source');
 const fileIds=new Set(),operationIds=new Set(),files=[],operations=[],edges=[];
 for(const f of report.files){
   if(!idToken(f.id)||fileIds.has(f.id)||!Array.isArray(f.facts))throw Error('invalid-graph-file');
   fileIds.add(f.id);files.push({id:f.id,language:f.language,status:f.status});
   for(const o of f.facts){
     if(o.evidenceTier!=='source-only'||!/^rec1-[a-f0-9]{40}$/.test(o.id)||operationIds.has(o.id))throw Error('invalid-graph-operation');
     operationIds.add(o.id);
     operations.push({id:o.id,language:f.language,provider:o.provider,family:o.family,operation:o.operation,role:o.role,origin:o.origin,evidenceTier:'source-only'});
     edges.push({file:f.id,operation:o.id,relation:'source-contains-syntax'});
   }
 }
 return {version:1,mode:report.mode,scope:'local-source-graph',interop:'not-native-cbom',files,operations,edges};
}
