// Configuration proof is an opt-in source-syntax sidecar. The report boundary
// carries no source snippets, arbitrary names, raw option values or paths.
import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {recoveryLanguage,RECOVERY_LIMITS} from './recovery-inventory.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const sorted=(a,b)=>a<b?-1:a>b?1:0;
export const CONFIGPROOF_VOCAB=Object.freeze(Object.fromEntries(Object.entries({
 operations:'configuration digest mac kdf signing verification key-generation key-import key-export key-wrap key-unwrap encryption decryption key-management randomness comparison signature cipher encapsulate decapsulate token-decoding certificate certificate-validation',
 operationKinds:'normalize-algorithm validate-key validate-key-usage validate-key-length validate-algorithm key-type-check prepare-key jwt-sign jwt-verify jws-sign jws-verify jose-sign jose-verify digest-configuration mac-configuration signature-configuration cipher-configuration signature-call key-generation key-import key-export key-wrap key-unwrap webcrypto-digest webcrypto-sign webcrypto-verify webcrypto-encrypt webcrypto-decrypt webcrypto-generate-key webcrypto-import-key webcrypto-export-key webcrypto-derive-bits webcrypto-derive-key webcrypto-wrap-key webcrypto-unwrap-key pbkdf2 hkdf scrypt key-format operation-argument policy-declaration policy-default-assignment policy-membership-check policy-mutation policy-helper-request',
 relations:'argument object-field validation declaration forwarded mutation default-assignment',
 categories:'algorithm-selector key-length key-usage hash-selector iterations salt-length iv nonce tag-length padding curve extractability key-format jwt-algorithm-allowlist jwt-validation-option key-validation normalization-selector other-option counter counter-length salt output-length encoding',
 bases:'public-module-request package-module-request internal-module-request local-source-validation',
 completeness:'explicit default-syntax uncertain',
 statuses:'parsed partial rejected unavailable unsupported',
 reasons:'unsupported-language source-cap invalid-unicode declaration-only syntax-error node-cap fact-cap parser-or-analysis-limit privileged-binding-unverified provider-mutation provider-escape provider-mutation-cap provider-escape-cap selector-analysis-cap binding-resolution-cap dynamic-scope ambiguous-option object-budget unresolved-module project-bounded unsupported-option-shape option-escape option-write alias-budget invalid-project-input unbound-method',
 languages:'javascript typescript python unsupported'
}).map(([k,v])=>[k,Object.freeze(v.split(' '))])));
const V=CONFIGPROOF_VOCAB;
const exactKeys=(o,keys)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const modes=['isolated','project'];
const relativePath=p=>typeof p==='string'&&p.length>0&&p.length<=1024&&!isAbsolute(p)&&!/[\\:\u0000-\u001f\u007f]/.test(p)&&p.split('/').every(s=>s&&s!=='.'&&s!=='..'&&!s.startsWith('.'));
const sourceHash=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const POLICY_RELATIONS=Object.freeze({'policy-declaration':'declaration','policy-default-assignment':'default-assignment','policy-membership-check':'validation','policy-mutation':'mutation','policy-helper-request':'argument'});
function coherentSemantics(f){
 // The local policy lane can describe guarded syntax but cannot establish a
 // provider request. Relative helper requests never acquire explicit proof.
 const policy=Object.hasOwn(POLICY_RELATIONS,f.operationKind);
 return policy===(f.basis==='local-source-validation')&&(!policy||
  f.operation==='configuration'&&f.relation===POLICY_RELATIONS[f.operationKind]&&
  (f.operationKind!=='policy-helper-request'||f.completeness==='uncertain'));
}
const FACT_FIELDS=['start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','relation','category','basis','completeness'];
function deepFreeze(o){if(o&&typeof o==='object'){for(const v of Object.values(o))deepFreeze(v);Object.freeze(o);}return o;}
const issued=new WeakSet();
export function configurationFileId(path,digest){return 'cfgfile-'+sha(JSON.stringify([path,digest])).slice(0,40);}
export function configurationFactId(fileId,f){return 'cfg1-'+sha(JSON.stringify([fileId,...FACT_FIELDS.map(k=>f[k])])).slice(0,40);}
function prepare(entries,mode,manifest){
 if(!modes.includes(mode)||!Array.isArray(entries)||entries.length<1||entries.length>RECOVERY_LIMITS.files)throw Error('configuration-admission-rejected');
 const ids=new Set(),paths=new Set();let bytes=0;
 const prepared=entries.map(e=>{
  if(!e||typeof e!=='object'||Array.isArray(e)||Object.keys(e).some(k=>!['path','source','language','id','group'].includes(k))||e.group!==undefined&&e.group!=='root'||e.id!==undefined&&(typeof e.id!=='string'||!(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/).test(e.id))||!relativePath(e.path)||typeof e.source!=='string'||paths.has(e.path.toLowerCase()))throw Error('configuration-admission-rejected');
  const length=Buffer.byteLength(e.source,'utf8'),language=recoveryLanguage(e.path);
  if(length>RECOVERY_LIMITS.fileBytes||(bytes+=length)>RECOVERY_LIMITS.totalBytes||Buffer.from(e.source,'utf8').toString('utf8')!==e.source||e.language!==undefined&&e.language!==language)throw Error('configuration-admission-rejected');
  const digest=sha(e.source),id=configurationFileId(e.path,digest);if(ids.has(id))throw Error('configuration-duplicate-id');
  paths.add(e.path.toLowerCase());ids.add(id);return {path:e.path,source:e.source,digest,id,language,length:Array.from(e.source).length};
 });
 let enrollment='not-supplied';
 if(manifest!==undefined){
  // A manifest is merely an assertion of enrolled bytes, never authority.
  const expected=new Map(prepared.map(e=>[e.path,e.digest])),seen=new Set();
  if(!exactKeys(manifest,['version','files'])||manifest.version!==1||!Array.isArray(manifest.files)||manifest.files.length!==prepared.length)throw Error('configuration-enrollment-rejected');
  for(const x of manifest.files){if(!exactKeys(x,['path','sha256','claim'])||!relativePath(x.path)||seen.has(x.path)||x.claim!=='source-copy'||!sourceHash(x.sha256)||expected.get(x.path)!==x.sha256)throw Error('configuration-enrollment-rejected');seen.add(x.path);}
  enrollment='asserted-content-match';
 }
 return {prepared,enrollment};
}
function checked(result,file,mode){
 if(!exactKeys(result,['status','reasons','facts'])||!V.statuses.includes(result.status)||!Array.isArray(result.reasons)||result.reasons.length>64||result.reasons.some(r=>!V.reasons.includes(r))||result.status==='parsed'&&result.reasons.some(r=>r!=='declaration-only')||result.status!=='parsed'&&!result.reasons.length||!Array.isArray(result.facts)||result.facts.length>RECOVERY_LIMITS.factsPerFile||['unsupported','rejected','unavailable'].includes(result.status)&&result.facts.length)throw Error('configuration-worker-rejected');
 const seen=new Set(),facts=result.facts.map(f=>{
  if(!exactKeys(f,FACT_FIELDS)||!FACT_FIELDS.slice(0,6).every(k=>Number.isSafeInteger(f[k]))||f.start<0||f.start>=f.end||f.end>file.length||f.anchorStart<f.start||f.anchorStart>=f.anchorEnd||f.anchorEnd>f.end||f.configStart<0||f.configStart>=f.configEnd||f.configEnd>file.length||!V.operations.includes(f.operation)||!V.operationKinds.includes(f.operationKind)||(f.relation!=='forwarded'&&(f.configStart<f.start||f.configEnd>f.end))||!V.relations.includes(f.relation)||!V.categories.includes(f.category)||!V.bases.includes(f.basis)||!V.completeness.includes(f.completeness)||!coherentSemantics(f))throw Error('configuration-fact-rejected');
  const id=configurationFactId(file.id,f);if(seen.has(id))throw Error('configuration-duplicate-fact');seen.add(id);
  return {id,...Object.fromEntries(FACT_FIELDS.map(k=>[k,f[k]]))};
 }).sort((a,b)=>a.start-b.start||a.end-b.end||sorted(a.id,b.id));
 const reasons=new Set(result.reasons);
 let status=result.status;
 if(mode==='project'&&status==='parsed'){status='partial';reasons.add('project-bounded');}
 if(facts.length&&file.language!=='javascript'&&file.language!=='typescript')throw Error('configuration-language-rejected');
 return {id:file.id,sourceSha256:file.digest,language:file.language,status,reasons:[...reasons].sort(sorted),facts};
}
export async function collectConfigurationProof(entries,{mode='isolated',manifest}={}){
 const {prepared,enrollment}=prepare(entries,mode,manifest);
 const sources=new Map(prepared.filter(e=>['javascript','typescript'].includes(e.language)).map(e=>[e.path,e.source]));
 let scan,reportFacts=0;
 const files=[];
 for(const file of prepared){
  let result;
  if(!['javascript','typescript'].includes(file.language)){result={status:'unsupported',reasons:['unsupported-language'],facts:[]};}
  else if(/\.d\.[cm]?ts$/i.test(file.path)){result={status:'parsed',reasons:['declaration-only'],facts:[]};}
  else{
   try{
    scan??=(await import('./configproof-analyzer.mjs')).scanConfigurationProof;
    result=await scan(file.source,file.language,{mode,modulePath:file.path,...mode==='project'?{moduleSources:sources}:{}});
   }catch{result={status:'unavailable',reasons:['parser-or-analysis-limit'],facts:[]};}
  }
  const record=checked(result,file,mode);
  if((reportFacts+=record.facts.length)>RECOVERY_LIMITS.reportFacts)throw Error('configuration-report-limit');
  files.push(record);
 }
 files.sort((a,b)=>sorted(a.id,b.id));
 const report=deepFreeze({version:1,mode,scope:'local-configuration-proof',authenticatedAuthority:'not-established',runtime:'not-established',enrollment,files});
 issued.add(report);return report;
}
export function restrictConfigurationProof(report){
 // Do not sanitize arbitrary caller-supplied objects; only issued immutable
 // reports are convertible. A JSON clone must not acquire trusted provenance.
 if(!issued.has(report))throw Error('configuration-report-not-issued');
 const groups=new Map(),statuses={};
 for(const f of report.files){
  statuses[f.status]=(statuses[f.status]??0)+1;
  for(const x of f.facts){const key=JSON.stringify([f.language,x.operation,x.operationKind,x.relation,x.category,x.basis,x.completeness]);groups.set(key,(groups.get(key)??0)+1);}
 }
 return {version:1,mode:report.mode,scope:'restricted-configuration-proof',authenticatedAuthority:'not-established',runtime:'not-established',files:report.files.length,statuses,groups:[...groups].sort((a,b)=>sorted(a[0],b[0])).map(([key,count])=>{
  const [language,operation,operationKind,relation,category,basis,completeness]=JSON.parse(key);
  return {language,operation,operationKind,relation,category,basis,completeness,count};
 })};
}
