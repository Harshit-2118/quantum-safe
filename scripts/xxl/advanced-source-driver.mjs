// Trusted scanner modules only. Admitted target source is parser data in JSON.
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
const python=process.argv[2];globalThis.__dirname=fileURLToPath(new URL('../../src/lib/',import.meta.url));
const {scanTextWithCoverage}=await import('../../src/lib/scanner.ts');
const {annotatePythonProject}=await import('../../src/lib/python-source-context.ts');
const {analyzeNodePq}=await import('../../src/lib/pq-node.ts');
const {readPqWorkerResult}=await import('../../src/lib/pq-inventory-types.ts');
const {isCanonicalHmacFamily}=await import('../../src/lib/hmac-source-evidence.ts');
const {projectAdvancedClassical,detailFamilyOk}=await import('../../src/lib/advanced-classical.ts');
let analyzeJose=null;try{({analyzeJoseDeclarations:analyzeJose}=await import('../../src/lib/advanced-jose.mjs'));}catch{}
let annot=null;try{createRequire(import.meta.url).resolve('typescript');({annotateJavaScriptProject:annot}=await import('../../src/lib/javascript-project.ts'));}catch{}
const raw=readFileSync(0);if(raw.length>9*1024*1024)throw Error('input budget');
const req=JSON.parse(raw);if(req.version!==1||!Array.isArray(req.files)||req.files.length>128)throw Error('request');
const hash=s=>createHash('sha256').update(s).digest('hex'),ids=new Set(),paths=new Set();
for(const f of req.files){if(!Number.isSafeInteger(f.ordinal)||f.ordinal<1||f.ordinal>128||ids.has(f.ordinal)||typeof f.path!=='string'||paths.has(f.path)||!['python','javascript','typescript'].includes(f.language)||typeof f.source!=='string'||Buffer.byteLength(f.source)>1024*1024||hash(f.source)!==f.sha256)throw Error('source');ids.add(f.ordinal);paths.add(f.path);}
const vocab=JSON.parse(readFileSync(new URL('../depth-report-vocab.json',import.meta.url)));
const fams=new Set([...vocab.sourceFamilies,...vocab.javaFamilies,'unknown']);const roles=new Set([...vocab.sourceRoles,...vocab.javaRoles]);
function owner(callee){
 if(typeof callee!=='string')return 'unknown';
 const rules=[[/^node:crypto\./,'node-crypto'],[/^webcrypto\./,'webcrypto'],[/^(?:hashlib|hmac|secrets)\./,'python-stdlib'],[/^cryptography\./,'python-cryptography'],[/^(?:Crypto|Cryptodome)\./,'python-pycryptodome'],[/^nacl\./,'python-pynacl'],[/^(?:jwt|pyjwt)\./,'python-pyjwt'],[/^jose\./,'node-jose'],[/^passlib\./,'python-passlib'],[/^bcrypt\./,'python-bcrypt'],[/^argon2\./,'python-argon2'],[/^ssl\./,'python-ssl'],[/^requests\./,'python-requests'],[/^httpx\./,'python-httpx']];
 for(const [p,n] of rules)if(p.test(callee))return n;return 'unknown';
}
function rowsFor(f,a){
 const anchors=new Map((a.boundSourceSites??[]).map(x=>[x.ordinal,x]));const rows=[];
 for(const [i,v] of a.findings.entries()){
  const d=v.dataFlow,pos=anchors.get(i+1);if(!d||!pos||!Number.isSafeInteger(pos.line)||!Number.isSafeInteger(pos.column)||pos.line<1||pos.column<1)continue;
  let family=fams.has(v.rule.name)?v.rule.name:'unknown',op=roles.has(d.operation)?d.operation:d.resolvedCallee?.startsWith('hashlib.')?'digest':d.resolvedCallee?.endsWith('.createHash')?'digest':d.resolvedCallee?.endsWith('.createHmac')?'mac':['hmac.new','hmac.digest'].includes(d.resolvedCallee)?'mac':'unknown';
  const has=k=>d.evidence?.some(e=>e.kind===k),c=d.resolvedCallee,hr=c==='webcrypto.subtle.generateKey'&&op==='symmetric-key-generation'?'mac-key-generation':c==='webcrypto.subtle.sign'&&op==='signing'?'mac-signing':c==='webcrypto.subtle.verify'&&op==='verification'?'mac-verification':null;
  if(hr&&d.algorithmStatus==='known-family'&&['SHA-256','SHA-512'].includes(family)&&has('webcrypto-hmac-algorithm')&&(hr==='mac-key-generation'||has('webcrypto-hmac-key-provenance'))){op=hr;family='HMAC-'+family.replace('-','');}
  else if(c==='webcrypto.subtle.digest'&&has('webcrypto-digest-algorithm'))op='digest';
  else if(c==='node:crypto.createHmac'&&op==='mac'&&['SHA-256','SHA-512'].includes(family))family='HMAC-'+family.replace('-','');
  let provider=owner(c);let detail=null;const projected=projectAdvancedClassical(v);
  if(isCanonicalHmacFamily(v.rule.name)&&!['hmac.new','hmac.digest'].includes(c)&&!projected){family='unknown';op='unknown';}
  if(projected){const pf=projected.family??family,po=projected.operation??op;if(fams.has(pf)&&roles.has(po)&&detailFamilyOk(pf,po,projected.detail)){family=pf;op=po;detail=projected.detail;if(provider==='unknown'&&detail.kind==='aes'){const known={'cryptography':'python-cryptography','pycryptodome':'python-pycryptodome','node-crypto':'node-crypto','web-crypto':'webcrypto'};provider=known[detail.provider]??'unknown';}}}
  const unresolved=provider==='unknown'||family==='unknown'||op==='unknown'||d.algorithmStatus==='unresolved-key-type';
  const context=['test-body','expected-error-test','test-only'].includes(v.sourceContext?.kind)?'test':d.conditional?'conditional':d.method==='python-declared-body-inventory'?'declaration':'application-or-unknown';
  rows.push({ordinal:f.ordinal,line:pos.line,column:pos.column,language:f.language,family,parameter:null,provider,operation:op,evidence:unresolved?'unknown':d.conditional||d.method==='python-declared-body-inventory'?'conditional-call':'bound-call',reason:unresolved?(provider==='unknown'?'unresolved-owner':'unknown-algorithm'):null,context,...(detail?{detail}:{}),...(provider==='unknown'?{}:{library:provider})});
 }
 return rows;
}
const results=[];const work=req.files.map(f=>({...f,scan:scanTextWithCoverage(f.source,f.path,4096)}));
for(const [language,enabled] of [['python',!!python],['node',!!annot]]){
 const fs=work.filter(f=>language==='python'?f.language==='python':f.language!=='python');if(!fs.length)continue;
 if(!enabled){for(const f of fs)results.push({ordinal:f.ordinal,sha256:f.sha256,status:'unavailable',reason:'missing-parser',facts:[]});continue;}
 const eligible=fs.filter(f=>!f.scan.omittedLines&&!f.scan.findingLimitReached&&!f.scan.regexErrors);
 for(const f of fs.filter(f=>!eligible.includes(f)))results.push({ordinal:f.ordinal,sha256:f.sha256,status:'partial',reason:'limit',facts:[]});
 if(!eligible.length)continue;
 try{
  const inputs=eligible.map(f=>({path:f.path,source:f.source,findings:f.scan.findings}));const result=language==='python'?await annotatePythonProject(inputs,python,false,false):annot(inputs,false);
  if(!Array.isArray(result.files)||result.files.length!==eligible.length)throw Error('membership');
  const by=new Map(result.files.map(v=>[v.path,v]));if(by.size!==eligible.length)throw Error('membership');
  for(const f of eligible){const a=by.get(f.path);if(!a)throw Error('missing row');const parsed=a.status==='parsed';const partial=!parsed||!!result.issues?.length||!!a.flowSummary?.project?.incomplete||!!result.summary?.limitReached||!!result.summary?.issues?.length||result.summary?.status&&result.summary.status!=='parsed'||!!a.flowSummary?.limitReached;results.push({ordinal:f.ordinal,sha256:f.sha256,status:partial?'partial':'parsed',reason:partial?'partial-source':null,facts:parsed?rowsFor(f,a):[]});}
 }catch{for(const f of eligible)if(!results.some(r=>r.ordinal===f.ordinal))results.push({ordinal:f.ordinal,sha256:f.sha256,status:'partial',reason:'unsupported-form',facts:[]});}
}
const js=work.filter(f=>f.language!=='python');
if(js.length&&analyzeJose){try{const j=analyzeJose(js.map(f=>({ordinal:f.ordinal,path:f.path,source:f.source})));if(j.version!==1||!Array.isArray(j.rows)||j.rows.length!==js.length)throw Error('jose membership');const by=new Map(j.rows.map(r=>[r.ordinal,r]));if(by.size!==js.length)throw Error('jose duplicate');for(const f of js){const a=results.find(r=>r.ordinal===f.ordinal),b=by.get(f.ordinal);if(!a||!b||!Array.isArray(b.facts))throw Error('jose row');if(b.status!=='parsed'&&a.status==='parsed'){a.status='partial';a.reason=b.reason??'partial-source';}for(const v of b.facts){if(v.ordinal!==f.ordinal||v.language!==f.language||v.provider!=='node-jose'||!detailFamilyOk(v.family,v.operation,v.detail))throw Error('jose fact');if(!a.facts.some(x=>x.line===v.line&&x.column===v.column&&x.operation===v.operation&&x.provider===v.provider))a.facts.push(v);}}}catch{for(const f of js){const a=results.find(r=>r.ordinal===f.ordinal);if(a&&a.status==='parsed'){a.status='partial';a.reason='unsupported-form';}}}}
let pq=null;if(js.length){pq=readPqWorkerResult(analyzeNodePq(js.map(f=>({path:f.path,source:f.source,input:f.ordinal}))));if(!pq)pq={status:'failed',facts:[],reasons:['unsupported-form']};}
results.sort((a,b)=>a.ordinal-b.ordinal);
console.log(JSON.stringify({version:1,rows:results,nodePq:pq}));
