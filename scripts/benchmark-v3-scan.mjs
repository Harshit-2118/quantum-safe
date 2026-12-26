// Trusted V3 scanner bridge. All admitted target files are read as inert UTF-8.
// Run with the *selected checkout's* pq-test-register.mjs native type-strip hook.
import {readFileSync,writeFileSync,lstatSync,realpathSync} from 'node:fs';
import {resolve,join,relative,isAbsolute,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {parseArgs} from 'node:util';

const sha=b=>createHash('sha256').update(b).digest('hex');
const hex=(v,n)=>typeof v==='string'&&new RegExp('^[a-f0-9]{'+n+'}$').test(v);
const ident=v=>typeof v==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(v);
const pathToken=v=>typeof v==='string'&&v.length<=1024&&!v.includes('\\')&&!isAbsolute(v)&&v.split('/').every(p=>/^[A-Za-z0-9_.@+-]+$/.test(p)&&p!=='.'&&p!=='..');
const UTF8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const language=p=>p.endsWith('.py')?'python':/\.(?:[cm]?ts|tsx)$/.test(p)?'typescript':/\.(?:[cm]?js|jsx)$/.test(p)?'javascript':p.endsWith('.java')?'java':p.endsWith('.go')?'go':null;
const order=(a,b)=>a<b?-1:a>b?1:0;
const secureFile=(root,p)=>{
 if(!pathToken(p))throw Error('unsafe fixture path');
 let f=root;
 for(const part of p.split('/')){
  f=join(f,part);
  const st=lstatSync(f);
  if(st.isSymbolicLink())throw Error('symlink forbidden');
 }
 if(!lstatSync(f).isFile()||realpathSync(f)!==f)throw Error('nonregular fixture');
 return f;
};
const status=(r,partial)=>r==='parser-unavailable'?'unavailable':r==='unsupported-language'?'unsupported':r==='parsed'&&!partial?'parsed':'partial';
// All offsets use zero-based Unicode code points over exact UTF-8 decoded text,
// without newline or Unicode normalization. Scanner points are 1-based UTF-16.
export function codepointOffset(source,line,column){
 if(!Number.isSafeInteger(line)||line<1||!Number.isSafeInteger(column)||column<1)return null;
 // The scanner logical line convention is LF/CRLF. For mismatched parser line
 // breaks never guess a source identity from parser coordinates.
 if(/\r(?=[^\n])|[\u2028\u2029](?=[\s\S])/.test(source))return null;
 let at=0;
 for(let i=1;i<line;i++){const n=source.indexOf('\n',at);if(n===-1)return null;at=n+1;}
 let end=source.indexOf('\n',at);if(end===-1)end=source.length;
 if(source[end-1]==='\r'&&end<source.length)end--;
 const pos=at+column-1;
 if(pos>end)return null;
 // Reject offsets inside surrogate pairs.
 if(pos>0&&/[\uD800-\uDBFF]/.test(source[pos-1])&&/[\uDC00-\uDFFF]/.test(source[pos]))return null;
 return Array.from(source.slice(0,pos)).length;
}
const closedProviders=['hashlib','hmac','cryptography','Crypto','Cryptodome','nacl','bcrypt','argon2','jwt','node:crypto','crypto','webcrypto','jose','ssl'];
// Do not return arbitrary identifier paths or source strings. Only the
// established bound scanner namespace and exact provider API token shape.
const calleeToken=v=>typeof v==='string'&&v.length<=180&&/^[a-zA-Z0-9_:.$-]+$/.test(v)&&closedProviders.some(p=>v.startsWith(p+'.'))?v:null;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9 ._+\/():-]{0,95}$/.test(v)?v:'unknown';
const provider=v=>v?.startsWith('crypto.')?'node:crypto':closedProviders.find(p=>v?.startsWith(p+'.'))??'unknown';
// Deterministic taxonomy projection from a *bound* exact provider API or
// scanner-owned typed operation. Never infer the family or evidence tier from
// the callable spelling. Preserve original operation and rule identifier.
function taxonomy(d,callee,mac){
 const typed=mac?.role??d?.operation;
 const pairs={
  'signature-configuration':['signing','signature-configuration'],
  'verification-configuration':['verification','verification-configuration'],
  'aead-configuration':[callee==='node:crypto.createDecipheriv'?'decryption':callee==='node:crypto.createCipheriv'?'encryption':'configuration','aead-configuration'],
  'key-derivation':['kdf','key-derivation'],
  'symmetric-key-generation':['key-generation','symmetric-key-generation'],
  'mac-key-generation':['key-generation','mac-key-generation'],
  'mac-signing':['mac','mac-signing'],
  'mac-verification':['mac','mac-verification'],
 };
 if(typed){const [operation,role]=typed==='mac'&&callee==='node:crypto.createHmac'?['mac','mac-configuration']:pairs[typed]??[token(typed),token(typed)];return{operation,role,mapping:mac?'typed-hmac-reader':'native-operation'};}
 const missing=['unknown','unknown'];
 const map={
  'node:crypto.createHash':['digest','digest-configuration'],
  'crypto.createHash':['digest','digest-configuration'],
  'node:crypto.createHmac':['mac','mac-configuration'],
  'crypto.createHmac':['mac','mac-configuration'],
  'hmac.new':['mac','mac-configuration'],
  'hmac.digest':['mac','mac'],
  'hashlib.file_digest':['digest','digest'],
  'hashlib.new':['digest','digest-configuration'],
  'webcrypto.subtle.digest':['digest','digest'],
 };
 for(const method of ['md5','sha1','sha224','sha256','sha384','sha512','sha3_224','sha3_256','sha3_384','sha3_512','shake_128','shake_256','blake2b','blake2s'])map['hashlib.'+method]=['digest','digest-configuration'];
 const [operation,role]=Object.hasOwn(map,callee)?map[callee]:missing;
 return {operation,role,mapping:operation==='unknown'?'none':'exact-bound-provider-api'};
}
const requireArg=(v,key)=>{if(!v[key])throw Error('missing --'+key);return v[key]};
const kdfFamilies = new Map([
 ['hashlib.scrypt', ['scrypt API', 'scrypt']],
 ['hashlib.pbkdf2_hmac', ['PBKDF2 API', 'PBKDF2']],
 ['node:crypto.scrypt', ['scrypt API', 'scrypt']],
 ['node:crypto.scryptSync', ['scrypt API', 'scrypt']],
 ['node:crypto.pbkdf2', ['PBKDF2 API', 'PBKDF2']],
 ['node:crypto.pbkdf2Sync', ['PBKDF2 API', 'PBKDF2']],
]);

// Project only native, bound findings. Preserve the original receipt so that
// detector changes can be distinguished from presentation changes.
export function projectBoundPoint(row, source) {
 if (row.inclusion !== 'eligible' || row.evidenceTier !== 'bound-static') return row;
 const {raw} = row;
 const callee = raw.resolvedCallee;
 const match = kdfFamilies.get(callee);
 if (match && row.operation === 'kdf' && row.family === match[0] &&
     raw.algorithm === match[0] && raw.rule === match[0] &&
     row.provider === provider(callee)) {
  row = {...row, family:match[1]};
 }
 if (row.provider !== 'hashlib' || !/^hashlib\.[a-z0-9_]+$/.test(callee) ||
     !['kdf','digest'].includes(row.operation) || raw.line !== raw.anchorLine ||
     !Number.isInteger(row.start) || !Number.isInteger(row.anchorStart)) return row;
 const start = Math.min(row.start, row.anchorStart);
 const selector = start + 'hashlib.'.length;
 if (![start,selector].includes(row.start) || ![start,selector].includes(row.anchorStart)) return row;
 const chars = Array.from(source);
 if (start && /[\p{ID_Continue}$.]/u.test(chars[start-1])) return row;
 if (chars.slice(start,start+callee.length).join('') !== callee ||
     !/^[ \t]*\(/.test(chars.slice(start+callee.length,start+callee.length+128).join(''))) return row;
 const col = Math.min(raw.column,raw.anchorColumn);
 return {...row, start, end:start, anchorStart:selector, anchorEnd:selector,
   raw:{...raw, nativeColumn:raw.column, nativeAnchorColumn:raw.anchorColumn,
        column:col, anchorColumn:col+selector-start}};
}

export async function main(args=process.argv.slice(2)){
 const {values:v}=parseArgs({args,options:Object.fromEntries(['checkout','manifest','fixtures','split-map','split','mode','output','python','projection'].map(k=>[k,{type:'string'}]))});
 for(const k of ['checkout','manifest','fixtures','split-map','split','mode','output','python'])requireArg(v,k);
 if(!['repair','replication'].includes(v.split)||!['isolated','project'].includes(v.mode)||!isAbsolute(v.python))throw Error('invalid options');
 if(!['historical','canonical-v1'].includes(v.projection??'historical'))throw Error('unknown projection');
 const fixtureRoot=realpathSync(resolve(v.fixtures)),checkout=realpathSync(resolve(v.checkout));
 if(fixtureRoot===checkout||fixtureRoot.startsWith(checkout+sep))throw Error('fixture root inside checkout');
 const mb=readFileSync(v.manifest),sb=readFileSync(v['split-map']);
 const doc=JSON.parse(UTF8.decode(mb)),rows=Array.isArray(doc)?doc:doc.files;
 const split=JSON.parse(UTF8.decode(sb)),seen=new Set(),paths=new Set(),repoGroup=new Map(),groupRepo=new Map(),repoSplit=new Map();
 if(!Array.isArray(rows)||rows.length<1||rows.length>128||!Array.isArray(split)||split.length!==rows.length)throw Error('bad manifest/split');
 const sm=new Map();
 for(const s of split){if(!ident(s.id)||sm.has(s.id)||!['repair','replication'].includes(s.split)||!hex(s.sha256,64))throw Error('bad split');sm.set(s.id,s);}
 for(const f of rows){
  const s=sm.get(f.id);
  if(!ident(f.id)||seen.has(f.id)||!pathToken(f.path)||paths.has(f.path.toLowerCase())||!f.path.startsWith('expansion/')||f.path.split('/').length<3||!pathToken(f.repo)||!hex(f.sha256,64)||!hex(f.commit,40)||!hex(f.blob,40)||!['source','declaration'].includes(f.role)||typeof f.license!=='string'||!f.license||!language(f.path)||!s||s.sha256!==f.sha256||s.repo!==f.repo)throw Error('bad manifest row');
  const [,group,...parts]=f.path.split('/'),p=parts.join('/');
  if((f.role==='declaration')!==/\.d\.[cm]?ts$/.test(p)||repoGroup.has(f.repo)&&repoGroup.get(f.repo)!==group||groupRepo.has(group)&&groupRepo.get(group)!==f.repo||repoSplit.has(f.repo)&&repoSplit.get(f.repo)!==s.split)throw Error('ambiguous repository topology');
  seen.add(f.id);paths.add(f.path.toLowerCase());repoGroup.set(f.repo,group);groupRepo.set(group,f.repo);repoSplit.set(f.repo,s.split);
 }
 // Admission is all-or-nothing for the requested split: do not parse a stale
 // or partially supplied fixture root and do not open the opposite split.
 const admitted=rows.filter(f=>sm.get(f.id).split===v.split).sort((a,b)=>order(a.id,b.id)).map(f=>{
  const b=readFileSync(secureFile(fixtureRoot,f.path));
  if(b.length>1024*1024||sha(b)!==f.sha256||createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex')!==f.blob)throw Error('fixture identity failure: '+f.id);
  const source=UTF8.decode(b);if(Buffer.compare(Buffer.from(source,'utf8'),b)!==0)throw Error('invalid UTF-8');
  return {...f,source,language:language(f.path),rel:f.path.split('/').slice(2).join('/'),length:Array.from(source).length};
 });
 if(!admitted.length)throw Error('empty cohort');
 const uri=p=>pathToFileURL(join(checkout,p)).href;
 globalThis.__dirname=join(checkout,'src/lib');
 const {scanTextWithCoverage}=await import(uri('src/lib/scanner.ts'));
 const {annotatePython,annotatePythonProject}=await import(uri('src/lib/python-source-context.ts'));
 const {auditFieldFinding}=await import(uri('src/lib/field-purpose.ts'));
 const {readCanonicalJavascriptHmac}=await import(uri('src/lib/hmac-source-evidence.ts'));
 let annotateSource,annotateJS,tsVersion=null;
 try{const req=createRequire(uri('package.json'));tsVersion=req('typescript').version;({annotateSource}=await import(uri('src/lib/source-context.ts')));({annotateJavaScriptProject:annotateJS}=await import(uri('src/lib/javascript-project.ts')));}catch{/* Missing native parser is never clean. */}
 const files=[],predictions=[];
 function emit(f,r,scan,projectPartial=false,reasonCodes=[]){
  const coverage=status(r.status,projectPartial||!!r.flowSummary?.limitReached||!!scan?.omittedLines||!!scan?.findingLimitReached||!!scan?.regexErrors);
  const fileReceipt={id:f.id,repo:f.repo,language:f.language,split:v.split,path:f.path,sha256:f.sha256,length:f.length,role:f.role,status:coverage,parserParsed:r.status==='parsed',reasons:[...reasonCodes,...(coverage!=='parsed'?[token(r.status)]:[]),...(scan?.omittedLines||scan?.findingLimitReached||scan?.regexErrors?['lexical-coverage-limit']:[])],observations:r.findings?.length??0};
  const localPredictions=[];
  const anchors=new Map((r.boundSourceSites??[]).map(a=>[a.ordinal,a]));
  for(const [i,q] of (r.findings??[]).entries()){
   const d=q.dataFlow,a=anchors.get(i+1),bound=!!d&&r.status==='parsed',advice=auditFieldFinding(q),callee=bound?calleeToken(d.resolvedCallee):null;
   const point=codepointOffset(f.source,q.line,q.column??1),anchor=bound&&a?codepointOffset(f.source,a.line,a.column):null;
   const mac=bound?readCanonicalJavascriptHmac(q):null;
   const mapped=bound?taxonomy(d,callee,mac):{operation:'unknown',role:'unknown',mapping:'none'};
   // Exact scanner metadata only; no family from lexical spelling or tier
   // from mere declaration / presence in a parsed file.
   const family=bound&&d.algorithm===q.rule.name&&d.algorithmStatus!=='unresolved-key-type'?token(d.algorithm):'unknown';
   const tier=bound?'bound-static':'text';
   localPredictions.push({id:f.id+'-'+(i+1),file:f.id,start:point,end:point,anchorStart:anchor,anchorEnd:anchor,locationKind:'point',
    operation:mapped.operation,role:mapped.role,provider:provider(callee),family,evidenceTier:tier,reachability:bound&&(d.conditional||d.method==='python-declared-body-inventory')?'possible':'unknown',
    purpose:token(advice.reason),context:token(q.sourceContext?.kind),parameters:{},consumer:'unknown',inclusion:bound?'eligible':'excluded',
    reason:bound?'scanner-bound-operation':'scanner-text-only',mapping:mapped.mapping,
    recommendation:{status:advice.recommendation==='none'?'none':advice.recommendation==='verify-context'||advice.recommendation==='purpose-supported'?'conditional':'unknown',nativeStatus:advice.recommendation,runtimeAssumptionDisclosed:/\b(?:runtime|execution|deployment|unverified)\b/i.test(advice.guidance),runtimeEvidence:advice.runtimeEvidence,evidence:advice.evidence,reason:advice.reason},
    raw:{ordinal:i+1,line:q.line,column:q.column??1,anchorLine:a?.line??null,anchorColumn:a?.column??null,coordinateSystem:'one-based-utf16',rule:token(q.rule.name),algorithm:token(d?.algorithm),operation:token(d?.operation),algorithmStatus:token(d?.algorithmStatus),method:token(d?.method),resolvedCallee:callee,assessment:token(q.assessment),recommendation:advice.recommendation,adviceEvidence:advice.evidence,runtimeEvidence:advice.runtimeEvidence,conditional:d?.conditional===true}});
  }
  // Commit coverage and predictions atomically; projection failures cannot
  // leave a parsed file with a silently truncated observation sequence.
  const projected = v.projection === 'canonical-v1'
   ? localPredictions.map(row => projectBoundPoint(row, f.source)) : localPredictions;
  files.push(fileReceipt);predictions.push(...projected);
 }
 const grouped=new Map();
 for(const f of admitted){
  const key=v.mode==='isolated'?f.id:f.repo;
  if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push({...f,scan:scanTextWithCoverage(f.source,f.rel,4096)});
 }
 for(const fs of grouped.values()){
  for(const f of fs.filter(x=>!['python','typescript','javascript'].includes(x.language)))emit(f,{status:'unsupported-language',findings:[]},f.scan);
  for(const kind of ['python','node']){
   const subset=fs.filter(f=>kind==='python'?f.language==='python':['javascript','typescript'].includes(f.language));
   if(!subset.length)continue;
   if(kind==='node'&&!annotateSource){for(const f of subset)emit(f,{status:'parser-unavailable',findings:f.scan.findings},f.scan);continue;}
   const eligible=subset.filter(f=>!f.scan.omittedLines&&!f.scan.findingLimitReached&&!f.scan.regexErrors);
   for(const f of subset.filter(f=>!eligible.includes(f)))emit(f,{status:'lexical-limit',findings:f.scan.findings},f.scan);
   if(!eligible.length)continue;
   try{
    if(v.mode==='isolated'){
     const f=eligible[0],r=kind==='python'?await annotatePython(f.source,v.python,f.scan.findings,f.rel):annotateSource(f.source,f.rel,f.scan.findings);
     emit(f,r,f.scan);
    }else{
     const inputs=eligible.map(f=>({path:f.rel,source:f.source,findings:f.scan.findings}));
     const result=kind==='python'?await annotatePythonProject(inputs,v.python):annotateJS(inputs);
     const by=new Map(result.files.map(f=>[f.path,f]));
     if(by.size!==eligible.length||eligible.some(f=>!by.has(f.rel)))throw Error('membership mismatch');
     const partial=!!result.issues?.length||!!result.summary?.issues?.length||!!result.summary?.limitReached||!!result.summary?.status&&result.summary.status!=='parsed'||eligible.length!==subset.length;
     for(const f of eligible){const r=by.get(f.rel);emit(f,r,f.scan,partial||!!r.flowSummary?.project?.incomplete,partial?['project-analysis-partial']:[]);}
    }
   }catch{for(const f of eligible.filter(f=>!files.some(a=>a.id===f.id)))emit(f,{status:'native-adapter-failed',findings:f.scan.findings},f.scan,true,['native-adapter-failed']);}
  }
 }
 const receipt={version:1,manifestSha256:sha(mb),splitSha256:sha(sb),split:v.split,mode:v.mode,runtime:process.version,typescript:tsVersion,
  files:files.sort((a,b)=>order(a.id,b.id)),predictions:predictions.sort((a,b)=>order(a.file,b.file)||a.raw.ordinal-b.raw.ordinal)};
 writeFileSync(v.output,JSON.stringify(receipt)+'\n',{flag:'wx'});
 return receipt;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{const r=await main();console.log(JSON.stringify({files:r.files.length,predictions:r.predictions.length,statuses:Object.fromEntries(['parsed','partial','unsupported','unavailable'].map(s=>[s,r.files.filter(f=>f.status===s).length]))}));}
 catch(e){console.error(e instanceof Error&&/^fixture identity failure: [A-Za-z0-9_-]+$/.test(e.message)?e.message:'V3 admission or trusted scanner bridge failed');process.exitCode=2;}
}
