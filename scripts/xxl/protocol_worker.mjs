// Opt-in source TLS policy and synthetic declaration bridge. No target imports,
// live probes, certificate reads or provider execution.
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {readTlsSourceObservation} from '../../src/lib/source-tls-report.ts';

const hash=s=>createHash('sha256').update(s).digest('hex');
const same=(a,b)=>Object.keys(a).length===b.length&&b.every(k=>Object.hasOwn(a,k));
const record=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const exact=(x,required,optional=[])=>record(x)&&required.every(k=>Object.hasOwn(x,k))&&Object.keys(x).every(k=>required.includes(k)||optional.includes(k));
const pos=(v,max=1_000_000)=>Number.isSafeInteger(v)&&v>0&&v<=max;
const enumValue=(v,values)=>typeof v==='string'&&values.includes(v);
const roles=['client','server','unknown'];
const certRoles=['leaf','issuer','intermediate','root','request','unknown'];
const certFamilies=['RSA','EC','ECDSA','Ed25519','Ed448','DSA','ML-DSA','SLH-DSA','unknown'];
const usages=['digital-signature','key-encipherment','key-agreement','certificate-sign','crl-sign','server-auth','client-auth','unknown'];
const groups=['X25519MLKEM768','X25519','X448','secp256r1','secp384r1','secp521r1','ffdhe2048','ffdhe3072'];
const versions=['TLS1.2','TLS1.3','default','unknown'];
const vertices=['browser','ingress','application','database','mesh','cdn','origin','third-party','unknown'];
const transports=['TLS','HTTP','redirect','unknown'];
const selection=x=>groups.includes(x)?x:'unknown';
const sort=(a,b)=>a.ordinal-b.ordinal||a.line-b.line||a.column-b.column||JSON.stringify(a).localeCompare(JSON.stringify(b),'en');
const reasonFor=v=>v==='unknown'?'partial-source':null;
const provider=consumer=>consumer.startsWith('python.')?'python-ssl':'node-tls';
const canonicalPath=p=>typeof p==='string'&&p.length>0&&p.length<=1024&&!/[\\:\u0000-\u001f]/.test(p)&&!p.startsWith('/')&&!p.split('/').some(s=>!s||s==='.'||s==='..'||/^(?:holdouts?|reserved|reservation|evaluation(?:-freeze)?|private-review|human-labels|node_modules|\.git)(?:[-_.]|$)/i.test(s));
function validateInput(inputs){
 if(!Array.isArray(inputs)||inputs.length>128)throw Error('protocol input budget');
 const ord=new Set(),paths=new Set();let total=0;
 for(const f of inputs){
  if(!exact(f,['ordinal','path','source','language','sha256'])||!pos(f.ordinal,128)||ord.has(f.ordinal)||!canonicalPath(f.path)||paths.has(f.path)||
     !['python','javascript','typescript','config'].includes(f.language)||typeof f.source!=='string'||Buffer.byteLength(f.source)>1024*1024||
     hash(f.source)!==f.sha256||!(f.language==='python'?/\.py$/:f.language==='config'?/\.qs-protocol\.json$/:/\.(?:[cm]?[jt]s|[jt]sx)$/i).test(f.path))throw Error('protocol source invalid');
  ord.add(f.ordinal);paths.add(f.path);total+=Buffer.byteLength(f.source);
 }
 if(total>4*1024*1024)throw Error('protocol input budget');
}
const policyDetail=(f,wire,invocation)=>{
 const row=readTlsSourceObservation(wire);
 if(!row||row.consumer.startsWith('python.')!==(f.language==='python')||!pos(row.line)||!pos(row.column))throw Error('invalid policy result');
 return {kind:'static-policy',ordinal:f.ordinal,line:row.line,column:row.column,consumer:row.consumer,role:row.role,confidence:row.confidence,
  settings:row.settings.map(({name,value})=>({name,value})),...(invocation?{invocation}:{})};
};
function policyFacts(f,row){
 const endpointRole=roles.includes(row.role)?row.role:'unknown';
 return row.settings.map(({name,value})=>{
  // The static setting says nothing about provider availability, negotiated
  // protocol, or runtime hostname/certificate validation.
  const parameter=['min-version','max-version'].includes(name)&&value==='tls1.2'?'TLS1.2':['min-version','max-version'].includes(name)&&value==='tls1.3'?'TLS1.3':null;
  const unresolved=value==='unknown'||row.confidence==='conditional';
  return {ordinal:f.ordinal,line:row.line,column:row.column,language:f.language,family:'TLS',parameter,provider:provider(row.consumer),operation:'configuration',
   evidence:unresolved?'unknown':'configured',reason:unresolved?'partial-source':null,
   protocol:{name:'TLS',endpointRole},configuration:'source',policy:{consumer:row.consumer,setting:name,value},
   context:row.confidence==='conditional'?'conditional':'application-or-unknown'};
 });
}
function setupRow(f,status='parsed',reason=null){return {ordinal:f.ordinal,sha256:f.sha256,status,reason,facts:[],details:[]};}
const failGroup=(fs,rows,reason='partial-source')=>{for(const f of fs)rows.set(f.ordinal,setupRow(f,'partial',reason));};
function parsePython(fs,python,rows){
 if(!python){for(const f of fs)rows.set(f.ordinal,setupRow(f,'unavailable','missing-parser'));return;}
 const input=JSON.stringify({version:1,project:false,inputs:fs.map(({path,source})=>({path,source})),localModules:[]});
 const q=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./protocol_python_worker.py',import.meta.url))],{input,encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024});
 if(q.status!==0||q.error){failGroup(fs,rows,'unavailable');return;}
 try{
  const wrapper=JSON.parse(q.stdout);if(!exact(wrapper,['wire','unsupported'])||!Array.isArray(wrapper.unsupported)||wrapper.unsupported.length>fs.length)throw Error('coverage wrapper');
  const unsupported=new Map();for(const item of wrapper.unsupported){
   if(!exact(item,['index','reason'])||!Number.isSafeInteger(item.index)||item.index<0||item.index>=fs.length||unsupported.has(item.index)||!['unsupported-provider','unsupported-form'].includes(item.reason))throw Error('coverage signal');
   unsupported.set(item.index,item.reason);
  }
  const w=wrapper.wire;
  if(!exact(w,['version','status','reasons','counts','results'])||w.version!==1||!['ok','partial'].includes(w.status)||!Array.isArray(w.reasons)||w.reasons.length||
     !exact(w.counts,['received','returned','limited'])||w.counts.received!==fs.length||w.counts.returned!==fs.length||!Array.isArray(w.results)||w.results.length!==fs.length||
     w.counts.limited!==w.results.filter(x=>x?.limited===true).length||w.status!==(w.counts.limited?'partial':'ok'))throw Error('wire rejected');
  for(const [i,f] of fs.entries()){
   const raw=w.results[i];
   if(!exact(raw,['file','limited','result'])||raw.file!==f.path||typeof raw.limited!=='boolean'||!exact(raw.result,['observations','limited'])||raw.result.limited!==raw.limited||
      !Array.isArray(raw.result.observations)||raw.result.observations.length>4096)throw Error('invalid TLS response');
   const extra=unsupported.get(i);const out=setupRow(f,raw.limited||extra?'partial':'parsed',raw.limited?'partial-source':extra??null);
   for(const site of raw.result.observations){
    const d=policyDetail(f,site,site.invocation?{ordinal:f.ordinal,line:site.invocation.line,column:site.invocation.column}:undefined);
    out.details.push(d);out.facts.push(...policyFacts(f,d));
   }
   rows.set(f.ordinal,out);
  }
 }catch{failGroup(fs,rows,'unsupported-form');}
}
function nodeCoverageHint(ts,f){
 if(!/(?:undici|node-fetch|createServer|dispatcher)/.test(f.source))return null;
 const sf=ts.createSourceFile(f.path,f.source,ts.ScriptTarget.ESNext,true);
 if(sf.parseDiagnostics?.length)return null;
 let nativeImport=false,unsupported=false,server=false,dispatcher=false,count=0;
 const pending=[sf];while(pending.length){
  if(++count>24000)return 'limit';const n=pending.pop();
  if(ts.isImportDeclaration(n)&&ts.isStringLiteral(n.moduleSpecifier)){
   const name=n.moduleSpecifier.text;
   if(['node:tls','tls','node:https','https'].includes(name))nativeImport=true;
   if(['undici','node-fetch'].includes(name))unsupported=true;
  }
  if(ts.isCallExpression(n)){
   const e=n.expression;
   if(ts.isIdentifier(e)&&e.text==='require'&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0])){
    const name=n.arguments[0].text;
    if(['node:tls','tls','node:https','https'].includes(name))nativeImport=true;
    if(['undici','node-fetch'].includes(name))unsupported=true;
   }
   if(ts.isPropertyAccessExpression(e)&&e.name.text==='createServer')server=true;
   if((ts.isIdentifier(e)&&e.text==='fetch'||ts.isPropertyAccessExpression(e)&&e.name.text==='fetch')&&n.arguments.some(x=>ts.isObjectLiteralExpression(x)&&x.properties.some(p=>p.name&&(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name))&&p.name.text==='dispatcher')))dispatcher=true;
  }
  ts.forEachChild(n,c=>{pending.push(c);});
 }
 // Coverage-only signals, deliberately not provider bindings: a lexical
 // lookalike can only make this lane partial, never add a TLS observation.
 return unsupported||dispatcher?'unsupported-provider':nativeImport&&server?'unsupported-form':null;
}
async function parseNode(fs,rows){
 let analyze,ts;
 try{ts=createRequire(import.meta.url)('typescript');({analyzeJavaScriptTls:analyze}=await import('../../src/lib/javascript-tls.ts'));}catch{
  for(const f of fs)rows.set(f.ordinal,setupRow(f,'unavailable','missing-parser'));return;
 }
 try{
  const byPath=new Map(fs.map(f=>[f.path,f]));const account=new Map();
  const result=analyze(fs.map(({path,source})=>({path,source})),{onFile:a=>account.set(a.path,a)});
  if(!record(result)||!Array.isArray(result.observations)||typeof result.limited!=='boolean'||result.observations.length>4096)throw Error('TLS shape');
  for(const f of fs){
   const a=account.get(f.path);
   const hint=a?.parsed?nodeCoverageHint(ts,f):null;const limited=!a?.parsed||!a?.analyzed||result.limited;
   rows.set(f.ordinal,setupRow(f,limited||hint?'partial':'parsed',limited?'partial-source':hint));
  }
  for(const site of result.observations){
   const {file,callerFile,...wire}=site;const f=byPath.get(file);if(!f||callerFile)throw Error('unadmitted TLS source');
   const d=policyDetail(f,wire,wire.invocation?{ordinal:f.ordinal,line:wire.invocation.line,column:wire.invocation.column}:undefined);
   const row=rows.get(f.ordinal);row.details.push(d);row.facts.push(...policyFacts(f,d));
  }
 }catch{failGroup(fs,rows,'unsupported-form');}
}
// Explicit scanner-owned declaration file. This accepts metadata only, never
// reads a path or interprets an arbitrary app config as deployed policy.
function manifestRecords(ts,source){
 if(Buffer.byteLength(source)>128*1024)throw Error('manifest bytes');
 const sf=ts.parseJsonText('declaration.qs-protocol.json',source);
 if(sf.parseDiagnostics.length||sf.statements.length!==1)throw Error('manifest syntax');
 let count=0;
 const pending=[sf];while(pending.length){
  const x=pending.pop();if(++count>4000)throw Error('manifest nodes');
  if(ts.isObjectLiteralExpression(x)){
   const names=new Set();for(const p of x.properties){
    if(!ts.isPropertyAssignment(p)||!ts.isStringLiteral(p.name)||names.has(p.name.text)||['__proto__','constructor','prototype'].includes(p.name.text))throw Error('manifest property');
    names.add(p.name.text);
   }
  }
  ts.forEachChild(x,c=>{pending.push(c);});
 }
 const parsed=JSON.parse(source);
 if(!exact(parsed,['version','kind','records'])||parsed.version!==1||parsed.kind!=='quantumsafe-protocol-declaration'||!Array.isArray(parsed.records)||parsed.records.length>128)throw Error('manifest contract');
 const top=sf.statements[0].expression;
 if(!ts.isObjectLiteralExpression(top))throw Error('manifest object');
 const list=top.properties.find(p=>p.name.text==='records').initializer;
 if(!ts.isArrayLiteralExpression(list)||list.elements.length!==parsed.records.length)throw Error('manifest records');
 return parsed.records.map((value,i)=>{
  const {line,character}=sf.getLineAndCharacterOfPosition(list.elements[i].getStart(sf));
  return {value,line:line+1,column:character+1};
 });
}
const stringList=(x,max=16)=>Array.isArray(x)&&x.length<=max&&x.every(v=>typeof v==='string'&&v.length>0&&v.length<=96);
const cv=(v,choices)=>enumValue(v,choices)?v:'unknown';
function manifestFact(f,point,family,parameter,operation,evidence='configured',reason=null,more={}){
 return {ordinal:f.ordinal,line:point.line,column:point.column,language:'config',family,parameter,provider:'source-analyzer',operation,evidence,reason,configuration:'manifest',...more};
}
function parseManifest(ts,f){
 const out=setupRow(f);
 const items=manifestRecords(ts,f.source);
 const chainIndices=new Set();
 for(const item of items){
  const v=item.value;
  if(!record(v)||typeof v.kind!=='string')throw Error('manifest record');
  const site={ordinal:f.ordinal,line:item.line,column:item.column};
  if(v.kind==='policy'){
   if(!exact(v,['kind','role','groupMode','groups','disabledGroups','minVersion','maxVersion','override','scope'])||
      !enumValue(v.role,roles)||!enumValue(v.groupMode,['explicit','provider-default','unknown'])||!stringList(v.groups)||!stringList(v.disabledGroups)||
      !enumValue(v.minVersion,versions)||!enumValue(v.maxVersion,versions)||!enumValue(v.override,['none','environment-reference','unknown'])||
      !enumValue(v.scope,['service-default','client-specific','unknown'])||
      (v.groupMode!=='explicit'&&(v.groups.length||v.disabledGroups.length))||
      new Set(v.groups).size!==v.groups.length||new Set(v.disabledGroups).size!==v.disabledGroups.length)throw Error('policy declaration shape');
   const configured=v.groups.map(selection),disabled=v.disabledGroups.map(selection);
   const conflicting=configured.some(g=>g!=='unknown'&&disabled.includes(g))||v.minVersion==='TLS1.3'&&v.maxVersion==='TLS1.2'||
    configured.includes('X25519MLKEM768')&&v.maxVersion==='TLS1.2';
   const incomplete=conflicting||v.groupMode==='explicit'&&!configured.length&&!disabled.length||configured.includes('unknown')||disabled.includes('unknown')||v.groupMode==='unknown'||v.override!=='none'||v.scope==='unknown'||v.role==='unknown'||v.minVersion==='unknown'||v.maxVersion==='unknown';
   out.details.push({kind:'policy-declaration',...site,role:v.role,groupMode:v.groupMode,configuredGroups:configured,disabledGroups:disabled,minVersion:v.minVersion,maxVersion:v.maxVersion,
    override:v.override,scope:v.scope,state:conflicting?'conflicting':incomplete?'partial':'declared',negotiatedGroup:null,observed:false});
   const params=[...new Set([v.minVersion,v.maxVersion,configured.includes('X25519MLKEM768')?'X25519MLKEM768':null].filter(p=>['TLS1.2','TLS1.3','X25519MLKEM768'].includes(p)))];
   for(const parameter of params.length?params:[null])out.facts.push(manifestFact(f,item,'TLS',parameter,'configuration',incomplete?'unknown':'configured',conflicting?'conflicting-evidence':incomplete?'runtime-unverified':null,{protocol:{name:'TLS',endpointRole:v.role}}));
   if(incomplete){out.status='partial';out.reason=conflicting?'conflicting-evidence':'partial-source';}
  }else if(v.kind==='hop'){
   if(!exact(v,['kind','from','to','transport'])||!enumValue(v.from,vertices)||!enumValue(v.to,vertices)||!enumValue(v.transport,transports))throw Error('hop declaration shape');
   const incomplete=v.from==='unknown'||v.to==='unknown'||v.transport==='unknown'||v.transport==='redirect';
   out.details.push({kind:'hop-declaration',...site,from:v.from,to:v.to,transport:v.transport,state:incomplete?'partial':'declared',observed:false});
   // The declared topology is useful even when no TLS transport is
   // claimed. HTTP/redirect/unknown remain separate non-TLS or unknown facts.
   if(v.transport==='TLS')out.facts.push(manifestFact(f,item,'TLS',null,'configuration',incomplete?'unknown':'configured',incomplete?'unresolved-owner':null,{protocol:{name:'TLS',endpointRole:'unknown'}}));
   else out.facts.push(manifestFact(f,item,v.transport==='HTTP'?'HTTP (no TLS)':'unknown',null,'configuration',incomplete?'unknown':'configured',incomplete?'unresolved-owner':null));
   if(incomplete){out.status='partial';out.reason='unresolved-owner';}
  }else if(v.kind==='certificate'){
   if(!exact(v,['kind','role','publicKeyFamily','signatureFamily','usage','extendedUsage','chainIndex','issuerIndex','validity','validation'],['reference','hosts'])||
      !enumValue(v.role,certRoles)||!enumValue(v.publicKeyFamily,certFamilies)||!enumValue(v.signatureFamily,certFamilies)||
      !stringList(v.usage,usages.length)||!v.usage.every(x=>usages.includes(x)&&!['server-auth','client-auth'].includes(x))||
      !stringList(v.extendedUsage,3)||!v.extendedUsage.every(x=>['server-auth','client-auth','unknown'].includes(x))||
      new Set(v.usage).size!==v.usage.length||new Set(v.extendedUsage).size!==v.extendedUsage.length||
      !(v.chainIndex===null||pos(v.chainIndex,32))||!(v.issuerIndex===null||pos(v.issuerIndex,32))||
      !enumValue(v.validity,['declared-window','expired','future','unknown'])||
      !exact(v.validation,['hostname','chain','customTrust','callback','pins','clientAuth','revocation'])||
      !enumValue(v.validation.hostname,['required','disabled','unknown'])||!enumValue(v.validation.chain,['required','disabled','unknown'])||
      !enumValue(v.validation.customTrust,['configured','default','unknown'])||!enumValue(v.validation.callback,['custom','default','unknown'])||
      !enumValue(v.validation.pins,['configured','disabled','unknown'])||!enumValue(v.validation.clientAuth,['required','optional','disabled','unknown'])||
      !enumValue(v.validation.revocation,['configured','disabled','unknown'])||
      (Object.hasOwn(v,'reference')&&(typeof v.reference!=='string'||v.reference.length>512))||
      (Object.hasOwn(v,'hosts')&&!stringList(v.hosts)))throw Error('certificate declaration shape');
   if(v.chainIndex!==null){if(chainIndices.has(v.chainIndex))throw Error('duplicate chain index');chainIndices.add(v.chainIndex);}
   if(v.issuerIndex!==null&&v.chainIndex===v.issuerIndex&&v.role!=='root')throw Error('certificate self issuer');
   const usage=[...new Set([...v.usage,...v.extendedUsage])].sort();
   out.details.push({kind:'certificate-declaration',...site,role:v.role,publicKeyFamily:v.publicKeyFamily,signatureFamily:v.signatureFamily,
    usage:[...v.usage].sort(),extendedUsage:[...v.extendedUsage].sort(),chainIndex:v.chainIndex,issuerIndex:v.issuerIndex,validity:v.validity,validation:v.validation,
    referencePresent:Boolean(v.reference),hostReferenceCount:v.hosts?.length??0,hostnameValidation:'not-observed',chainValidation:'not-observed'});
   const cert={...site,role:v.role,publicKeyFamily:v.publicKeyFamily,signatureFamily:v.signatureFamily,usage};
   const incomplete=v.role==='unknown'||v.publicKeyFamily==='unknown'||v.signatureFamily==='unknown'||usage.includes('unknown')||v.validity==='unknown'||Object.values(v.validation).includes('unknown')||
    (v.issuerIndex===null&&v.chainIndex!==null&&!['root','request'].includes(v.role));
   out.facts.push(manifestFact(f,item,'certificate',null,v.role==='request'?'certificate-request':'configuration',incomplete?'unknown':'configured',incomplete?'partial-source':null,{certificate:cert,protocol:{name:'TLS',endpointRole:'unknown'}}));
   if(incomplete){out.status='partial';out.reason='partial-source';}
  }else throw Error('unsupported declaration kind');
 }
 for(const d of out.details.filter(x=>x.kind==='certificate-declaration')){
  if(d.issuerIndex!==null&&!chainIndices.has(d.issuerIndex)){d.issuerIndex=null;out.status='partial';out.reason='unresolved-owner';const fact=out.facts.find(x=>x.line===d.line&&x.column===d.column&&x.certificate);if(fact){fact.evidence='unknown';fact.reason='unresolved-owner';}}
 }
 // Reject cycles in declared chain except explicit self-signed root metadata.
 const chain=new Map(out.details.filter(d=>d.kind==='certificate-declaration'&&d.chainIndex!==null).map(d=>[d.chainIndex,d]));
 for(const [start] of chain){
  const seen=new Set();let cur=start;
  while(chain.has(cur)){
   if(seen.has(cur))throw Error('declared chain cycle');seen.add(cur);
   const d=chain.get(cur),next=d.issuerIndex;
   if(next===null||next===cur&&d.role==='root')break;cur=next;
  }
 }
 // Preserve declared metadata on source facts for the advanced product
 // graph. Position lives on the fact; the detail is strictly closed metadata
 // with no path, host, identifier, source text or duplicate coordinates.
 for(const fact of out.facts){
  const detail=out.details.find(x=>x.line===fact.line&&x.column===fact.column);
  if(!detail)throw Error('manifest detail identity');
  const {ordinal,line,column,...protocolDetail}=detail;
  fact.protocolDetail=protocolDetail;
 }
 return out;
}
export async function analyzeProtocolSources(inputs,python){
 validateInput(inputs);
 const rows=new Map();
 const py=inputs.filter(f=>f.language==='python');if(py.length)parsePython(py,python,rows);
 const nodes=inputs.filter(f=>f.language==='javascript'||f.language==='typescript');if(nodes.length)await parseNode(nodes,rows);
 const configs=inputs.filter(f=>f.language==='config');
 if(configs.length){
  let ts;try{ts=createRequire(import.meta.url)('typescript');}catch{}
  for(const f of configs){
   if(!ts){rows.set(f.ordinal,setupRow(f,'unavailable','missing-parser'));continue;}
   try{rows.set(f.ordinal,parseManifest(ts,f));}catch{rows.set(f.ordinal,setupRow(f,'rejected','unsupported-form'));}
  }
 }
 const out=[...rows.values()].sort((a,b)=>a.ordinal-b.ordinal);
 for(const row of out){
  row.facts=[...new Map(row.facts.map(x=>[JSON.stringify(x),x])).values()].sort(sort);
  row.details.sort(sort);
  if(row.status==='parsed'&&row.facts.some(x=>x.evidence==='unknown')){row.status='partial';row.reason='partial-source';}
  if(row.facts.length>4096||row.details.length>4096){row.facts=[];row.details=[];row.status='partial';row.reason='limit';}
 }
 // Model cap across all sources. Incomplete rows cannot imply absence.
 if(out.reduce((n,r)=>n+r.facts.length,0)>4096)for(const r of out){r.facts=[];r.details=[];r.status='partial';r.reason='limit';}
 return {version:1,rows:out};
}
// Synthetic-only transcript classification. The parser is pure; never call
// runOpenSSL/probeTls. No advanced source facts or deployment claims can arise
// from this diagnostic fixture function, even if all supplied labels agree.
export async function syntheticHandshakeProjection(x){
 if(!exact(x,['synthetic','output','exitCode','errorCode','ageSeconds','maximumAgeSeconds'],['verificationHost','certificateEvidence'])||
    x.synthetic!==true||typeof x.output!=='string'||x.output.length>128*1024||
    !(x.exitCode===null||Number.isSafeInteger(x.exitCode))||
    ![null,'TIMEOUT','ETIMEDOUT','ENOENT','ENOBUFS','ERR_CHILD_PROCESS_STDIO_MAXBUFFER'].includes(x.errorCode)||
    !(x.ageSeconds===null||Number.isSafeInteger(x.ageSeconds)&&x.ageSeconds>=0)||
    !pos(x.maximumAgeSeconds,86400*366)||
    (Object.hasOwn(x,'verificationHost')&&(typeof x.verificationHost!=='string'||x.verificationHost.length>253)))throw Error('synthetic transcript contract');
 const {parseHandshake}=await import('../../src/lib/tls-inventory.ts');
 const context=x.verificationHost?{identityVerification:{host:x.verificationHost,mode:'required'}}:{};
 if(x.certificateEvidence)context.certificateEvidence=x.certificateEvidence;
 const parsed=parseHandshake({output:x.output,exitCode:x.exitCode,errorCode:x.errorCode},context);
 const offered=x.output.split(/\r?\n/).map(line=>/^Offered groups:\s*(\S+)\s*$/.exec(line)).filter(Boolean);
 const candidates=offered.length===1&&offered[0][1].length<=512?offered[0][1].split(':'):[];
 const offeredGroups=candidates.length<=16?candidates.map(selection):[];
 const stale=x.ageSeconds===null?null:x.ageSeconds>x.maximumAgeSeconds;
 const keyFamily=parsed.leafCertificatePublicKeyType===null?'unknown':cv(parsed.leafCertificatePublicKeyType,certFamilies);
 const signatureFamily=value=>({
  'rsa_pss_rsae_sha256':'RSA','rsa_pss_rsae_sha384':'RSA','rsa_pkcs1_sha256':'RSA','sha256WithRSAEncryption':'RSA',
  'ecdsa_secp256r1_sha256':'ECDSA','ecdsa_secp384r1_sha384':'ECDSA','ecdsa-with-SHA256':'ECDSA','ed25519':'Ed25519','ed448':'Ed448'
 })[value]??'unknown';
 return {kind:'synthetic-handshake',evidence:'synthetic-only',observed:false,offeredGroups,
  negotiatedGroup:parsed.negotiatedGroup===null?null:selection(parsed.negotiatedGroup),
  protocol:parsed.protocol==='TLSv1.2'?'TLS1.2':parsed.protocol==='TLSv1.3'?'TLS1.3':null,
  outcome:parsed.outcome,reason:parsed.reason,certificateValidation:parsed.certificateValidation,hostnameValidation:parsed.hostnameValidation,
  handshakeSignatureFamily:signatureFamily(parsed.peerHandshakeSignatureScheme),certificateKeyFamily:keyFamily,
  certificateSignatureFamily:signatureFamily(parsed.leafCertificateIssuerSignatureAlgorithm),chainLength:parsed.presentedCertificateChainLength,
  stale,validationUsable:false,verifiedHybridKeyExchange:false,deploymentEvidence:'not-collected'};
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
 try{
  const chunks=[];let bytes=0;for await(const chunk of process.stdin){bytes+=chunk.length;if(bytes>9*1024*1024)throw Error('request too large');chunks.push(chunk);}
  const raw=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));const req=JSON.parse(raw);if(!exact(req,['version','files'])||req.version!==1)throw Error('request version');
  const result=await analyzeProtocolSources(req.files,process.argv[2]);console.log(JSON.stringify(result));
 }catch{console.log(JSON.stringify({version:1,error:'unsupported-form',rows:[]}));process.exitCode=2;}
}
