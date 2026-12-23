// Track10 post-exposure alternative projection ONLY. Original first-look predictor remains unchanged.
// Run trusted scanner-owned modules; never execute, import or write target source.
import {projectSourceFamily} from "./source-family-v2.mjs";
import {readFileSync,existsSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {join,isAbsolute} from "node:path";
import {createHash} from "node:crypto";
import {createRequire} from "node:module";
import {spawnSync} from "node:child_process";
const [root,python,planPath]=process.argv.slice(2);
if(!root||!python||!planPath||![root,python,planPath].every(isAbsolute))throw Error("explicit trusted paths required");
const PLAN_SHA="1b4f5ebacf73237ef33ec2d83abadf749a9fc9124244c4921fd543166d9bca8e";
const sha=x=>createHash("sha256").update(x).digest("hex");
const raw=readFileSync(planPath);if(sha(raw)!==PLAN_SHA)throw Error("public plan digest mismatch");
const plan=JSON.parse(raw),cases=plan.cases;
if(plan.version!==1||!Array.isArray(cases)||cases.length!==111||new Set(cases.map(c=>c.id)).size!==111)throw Error("public plan membership");
const lib=join(root,"src","lib");globalThis.__dirname=lib;
const get=async n=>import(pathToFileURL(join(lib,n)).href);
const {scanTextWithCoverage}=await get("scanner.ts");
const {annotatePython,annotatePythonProject}=await get("python-source-context.ts");
const {DETECTION_RULES}=await get("crypto-rules.ts");
const {auditFieldFinding}=await get("field-purpose.ts");
const vocab=JSON.parse(readFileSync(join(root,"scripts/depth-report-vocab.json"),"utf8"));
const familySet=new Set([...DETECTION_RULES.map(x=>x.name),...(vocab.sourceFamilies??[])]);familySet.add("AES API");familySet.add("unknown");
const req=createRequire(pathToFileURL(join(root,"package.json")));
let nodeProject=null,nodeVersion=null,nodeStatus="unavailable";
try{const t=req("typescript");nodeVersion=t.version;nodeProject=(await get("javascript-project.ts")).annotateJavaScriptProject;nodeStatus="available";}
catch(e){if(e?.code!=="MODULE_NOT_FOUND"&&e?.code!=="ERR_MODULE_NOT_FOUND")nodeStatus="analysis-error";}
const settingsWorker=join(lib,"python-settings-context.py");
const settingsAvailable=existsSync(settingsWorker);
let checkerAudit=null;
const checkerPath=join(lib,"typescript-virtual-project.mjs");
if(existsSync(checkerPath)){try{checkerAudit=(await get("typescript-virtual-project.mjs")).analyzeVirtualTypeScriptProject;}catch{}}
function runChecker(c,files){
 if(!c.requirements.some(r=>["typescript-checker","typescript-type-value","typescript-path-alias","typescript-project"].includes(r)))return null;
 if(!checkerAudit)return {status:"unavailable",reasonCodes:["dedicated-checker-audit-unavailable"],files:[],resolutions:[]};
 try{
  const fs=files.filter(f=>["javascript","typescript","config"].includes(f.language)&&!f.path.endsWith(".yaml")&&!f.path.endsWith(".yml")&&!f.path.endsWith(".toml"));
  const config=c.requirements.includes("typescript-path-alias")||c.requirements.includes("typescript-project")?fs.find(f=>f.path.endsWith("tsconfig.json"))?.path??null:null;
  const r=checkerAudit({version:1,files:fs.map(({path,source})=>({path,source})),config,generatedPairs:[]});
  const facts=(x)=>x.map(({kind,line,column,authority,declaration,argumentTypes})=>({kind,line,column,...(authority?{authority}:{}),...(declaration?{declaration}:{}),...(argumentTypes?{argumentTypes}:{})}));
  return {status:r.status,reasonCodes:r.reasonCodes,checkerScope:r.checkerScope,mode:r.mode,files:r.files.map(f=>({ordinal:fs[f.ordinal-1]?.ordinal??null,sha256:f.sha256,status:f.status,syntaxDiagnostics:f.syntaxDiagnostics,checkerDiagnostics:f.checkerDiagnostics,syntaxFacts:facts(f.syntaxFacts),checkerFacts:facts(f.checkerFacts)})),resolutions:r.resolutions.map(x=>({from:fs[x.from-1]?.ordinal??null,to:x.to===null?null:fs[x.to-1]?.ordinal??null,status:x.status}))};
 }catch{return {status:"partial",reasonCodes:["checker-audit-failed"],files:[],resolutions:[]};}
}
const lex=new Set(["comment","docstring","import","import-alias","call","call-argument","string","code","reference","resolved-call","unknown"]);
const purposes=new Set(["application-or-unknown","test-only","framework-configuration","framework-injection","declared-body","route-body","server-action","client-module","expected-exception","example","workload","configuration","unknown","production","test","fixture","benchmark","dead-code","conditional","setup","static-source"]);
const roles=new Set([...(vocab.sourceRoles??[]),"digest","mac","key-generation","symmetric-key-generation","key-derivation","signature-configuration","verification-configuration","signing","verification","encryption","decryption","aead-configuration","random-bytes","random-generation","password-hashing","password-verification","salt-generation","rehash-check","token-encoding","token-decoding","configuration","constructor","factory","initialize","operation","update","key-agreement","key-agreement-phase","unknown"]);
const adviceSet=new Set(["verify-context","purpose-supported","none"]);
const adviceReason=new Set(["text-only","reference-only","purpose-unresolved","declared-body","digest-purpose","signature-purpose","encryption-purpose","derivation-purpose","key-purpose","authentication-purpose"]);
const contextKnown=x=>purposes.has(x)||lex.has(x)?x:"unknown";
const providers=[
 ["hashlib.","hashlib"],["hmac.","hmac"],["cryptography.","cryptography"],["Crypto.","Crypto"],["Cryptodome.","Cryptodome"],["nacl.","nacl"],["bcrypt.","bcrypt"],["argon2.","argon2"],["jwt.","jwt"],
 ["node:crypto.","node:crypto"],["crypto.","node:crypto"],["webcrypto.","webcrypto"],["globalThis.crypto.subtle.","webcrypto"],["jose.","jose"],["jsonwebtoken.","jsonwebtoken"],["ssl.","ssl"],["node:tls.","node:tls"],["tls.","node:tls"],["os.","os"],["secrets.","secrets"]];
function provider(c){return typeof c==="string"?providers.find(([p])=>c.startsWith(p))?.[1]??"unknown":"unknown";}
function role(d,p){
 if(roles.has(d.operation))return d.operation;
 if(d.operation==="message-authentication"||d.operation==="hmac")return "mac";
 if(d.operation==="hash")return "digest";
 if(p==="hashlib"&&/^hashlib\.(?:new|md5|sha1|sha224|sha256|sha384|sha512|sha3_224)$/.test(d.resolvedCallee))return "digest";
 if(d.resolvedCallee==="hmac.new"||d.resolvedCallee==="hmac.digest"||/^(?:node:)?crypto\.createHmac$/.test(d.resolvedCallee))return "mac";
 if(/^(?:node:)?crypto\.(?:createHash|hash)$/.test(d.resolvedCallee)||/^webcrypto\.subtle\.digest$/.test(d.resolvedCallee))return "digest";
 return "unknown";
}
const positiveInt=x=>Number.isSafeInteger(x)&&x>0&&x<2**31;
const safeReasons=new Set(["native-parser-unavailable","parser-unavailable","parse-error","annotation-error","project-parser-unavailable","project-limit","project-error","project-size-limit","invalid-module-path","invalid-or-ambiguous-input-path","project-analysis-error","source-line-or-finding-limit","syntax-error","unsupported-syntax","ambiguous-module","ambiguous-export","unresolved-export","external-or-missing-module","import-depth-limit","import-cycle","module-mutation","relative-import-outside-root","unresolved-module","unsupported-module","limit","node-limit","unsupported-context","project-analysis-partial","incomplete-graph"]);
const reason=x=>safeReasons.has(x)?x:"analyzer-reason-withheld";
function fileRows(report,f){
 const anchors=new Map((report.boundSourceSites??[]).map(a=>[a.ordinal,a]));
 const observations=[],textObservations=[];
 for(const [i,v] of report.findings.entries()){
  const d=v.dataFlow,projected=projectSourceFamily(v),fam=familySet.has(projected)?projected:"unknown";
  // No matched text, arbitrary symbols, guidance, source excerpt, filename or trace.
  const a=anchors.get(i+1),line=positiveInt(a?.line)?a.line:null,column=positiveInt(a?.column)?a.column:null;
  const ctx=contextKnown(v.sourceContext?.kind??"unknown");
  const explicitPurpose=contextKnown(v.sourceContext?.purposeContext??d?.purposeContext??v.purposeContext??"unknown");
  let advice={recommendation:"unknown",reason:"unknown"};
  if(auditFieldFinding){const q=auditFieldFinding(v);advice={recommendation:adviceSet.has(q?.recommendation)?q.recommendation:"unknown",reason:adviceReason.has(q?.reason)?q.reason:"unknown"};}
  if(!d){
    textObservations.push({family:fam,provider:"unknown",role:"unknown",evidence:"text-only",line:positiveInt(v.line)?v.line:null,column:positiveInt(v.column)?v.column:null,context:ctx,purposeContext:explicitPurpose,certainty:"unknown",advice});
    continue;
  }
  const p=provider(d.resolvedCallee),r=role(d,p);
  const certainty=d.algorithmStatus==="unresolved-key-type"||fam==="unknown"||p==="unknown"||r==="unknown"?"unknown":d.conditional||d.method==="python-declared-body-inventory"?"possible":"definite-static";
  observations.push({family:fam,provider:p,role:r,evidence:"bound-static",line,column,displayLine:positiveInt(v.line)?v.line:null,displayColumn:positiveInt(v.column)?v.column:null,context:ctx,purposeContext:d.method==="python-declared-body-inventory"?"declared-body":explicitPurpose,certainty,advice});
 }
 return {ordinal:f.ordinal,sha256:f.sha256,language:f.language,status:report.status,parserParsed:report.status==="parsed",reasonCodes:report.status==="parsed"?[]:[reason(report.status)],observations,textObservations,coverage:{resolvedCalls:report.flowSummary?.resolvedCalls??null,unresolvedCalls:report.flowSummary?.unresolvedCalls??null,limitReached:!!report.flowSummary?.limitReached}};
}
function missing(f,why){return {ordinal:f.ordinal,sha256:f.sha256,language:f.language,status:"unavailable",parserParsed:false,reasonCodes:[why],observations:[],textObservations:[],coverage:{resolvedCalls:null,unresolvedCalls:null,limitReached:false}};}
function language(p){return p.endsWith(".py")?"python":/\.(?:jsx?|mjs|cjs)$/.test(p)?"javascript":/\.(?:tsx?|mts|cts)$/.test(p)?"typescript":/\.(?:json|toml|ya?ml)$/.test(p)?"config":"other";}
function settings(caseRow,files){
 if(!settingsAvailable)return {status:"unavailable",reasonCodes:["settings-sidecar-unavailable"],observations:[],coverage:null};
 const fs=files.filter(f=>["python","config"].includes(f.language)).sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const byId=new Map(fs.map((f,i)=>["input-"+(i+1),f]));
 const selection={};
 // Synthetic settings selection is explicit in the public requirement. No ambient
 // source config or actual environment read. Select only admitted named data.
 if(caseRow.requirements.includes("synthetic-settings-selection")){
  const setting=fs.find(f=>f.path.endsWith("settings.py"));if(setting)selection.settingsModule=setting.path.slice(0,-3).replaceAll("/",".");
  selection.configFiles=fs.filter(f=>f.language==="config").map(f=>f.path);
 }
 const q=spawnSync(python,["-I","-S","-B",settingsWorker,"--settings-context-v1"],{input:JSON.stringify({version:1,files:fs.map(({path,source})=>({path,source})),selection,profiles:{}}),encoding:"utf8",timeout:15000,maxBuffer:2*1024*1024,cwd:root});
 if(![0,2].includes(q.status)||!q.stdout)return {status:"partial",reasonCodes:["settings-worker-failed"],observations:[],coverage:null};
 let o;try{o=JSON.parse(q.stdout);}catch{return {status:"partial",reasonCodes:["settings-worker-invalid"],observations:[],coverage:null};}
 const obs=[];
 const knownKeys=new Set(["PASSWORD_HASHERS","SIGNING_BACKEND","INSTALLED_APPS","MIDDLEWARE","SECURE_SSL_REDIRECT","SESSION_COOKIE_SECURE","CSRF_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY","CSRF_COOKIE_HTTPONLY","SECURE_HSTS_SECONDS","SECURE_HSTS_INCLUDE_SUBDOMAINS","SECURE_HSTS_PRELOAD","SECURE_PROXY_SSL_HEADER","DEBUG","SESSION_COOKIE_SAMESITE","CSRF_COOKIE_SAMESITE","WTF_CSRF_ENABLED","WTF_CSRF_SSL_STRICT","TESTING","SECRET_KEY","SECRET_KEY_FALLBACKS","SECURITY_PASSWORD_HASH","SECURITY_PASSWORD_SALT"]);
 const familyByToken={"django-pbkdf2":"PBKDF2","django-pbkdf2-sha1":"PBKDF2","django-argon2":"Argon2","django-bcrypt-sha256":"bcrypt","django-scrypt":"scrypt","django-md5":"MD5","django-sha1":"SHA-1","bcrypt":"bcrypt","argon2":"Argon2","pbkdf2-sha256":"PBKDF2","pbkdf2-sha512":"PBKDF2","scrypt":"scrypt"};
 const rolesClosed=new Set([...(vocab.settingsRoles??[]),"settings-module-selected-synthetic","password-hashers-configured","middleware-configured","applications-configured","signing-backend-configured","app-factory","app-created","route-registered","extension-initialized","dependency-injected","dependency-declared","dependency-override","dependency-overridden","route-declared","middleware-registered","framework-configuration","configuration"]);
 // Worker output is already closed. Preserve controlled role only, not detail or
 // setting values. Unknown family stays unknown; do not infer binding from setup.
 for(const r of o.settings??[]){
  if(!knownKeys.has(r.key))continue;
  const f=byId.get(r.source?.fileId);if(!f)continue;
  const tokens=Array.isArray(r.value?.recognized)?r.value.recognized:typeof r.value==="string"?[r.value]:[];
  const families=[...new Set(tokens.flatMap(t=>Object.hasOwn(familyByToken,t)?[familyByToken[t]]:[]))];
  for(const fam of families.length?families:["unknown"])obs.push({ordinal:f.ordinal,sha256:f.sha256,family:fam,provider:r.container==="selected-settings"?"django":"unknown",role:"configuration",evidence:"configured-policy",line:positiveInt(r.source?.line)?r.source.line:null,column:positiveInt(r.source?.column)?r.source.column:null,context:"framework-configuration",certainty:r.state==="known"&&fam!=="unknown"?"possible":"unknown",setting:r.key});
 }
 for(const r of o.frameworks??[]){
  const f=byId.get(r.source?.fileId);if(!f)continue;
  obs.push({ordinal:f.ordinal,sha256:f.sha256,family:"unknown",provider:["django","flask","fastapi"].includes(r.framework)?r.framework:"unknown",role:rolesClosed.has(r.role)?r.role:"framework-context",evidence:"framework-context",line:positiveInt(r.source?.line)?r.source.line:null,column:positiveInt(r.source?.column)?r.source.column:null,context:"framework-configuration",certainty:["synthetic-selection","static-declaration"].includes(r.certainty)?"possible":"unknown"});
 }
 const safeSettingReasons=new Set([...(vocab.settingsReasons??[]),"duplicate-key","invalid-config","selected-settings-module-unavailable","selected-config-unavailable","settings-module-cycle","framework-unknown-decorator","unsupported-settings-control","unresolved-binding-or-configuration","unknown-expression","unsupported-config-format","file-count-limit","input-size-limit","invalid-envelope","invalid-selection","invalid-profile","synthetic-settings-module-invalid","source-environment-mutation-unknown","framework-row-limit","internal-analysis-error"]);
 return {status:["complete","partial","rejected"].includes(o.status)?o.status:"partial",reasonCodes:(o.reasons??[]).map(x=>safeSettingReasons.has(x)?x:"settings-reason-withheld"),observations:obs,coverage:o.coverage?Object.fromEntries(Object.entries(o.coverage).filter(([k,v])=>["admittedFiles","parsedPythonFiles","appliedConfigFiles","frameworkRecords","settingRecords","unknownSettings","ambiguousFrameworkRecords"].includes(k)&&Number.isSafeInteger(v)&&v>=0)):null,selection:o.selection?.state??"unknown"};
}
function pathOk(p){return typeof p==="string"&&p.length<512&&!p.includes("\\")&&!p.startsWith("/")&&!p.includes(":")&&!p.split("/").some(x=>!x||x==="."||x==="..");}
async function one(c){
 const files=c.files.map((f,i)=>{if(!pathOk(f.path)||sha(Buffer.from(f.source,"utf8"))!==f.sha256)throw Error("public source digest");return {ordinal:i+1,path:f.path,source:f.source,sha256:f.sha256,language:language(f.path)};});
 if(new Set(files.map(f=>f.path.toLowerCase())).size!==files.length)throw Error("duplicate public path");
 const py=files.filter(f=>f.language==="python"),js=files.filter(f=>["javascript","typescript"].includes(f.language));
 const scan=f=>({path:f.path,source:f.source,...scanTextWithCoverage(f.source,f.path,4096)});
 const rows=[];let partialReasons=[],pyProject=false,nodeLinked=false,settingsResult=null;
 if(py.length){
  try{
   const input=py.map(f=>{const s=scan(f);if(s.omittedLines||s.regexErrors||s.findingLimitReached)throw Error("bounded source");return s;});
   if(input.length===1){const f=input[0],r=await annotatePython(f.source,python,f.findings,f.path);rows.push(fileRows(r,py[0]));}
   else {const r=await annotatePythonProject(input,python,false,true);pyProject=true;const by=new Map(r.files.map(f=>[f.path,f]));for(const f of py){const v=by.get(f.path);rows.push(v?fileRows(v,f):missing(f,"missing-worker-reply"));}
    if(r.summary?.status!=="parsed"||r.summary?.limitReached||r.summary?.issues?.length)partialReasons.push("python-project-partial");}
  }catch{for(const f of py)if(!rows.some(r=>r.ordinal===f.ordinal))rows.push(missing(f,"native-adapter-failed"));}
 }
 if(js.length){
  if(!nodeProject){for(const f of js)rows.push(missing(f,nodeStatus==="unavailable"?"native-parser-unavailable":"native-adapter-failed"));}
  else try{
   const input=js.map(f=>{const s=scan(f);if(s.omittedLines||s.regexErrors||s.findingLimitReached)throw Error("bounded source");return s;});
   // No ambient tsconfig execution. Explicit path-alias configuration is only
   // supplied via an approved scanner data contract; default project analyzer
   // cannot certify that capability merely because TypeScript is installed.
   const r=nodeProject(input,false,{});nodeLinked=true;
   const by=new Map(r.files.map(f=>[f.path,f]));for(const f of js){const v=by.get(f.path);rows.push(v?fileRows(v,f):missing(f,"missing-worker-reply"));}
   if(r.issues?.length||r.files.some(f=>f.flowSummary?.limitReached||f.flowSummary?.project?.incomplete))partialReasons.push("javascript-project-partial");
  }catch{for(const f of js)if(!rows.some(r=>r.ordinal===f.ordinal))rows.push(missing(f,"native-adapter-failed"));}
 }
 if(c.requirements.includes("python-framework-context")||c.requirements.includes("synthetic-settings-selection")){
  settingsResult=settings(c,files);if(settingsResult.status!=="complete")partialReasons.push("settings-partial-or-unavailable");
 }
 if(c.requirements.includes("express-framework-context")||c.requirements.includes("next-framework-context"))partialReasons.push("framework-context-not-established-by-general-parser");
 const checker=runChecker(c,files);
 if(c.requirements.includes("typescript-path-alias"))partialReasons.push("crypto-analyzer-explicit-path-alias-not-selected");
 if(checker&&checker.status!=="complete")partialReasons.push("dedicated-checker-partial-or-unavailable");
 for(const f of files.filter(x=>x.language==="config"))rows.push({ordinal:f.ordinal,sha256:f.sha256,language:"config",status:settingsResult?"settings-data":"unsupported",parserParsed:false,reasonCodes:settingsResult?[]:["configuration-not-operation-inventory"],observations:[],textObservations:[],coverage:null});
 rows.sort((a,b)=>a.ordinal-b.ordinal);
 if(rows.length!==files.length)throw Error("unsupported public member");
 const unavailable=rows.every(r=>r.status==="unavailable"||r.status==="unsupported");
 const partial=partialReasons.length>0||rows.some(r=>r.status!=="parsed"&&r.status!=="settings-data");
 return {id:c.id,language:c.language,requirements:c.requirements,sourceDigest:sha(JSON.stringify(files.map(f=>[f.ordinal,f.sha256]))),status:unavailable?"unavailable":partial?"partial":"parsed",reasonCodes:[...new Set(partialReasons)],files:rows,settings:settingsResult,checkerAudit:checker,capabilities:{nativePython:py.length>0&&rows.some(r=>r.language==="python"&&r.parserParsed),nativeNodeParser:!!nodeProject&&js.length>0,typescriptChecker:!!nodeProject&&js.some(f=>f.language==="typescript"),dedicatedCheckerAudit:!!checkerAudit&&checker!==null,pythonProject:pyProject,nodeProject:nodeLinked,pythonSettings:settingsAvailable&&settingsResult!==null,frameworkContext:c.requirements.includes("python-framework-context")&&settingsAvailable?"source-only":"unmeasured"}};
}
const results=[];
for(const c of cases){
 if(c.language==="go"||c.language==="java"||c.requirements.includes("resource-bound"))continue;
 try{results.push(await one(c));}
 catch{results.push({id:c.id,language:c.language,requirements:c.requirements,sourceDigest:sha(JSON.stringify(c.files.map((f,i)=>[i+1,f.sha256]))),status:"unavailable",reasonCodes:["controlled-runner-error"],files:[],settings:null,capabilities:{}});}
}
console.log(JSON.stringify({version:2,projection:"post-exposure-webcrypto-hmac-family-v2",planSha256:PLAN_SHA,toolchain:{node:process.version,typescript:nodeVersion,parserStatus:nodeStatus,python:"explicit-native-worker",settings:settingsAvailable},results}));
