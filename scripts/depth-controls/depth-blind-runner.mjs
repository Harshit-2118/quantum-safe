// Portable native scanner replay for sealed original development cases only.
// Does not execute fixture code, import target modules, inspect external data,
// access environment-selected configs, or substitute regex for missing parsers.
import {readFileSync,existsSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {join,isAbsolute} from "node:path";
import {createRequire} from "node:module";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
const [root,python]=process.argv.slice(2);
if(process.argv.length!==4||!root||!python||!isAbsolute(root)||!isAbsolute(python))throw Error("explicit trusted root and interpreter required");
const PH="8442c7b51d6db453a85240350daaceae17c53570b75554ac38cdd33dc649a65c",LH="ceebca23be60c29187dd05cabe571a88a8e811e1fb9ee63414c9123685b77fcc",FH="7703aa6e32e9717adfaf75be96a33d447a1f9c4bd23186f3556ff80d5061d8a0";
const sha=b=>createHash("sha256").update(b).digest("hex");
const planRaw=readFileSync(new URL("./depth-plan.json",import.meta.url));
const labelsRaw=readFileSync(new URL("./depth-labels.json",import.meta.url));
const frameworkRaw=readFileSync(new URL("./framework-triples-plan.json",import.meta.url));
if(sha(planRaw)!==PH||sha(labelsRaw)!==LH||sha(frameworkRaw)!==FH)throw Error("sealed plan/labels changed");
const plan=JSON.parse(planRaw),labels=JSON.parse(labelsRaw),frameworks=JSON.parse(frameworkRaw);
const oracle=new Map(labels.labels.map(x=>[x.id,x]));
if(plan.cases.length!==100||oracle.size!==100||labels.planSha256!==PH||frameworks.fixtures.length!==15||new Set(plan.cases.map(x=>x.id)).size!==100||plan.cases.some(x=>!oracle.has(x.id)))throw Error("invalid frozen membership");
const lib=join(root,"src","lib");
globalThis.__dirname=lib; // existing worker loader native ESM compatibility.
const get=async p=>import(pathToFileURL(join(lib,p)).href);
const {scanText}=await get("scanner.ts");
const {annotatePython,annotatePythonProject}=await get("python-source-context.ts");
const require=createRequire(pathToFileURL(join(root,"package.json")));
let nodeProject=null,nodeState="unavailable";
try{require.resolve("typescript");nodeProject=(await get("javascript-project.ts")).annotateJavaScriptProject;nodeState="installed";}
catch(e){if(e?.code!=="MODULE_NOT_FOUND"&&e?.code!=="ERR_MODULE_NOT_FOUND")nodeState="analysis-error";}
const settingsWorker=join(lib,"python-settings-context.py");
const settingsAvailable=existsSync(settingsWorker);
const invocations={pythonSingle:0,pythonProject:0,nodeProject:0,settingsWorker:0};
const counts=xs=>Object.fromEntries([...new Set(xs)].map(k=>[k,xs.filter(x=>x===k).length]));
const pathCmp=(a,b)=>a<b?-1:a>b?1:0;
function key(x){return JSON.stringify([x.path,x.line,x.provider,x.family,x.role,x.evidence]);}
function counter(rows){const out=new Map();for(const x of rows){const k=key(x);out.set(k,(out.get(k)||0)+1);}return out;}
function diff(a,b){return [...a].flatMap(([k,n])=>n>(b.get(k)||0)?[{fact:JSON.parse(k),count:n-(b.get(k)||0)}]:[]);}
function compare(expected,actual){const e=counter(expected),a=counter(actual);return {missing:diff(e,a),extra:diff(a,e)};}
function provider(c){
 if(typeof c!=="string")return "unknown";
 if(c.startsWith("hashlib."))return "hashlib";
 if(c.startsWith("hmac."))return "hmac";
 if(c.startsWith("cryptography."))return "cryptography";
 if(c.startsWith("Crypto.")||c.startsWith("Cryptodome."))return c.split(".")[0];
 if(c.startsWith("node:crypto.")||c.startsWith("crypto."))return "node:crypto";
 if(c.startsWith("webcrypto.")||c.startsWith("globalThis.crypto.subtle."))return "webcrypto";
 if(c.startsWith("node:tls.")||c.startsWith("tls."))return "node:tls";
 if(c.startsWith("jose."))return "jose";
 if(c.startsWith("jsonwebtoken."))return "jsonwebtoken";
 return "unknown";
}
function role(d,p){
 const op=d.operation;
 if(op==="hash"||op==="digest")return "digest";
 if(op==="message-authentication"||op==="mac"||op==="hmac")return "mac";
 // Setting constructor/configuration does not establish use; no role promotion.
 if(op)return op;
 if(p==="hashlib")return "digest";
 if(p==="hmac"||d.resolvedCallee?.endsWith(".createHmac"))return "mac";
 if(d.resolvedCallee?.endsWith(".createHash")||d.resolvedCallee?.endsWith(".hash")||d.resolvedCallee?.endsWith(".digest"))return "digest";
 return "unknown";
}
function records(report){
 const anchors=new Map((report.boundSourceSites??[]).map(x=>[x.ordinal,x]));
 return report.findings.flatMap((f,i)=>{
  if(!f.dataFlow)return [];
  const d=f.dataFlow,a=anchors.get(i+1),p=provider(d.resolvedCallee),r=role(d,p);
  const known=p!=="unknown"&&r!=="unknown"&&typeof d.algorithm==="string"&&d.algorithm!=="unknown"&&d.algorithmStatus!=="unresolved-key-type";
  // No display fallback when a native source anchor is required; evidence call
  // position can support line-level identity if present, not invented columns.
  const call=d.evidence?.filter(x=>x.kind==="call"||x.kind==="source-call").at(-1);
  const line=Number.isSafeInteger(a?.line)?a.line:Number.isSafeInteger(call?.line)?call.line:null;
  return [{path:f.file,line,column:a?.column??call?.column??null,displayLine:f.line,displayColumn:f.column??null,
    provider:p,family:d.algorithm??"unknown",role:r,evidence:"bound-static",
    context:d.method==="python-declared-body-inventory"?"declared-body":"unknown",
    sourceKind:f.sourceContext?.kind??"unknown",known:known&&line!==null,conditional:!!d.conditional,
    rawRole:d.operation??null,rawCallee:d.resolvedCallee??null,method:d.method??null}];
 });
}
async function native(c){
 const entries=c.files.filter(f=>/\.(?:py|[cm]?js|jsx|[cm]?ts|tsx)$/i.test(f.path));
 const input=entries.map(f=>({path:f.path,source:f.source,findings:scanText(f.source,f.path)}));
 if(c.language==="python"){
  if(!input.length)return {reports:[],status:"no-source"};
  if(input.length===1){invocations.pythonSingle++;const f=input[0],r=await annotatePython(f.source,python,f.findings,f.path);return {reports:[{path:f.path,...r}],status:r.status};}
  invocations.pythonProject++;const r=await annotatePythonProject(input,python,false,true);
  return {reports:r.files,status:r.summary?.status??"unknown",projectIssues:r.summary?.issues?.map(i=>i.reason)??[]};
 }
 if(!nodeProject)return {reports:[],status:nodeState==="unavailable"?"parser-unavailable":"analysis-error"};
 invocations.nodeProject++;const r=nodeProject(input,false,{rootTsconfig:c.files.find(f=>f.path==="tsconfig.json")?.source});
 return {reports:r.files,status:r.issues?.length?"partial":"parsed",projectIssues:r.issues?.map(i=>i.reason)??[]};
}
function settings(c){
 // Explicit synthetic selection only for the sealed settings fixtures. No ambient
 // config/environment is accessed; generic digest profiles are outside this worker's
 // closed Django/Flask settings vocabulary and remain unmeasured as such.
 if(!settingsAvailable)return {status:"unavailable",facts:[],unknown:[],reason:"settings-sidecar-unavailable"};
 const f=c.files.filter(x=>/\.(?:py|json|toml|yaml|yml)$/.test(x.path)).sort((a,b)=>pathCmp(a.path,b.path));
 const pathById=new Map(f.map((x,i)=>["input-"+(i+1),x.path]));
 let settingsModule=null;
 if(c.family==="django"||c.framework==="django"){
  const p=f.find(x=>x.path.endsWith("settings.py"));if(p)settingsModule=p.path.slice(0,-3).replaceAll("/",".");
 }
 const selectedConfig=c.requirements?.includes("explicit-synthetic-profile-selected")?f.filter(x=>x.path.endsWith(".json")).map(x=>x.path):[];
 invocations.settingsWorker++;
 const proc=spawnSync(python,["-I","-B",settingsWorker,"--settings-context-v1"],{
  input:JSON.stringify({version:1,files:f.map(({path,source})=>({path,source})),selection:{...(settingsModule?{settingsModule}:{}),configFiles:selectedConfig},profiles:{}}),
  encoding:"utf8",timeout:15000,maxBuffer:2*1024*1024,cwd:root
 });
 if(![0,2].includes(proc.status)||!proc.stdout)return {status:"analysis-error",facts:[],unknown:[],reason:"settings-worker-failed"};
 let o;try{o=JSON.parse(proc.stdout);}catch{return {status:"analysis-error",facts:[],unknown:[],reason:"settings-worker-invalid"};}
 const facts=[],unknown=[];
 // Only one explicit proven closed taxonomy mapping. Unknown hashers and
 // settings names are not promoted to supported cryptographic families.
 for(const x of o.settings??[]){
  if(x.key!=="PASSWORD_HASHERS"||x.container!=="selected-settings")continue;
  const path=pathById.get(x.source?.fileId),line=x.source?.line;
  if(x.state!=="known"||!path||!Number.isSafeInteger(line)){unknown.push({key:"PASSWORD_HASHERS",state:x.state});continue;}
  for(const v of x.value?.recognized??[]){
   if(v==="django-pbkdf2")facts.push({path,line,column:x.source.column,provider:"django",family:"PBKDF2",role:"configuration",evidence:"configured-policy",context:"unknown",known:true,sourceKind:"selected-settings"});
   else unknown.push({key:"PASSWORD_HASHERS",state:"other-or-unmapped-configured"});
  }
 }
 return {status:o.status,selection:o.selection?.state,reasonCodes:o.reasons??[],facts,unknown,
 frameworkRecords:o.coverage?.frameworkRecords??0,settingRecords:o.coverage?.settingRecords??0};
}
function skipped(c,label,reason){return {id:c.id,state:"skip",classification:"unavailable",fidelity:"unavailable",expected:label.expectedFacts,expectedCardinality:label.expectedCardinality,expectedDisposition:label.expectedDisposition,actual:{reason},semantic:{state:"unavailable"},context:{state:"unavailable"}};}
const bridge=spawnSync(python,["-X","utf8","-I","-S","-B",join(root,"scripts/depth-native-replay.py")],
 {encoding:"utf8",timeout:300000,maxBuffer:4194304});
if(bridge.status!==0)throw Error("native development replay failed: "+(bridge.error?.code??bridge.status));
const receipts=JSON.parse(bridge.stdout);
const tls=nodeProject?(await get("javascript-tls.ts")).analyzeJavaScriptTls:null;
function nativeFacts(c,receipt){
 if(!receipt)throw Error("missing native receipt");
 if(receipt.status==="parser-unavailable")return null;
 if(!["parsed","partial"].includes(receipt.status)||receipt.files.length!==c.files.length)
  throw Error("invalid receipt");
 const rows=receipt.files.map((f,i)=>{
  if(f.sha256!==c.files[i].sha256||f.ordinal!==i+1||!["parsed","partial","parse-error"].includes(f.status))throw Error("invalid file");
  const facts=f.observations.map(x=>{
   const provider=x.api.slice(0,x.api.lastIndexOf("."));
   let family=x.family,role=x.role,evidence="bound-static";
   if(x.api==="crypto/hmac.New"&&x.configuration.digest==="SHA-256"){family="HMAC-SHA256";role="mac";}
   if(x.api==="crypto/x509.ParseCertificate"){family="X509";role="certificate-parsing";}
   if(x.api==="crypto/rand.Read"){family="random";role="random-generation";}
   if(x.api==="javax.crypto.Cipher.getInstance"&&family==="AES"&&x.configuration.mode==="GCM")family="AES-GCM";
   if(role==="factory")role="configuration";
   if(x.api==="java.security.Signature.getInstance")role="signature-configuration";
   if(x.api==="java.security.Signature.initVerify")role="verification-configuration";
   if(x.api==="crypto/tls.Config"||x.api==="javax.net.ssl.SSLContext.getInstance")evidence="configured-policy";
   return {path:c.files[i].path,line:x.start.line,column:x.start.column,provider,family,role,evidence,
    context:f.reasonCodes.includes("build-context-unknown")?"build-tag-conditional":"unknown",known:x.certainty==="definite"&&family!=="unknown",raw:x};
  });
  return {path:c.files[i].path,status:f.status,facts,reasonCodes:f.reasonCodes};
 });
 return {reports:rows,status:receipt.status};
}
// Describe syntax around the exact native call. This cannot establish runtime activation.
function lexicalContext(c,f){
 if(c.language==="python")return receipts.contexts[c.id]?.find(([path,line,col])=>
  path===f.path&&line===f.line&&col===f.column)?.[3];
 if(c.language==="go"||c.language==="java"||!f.column)return;
 const file=c.files.find(x=>x.path===f.path);
 if(!file)return;
 const ts=require("typescript");
 const source=ts.createSourceFile(file.path,file.source,ts.ScriptTarget.Latest,true);
 const directive=source.statements[0];
 const mode=directive&&ts.isExpressionStatement(directive)&&ts.isStringLiteral(directive.expression)?directive.expression.text:null;
 let result;
 function visit(node){
  if(ts.isCallExpression(node)){
   const pos=source.getLineAndCharacterOfPosition(node.getStart(source));
   if(pos.line+1===f.line&&pos.character+1===f.column){
    for(let n=node.parent;n;n=n.parent){
     if(!ts.isFunctionLike(n))continue;
     const parent=n.parent;
     if(ts.isCallExpression(parent)&&ts.isPropertyAccessExpression(parent.expression)
       &&["get","post","put","delete","patch"].includes(parent.expression.name.text)
       &&parent.arguments.length>1&&ts.isStringLiteral(parent.arguments[0])
       &&parent.arguments[0].text.startsWith("/")&&parent.arguments.includes(n))result="route-body";
     else if(mode==="use server"&&[ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.AsyncKeyword]
       .every(k=>n.modifiers?.some(m=>m.kind===k)))result="server-action";
     else result=mode==="use client"?"client-module":"declared-body";
     break;
    }
   }
  }
  ts.forEachChild(node,visit);
 }
 visit(source);
 return result;
}
async function analyze(c,label){
 const started=performance.now();
 for(const f of c.files){if(sha(f.source)!==f.sha256)throw Error("fixture digest mismatch");}
 const compiled=["go","java"].includes(c.language);
 if(!compiled&&c.language!=="python"&&!nodeProject)return nodeState==="unavailable"?skipped(c,label,"native-typescript-parser-unavailable"):{...skipped(c,label,"native-analyzer-load-error"),state:"fail",classification:"analysis-error",fidelity:"native-node-parser"};
 const base=compiled?nativeFacts(c,receipts[c.id]):await native(c);
 if(!base)return skipped(c,label,"native-toolchain-unavailable");
 const actual=base.reports.flatMap(compiled?r=>r.facts:records);
 if(!compiled&&c.language!=="python"&&tls){
  const result=tls(c.files.filter(f=>/\.[cm]?[jt]sx?$/.test(f.path)));
  if(result.limited)throw Error("incomplete TLS analysis");
  for(const o of result.observations){
   if(o.consumer==="node.tls.connect"&&o.role==="client"&&o.confidence==="high")
    actual.push({path:o.file,line:o.line,column:o.column,provider:"node:tls",family:"TLS",role:"client-configuration",
     evidence:"configured-policy",known:true,settings:o.settings});
  }
 }
 const status=base.reports.map(r=>({path:r.path,status:r.status,reasonCodes:r.reasonCodes??[],summary:r.flowSummary?{resolvedCalls:r.flowSummary.resolvedCalls,unresolvedCalls:r.flowSummary.unresolvedCalls,limitReached:r.flowSummary.limitReached}:null}));
 const family=c.family??c.framework;
 const frameworkCase=["django","flask","fastapi","express","next"].includes(family);
 const explicitProfile=c.requirements?.includes("explicit-synthetic-profile-selected");
 const configExpected=label.expectedFacts.filter(f=>f.evidence==="configured-policy");
 const needsSettings=c.language==="python"&&(frameworkCase||explicitProfile);
 const setting=needsSettings?settings(c):null;
 const profile=explicitProfile?receipts[c.id]:null;
 if(profile?.status==="selected"&&setting?.selection==="selected-synthetic-profile"){
  setting.facts.push(...profile.facts);
 }
 const known=actual.filter(f=>f.known),unknown=actual.filter(f=>!f.known);
 known.push(...(setting?.facts??[]));
 const parseError=status.some(x=>x.status==="parse-error");
 const unavailable=status.some(x=>x.status.includes("unavailable"))||base.status.includes("unavailable");
 const hardError=status.some(x=>x.status==="project-error")||base.status==="analysis-error"||setting?.status==="analysis-error";
 // Digest profile evidence requires both a selected profile and a bound AST call.
 const profileMissing=explicitProfile&&(!profile||!setting||setting.status==="unavailable"||profile.status==="selected"&&setting.selection!=="selected-synthetic-profile");
 const configUnavailable=configExpected.length&&needsSettings&&(!setting||setting.status==="unavailable");
 const unmeasured=configUnavailable?configExpected:[];
 const scopedExpected=label.expectedFacts.filter(f=>!unmeasured.includes(f));
 const semantic=compare(scopedExpected,known);
 const explicitIncomplete=base.status==="partial"||!!base.projectIssues?.length||status.some(x=>x.summary?.unresolvedCalls||x.summary?.limitReached||x.status!=="parsed")||unknown.length>0||setting?.status==="partial"||!!setting?.unknown?.length;
 let state,classification,semanticState;
 if(hardError||semantic.extra.length){state="fail";classification=semantic.extra.length?"extra-definite":"analysis-error";semanticState="fail";}
 else if(unavailable){state="skip";classification="unavailable";semanticState="unavailable";}
 else if(profileMissing||configUnavailable||frameworkCase&&c.language==="python"&&setting?.status==="unavailable"&&label.expectedFacts.length===0){
  // Report measured operation subset without claiming unimplemented settings.
  state="skip";classification="unmeasured-settings-or-context";semanticState=semantic.missing.length?"fail":"partial-operation-subset";
  if(semantic.missing.length&&!profileMissing){state="fail";classification="missing-supported-operation";}
 }
 else if(label.expectedDisposition==="unsupported"){
  // Explicit per-config rejection retains other safe settings evidence and is
  // reported as partial rather than rejecting the whole request. The frozen
  // duplicate-key behavior is satisfied only by the exact reason and zero
  // operation/extra evidence; no TP/TN credit and no case-ID special-casing.
  const rejectedDuplicate=label.reason==="duplicate-config-key"&&setting?.status==="partial"&&setting.reasonCodes?.includes("duplicate-key")&&explicitIncomplete&&!known.length&&!semantic.extra.length&&!semantic.missing.length;
  const actualUnsupported=parseError||setting?.status==="rejected"||rejectedDuplicate;
  state=actualUnsupported?"pass":"fail";classification=actualUnsupported?"unsupported-control":"missing-explicit-unsupported";semanticState=classification;
 }
 else if(semantic.missing.length){state="fail";classification="missing-expected-operation";semanticState="fail";}
 else if(label.expectedDisposition==="unknown"){
  // A safety control only. Unknown has no positive or negative truth credit.
  const measured=status.length===c.files.filter(f=>/\.(?:java|go|py|[cm]?[jt]sx?)$/i.test(f.path)).length&&status.length>0&&status.every(x=>["parsed","partial"].includes(x.status));
  state=measured&&!known.length&&!label.expectedFacts.length&&!parseError?"pass":"fail";
  classification="abstention";semanticState="abstention";
 }
 else if(parseError){state="fail";classification="unexpected-parse-error";semanticState="fail";}
 else {state="pass";classification=label.expectedFacts.length?"tp":"tn";semanticState="pass";}
 for(const f of known)f.context=lexicalContext(c,f)??f.context??"unknown";
 const needContext=label.expectedFacts.filter(f=>f.context!=="unknown");
 const remaining=[...known];
 let contextMatches=0;
 for(const e of needContext){
  const i=remaining.findIndex(a=>key(a)===key(e)&&a.context===e.context);
  if(i!==-1){contextMatches++;remaining.splice(i,1);}
 }
 const contextState=needContext.length?(contextMatches===needContext.length?"pass":"unmeasured-or-missing"):"not-scored";
 if(contextState==="unmeasured-or-missing"&&state==="pass"){state="fail";classification="missing-context";}
 const displayAnchors=known.filter(f=>f.evidence==="bound-static").map(f=>({path:f.path,line:f.line,column:f.column,displayLine:f.displayLine,displayColumn:f.displayColumn,
   equal:f.line===f.displayLine&&f.column===f.displayColumn}));
 return {id:c.id,state,classification,fidelity:state==="skip"?"unavailable":compiled?"native-"+c.language:c.language==="python"?"native-python":"native-node-parser",expected:label.expectedFacts,expectedCardinality:label.expectedCardinality,expectedDisposition:label.expectedDisposition,
  actual:{facts:known,unknown,statuses:status,projectIssues:base.projectIssues??[],settings:setting,explicitIncomplete,reason:state==="skip"?classification:null},
  semantic:{state:semanticState,...semantic,unmeasured},context:{state:contextState,expected:needContext.length,matched:contextMatches},display:{observedAnchors:displayAnchors.length,equalAnchors:displayAnchors.filter(a=>a.equal).length,anchors:displayAnchors},
  elapsedMs:performance.now()-started};
}
const rows=[],frameworkRows=[];
for(const c of plan.cases){try{rows.push(await analyze(c,oracle.get(c.id)));}catch(e){rows.push({...skipped(c,oracle.get(c.id),"controlled-analyzer-or-harness-error"),state:"fail",classification:"analysis-error",fidelity:["python","java","go"].includes(c.language)?"native-"+c.language:"native-node-parser",actual:{reason:"controlled-analyzer-or-harness-error",type:e?.name??"Error"}});}}
for(const f of frameworks.fixtures){
 const c={...f,language:["django","flask","fastapi"].includes(f.framework)?"python":f.framework==="next"?"typescript":"javascript"};
 const l={expectedFacts:f.expected,expectedCardinality:f.expected.length,expectedDisposition:f.variant==="positive"?"eligible":f.variant==="negative"?"negative":"unknown"};
 try{frameworkRows.push(await analyze(c,l));}catch(e){frameworkRows.push({...skipped(c,l,"controlled-analyzer-or-harness-error"),state:"fail",classification:"analysis-error",fidelity:["python","java","go"].includes(c.language)?"native-"+c.language:"native-node-parser"});}
}
const byLanguage={};
for(const lang of Object.keys(plan.counts)){
 const r=rows.filter(x=>plan.cases.find(c=>c.id===x.id).language===lang);
 byLanguage[lang]={total:r.length,states:counts(r.map(x=>x.state)),classifications:counts(r.map(x=>x.classification)),semantic:counts(r.map(x=>x.semantic.state)),contexts:counts(r.map(x=>x.context.state))};
}
console.log(JSON.stringify({version:1,planSha256:PH,labelsSha256:LH,frameworkPlanSha256:FH,parserAvailability:{python:"explicit-native-worker",node:nodeState,settings:settingsAvailable},results:rows,counts:counts(rows.map(r=>r.state)),classifications:counts(rows.map(r=>r.classification)),byLanguage,frameworkResults:frameworkRows,frameworkCounts:counts(frameworkRows.map(r=>r.state)),contextCounts:counts(rows.map(r=>r.context.state)),invocations,
 fidelityNotes:"Source-only scanner, no fixture execution; Go/Java native source-only adapters. Context is lexical only, JS/TS requires installed parser. Semantic call line/provider/family/role/evidence separate from display anchors and framework context. Unknown safety controls require successful analysis without definite facts and never count as TN. Settings explicitly selected only on synthetic settings cases. Framework triples excluded from distinct behavior counts."}));
process.exitCode=[...rows,...frameworkRows].some(r=>r.state==="fail")?1:[...rows,...frameworkRows].some(r=>r.state==="skip"||r.state==="disputed")?2:0;
