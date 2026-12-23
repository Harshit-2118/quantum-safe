// Trusted portable blind challenge runner. Loads scanner-owned modules, never
// imports, executes or writes fixture source. Frozen labels loaded separately.
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {join,isAbsolute} from "node:path";
import {createRequire} from "node:module";
import {createHash} from "node:crypto";
const [root,python]=process.argv.slice(2);
if(!root||!python||!isAbsolute(root)||!isAbsolute(python))throw Error("explicit trusted root and interpreter required");
const planBytes=readFileSync(new URL("./precision-challenge-plan.json",import.meta.url));
const labelBytes=readFileSync(new URL("./precision-challenge-labels.json",import.meta.url));
const sha=b=>createHash("sha256").update(b).digest("hex");
const h=sha(planBytes),lh=sha(labelBytes);
if(h!=="224bcf4e7e37221ce65d561317f263152571e23e5c59416b11b4a2d09bb70cd8"||lh!=="1f7d06a57d44a929d768cd27b6817fbc96d7ca7bb2fa1082053c0fd444edaee0")throw Error("frozen plan or labels changed");
const plan=JSON.parse(planBytes),labels=JSON.parse(labelBytes);
if(labels.planHash!==h||plan.cases.length!==56||labels.labels.length!==56)throw Error("frozen membership invalid");
const oracle=new Map(labels.labels.map(v=>[v.id,v]));
if(oracle.size!==56||new Set(plan.cases.map(v=>v.id)).size!==56||plan.cases.some(v=>!oracle.has(v.id)))throw Error("duplicate challenge IDs");
globalThis.__dirname=join(root,"src","lib");
// Node native type-strip compatibility for existing product worker path.
const get=async p=>import(pathToFileURL(join(root,"src","lib",p)).href);
const {scanText}=await get("scanner.ts");
const {annotatePython,annotatePythonProject}=await get("python-source-context.ts");
const req=createRequire(pathToFileURL(join(root,"package.json")));
let nodeProject=null,parserState="missing-parser";
try{req.resolve("typescript");nodeProject=(await get("javascript-project.ts")).annotateJavaScriptProject;parserState="installed";}
catch(e){if(e?.code!=="MODULE_NOT_FOUND"&&e?.code!=="ERR_MODULE_NOT_FOUND")parserState="worker-failed";}
function role(f){
 const d=f.dataFlow;
 if(!d)return "unknown";
 if(d.operation)return d.operation==="hash"?"digest":d.operation==="message-authentication"?"mac":d.operation;
 if(d.resolvedCallee?.startsWith("hashlib."))return "digest";
 if(d.resolvedCallee==="hmac.new"||/\.createHmac$/.test(d.resolvedCallee??""))return "mac";
 if(/\.(?:createHash|hash|digest)$/.test(d.resolvedCallee??""))return "digest";
 return "unknown";
}
function safeCallee(c){
 if(typeof c!=="string")return null;
 // Both spellings denote the Node builtin when the scanner's bound callee
 // names crypto.*; unrelated providers are never normalized.
 return c.startsWith("crypto.")?"node:"+c:c;
}
function observed(f){
 const d=f.dataFlow;
 return {path:f.file,line:f.line,column:f.column??1,algorithm:d.algorithm,callee:safeCallee(d.resolvedCallee),role:role(f),evidence:"bound-static",method:d.method,algorithmStatus:d.algorithmStatus??null,context:f.sourceContext?.kind??"unknown",
 rawRole:d.operation??null,rawCallee:d.resolvedCallee,evidenceCoordinates:d.evidence.filter(x=>x.kind==="call"||x.kind==="source-call").map(x=>({line:x.line,column:x.column??null,path:x.path??f.file})),
 };
}
const key=(f,display)=>JSON.stringify([f.path,f.line,display?f.column:null,f.algorithm,f.callee,f.role]);
const counts=(xs,display)=>{const m=new Map();for(const f of xs){const k=key(f,display);m.set(k,(m.get(k)??0)+1);}return m;};
const minus=(a,b)=>{const out=[];for(const [k,v] of a)if(v>(b.get(k)??0))out.push({key:JSON.parse(k),count:v-(b.get(k)??0)});return out;};
function compare(e,a,display){const ex=counts(e,display),ac=counts(a,display);return {missing:minus(ex,ac),extra:minus(ac,ex)};}
async function analyze(c){
 const expected=oracle.get(c.id);
 const files=c.files.map(f=>{if(sha(f.source)!==f.sha256)throw Error("fixture digest mismatch");return {path:f.path,source:f.source,findings:scanText(f.source,f.path)};});
 let reports=[];
 if(c.language==="python"){
  if(files.length===1){const f=files[0];reports=[{path:f.path,...await annotatePython(f.source,python,f.findings,f.path)}];}
  else reports=(await annotatePythonProject(files,python,false,true)).files;
 }else if(nodeProject)reports=nodeProject(files).files;
 else return {id:c.id,state:parserState==="missing-parser"?"skip":"fail",fidelity:parserState==="missing-parser"?"unavailable":"native-node-parser",expected:expected.expected,expectedDisposition:expected.disposition,actual:{reason:parserState},semantic:{state:"unavailable"},display:{state:"unavailable"}};
 const statuses=reports.map(r=>({path:r.path,status:r.status,summary:r.flowSummary?{resolvedCalls:r.flowSummary.resolvedCalls,unresolvedCalls:r.flowSummary.unresolvedCalls,limitReached:r.flowSummary.limitReached}:null}));
 let bound=reports.flatMap(r=>r.findings.filter(f=>f.dataFlow).map(observed));
 // Generic bound invocation with no known key family is recorded separately.
 const unknown=bound.filter(f=>f.algorithmStatus==="unresolved-key-type"||!f.algorithm||f.algorithm==="unknown");
 const definite=bound.filter(f=>!unknown.includes(f));
 const semantic=compare(expected.expected,definite,false),display=compare(expected.expected,definite,true);
 const unavailable=statuses.some(r=>r.status.includes("unavailable"));
 const parseError=statuses.some(r=>r.status==="parse-error");
 const explicitIncomplete=statuses.some(r=>r.summary?.unresolvedCalls||r.summary?.limitReached||r.status!=="parsed")||unknown.length>0;
 let semanticState,state;
 if(unavailable){state="skip";semanticState="unavailable";}
 else if(semantic.extra.length||semantic.missing.length){state="fail";semanticState="fail";}
 else if(expected.disposition==="unsupported"){state=parseError?"pass":"fail";semanticState=parseError?"unsupported-control":"fail";}
 else if(expected.disposition==="unknown"){state="disputed";semanticState="abstention";} // no TN credit even with valid empty result
 else if(parseError){state="fail";semanticState="fail";}
 else {state="pass";semanticState="pass";}
 const displayState=unavailable?"unavailable":semanticState==="pass"?(display.missing.length||display.extra.length?"fail":"pass"):semanticState==="fail"?"not-comparable":semanticState;
 // A semantic pass with wrong visible location is a separate display failure.
 if(state==="pass"&&displayState==="fail")state="fail";
 return {id:c.id,state,fidelity:unavailable?"unavailable":c.language==="python"?"native-python":"native-node-parser",expected:expected.expected,expectedDisposition:expected.disposition,
 actual:{definite,unknown,statuses,explicitIncomplete},semantic:{state:semanticState,...semantic},display:{state:displayState,...display}};
}
const rows=[];
const t=performance.now();
for(const c of plan.cases){try{rows.push(await analyze(c));}catch(e){rows.push({id:c.id,state:"fail",fidelity:c.language==="python"?"native-python":"native-node-parser",expected:oracle.get(c.id).expected,expectedDisposition:oracle.get(c.id).disposition,actual:{reason:"controlled-analyzer-error",type:e?.name??"Error"},semantic:{state:"fail"},display:{state:"not-comparable"}});}}
const tally=xs=>Object.fromEntries([...new Set(xs)].map(k=>[k,xs.filter(x=>x===k).length]));
const receipt={version:1,planSha256:h,labelsSha256:lh,parserState,elapsedMs:performance.now()-t,results:rows,counts:tally(rows.map(x=>x.state)),semanticCounts:tally(rows.map(x=>x.semantic.state)),displayCounts:tally(rows.map(x=>x.display.state))};
console.log(JSON.stringify(receipt));
process.exitCode=rows.some(r=>r.state==="fail")?1:rows.some(r=>r.state==="skip"||r.state==="disputed")?2:0;
