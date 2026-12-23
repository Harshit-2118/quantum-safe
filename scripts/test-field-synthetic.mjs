// Independent frozen synthetic challenge. All source strings are inert input data.
import { readFileSync } from "node:fs";
import { fileURLToPath,pathToFileURL } from "node:url";
import { resolve,join } from "node:path";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
const root=process.env.FIELD_SCANNER_ROOT?resolve(process.env.FIELD_SCANNER_ROOT):fileURLToPath(new URL("../",import.meta.url));
const lib=join(root,"src","lib");
globalThis.__dirname=lib; // scoped native type-strip compatibility for existing product worker path.
const get=async(name)=>import(pathToFileURL(join(lib,name)).href);
const {scanText,aggregateResults}=await get("scanner.ts");
const {annotatePython,annotatePythonProject}=await get("python-source-context.ts");
const {detectPqcSignals}=await get("quantum-score.ts");
const python=process.env.QS_TEST_PYTHON;
if(!python)throw new Error("explicit trusted Python required");
const plan=JSON.parse(readFileSync(new URL("./field-challenge-plan.json",import.meta.url),"utf8"));
const req=createRequire(pathToFileURL(join(root,"package.json")));
let jsProject=null,jsReason="missing-parser";
try {req.resolve("typescript");jsProject=(await get("javascript-project.ts")).annotateJavaScriptProject;}
catch(e){if(e?.code!=="MODULE_NOT_FOUND"&&e?.code!=="ERR_MODULE_NOT_FOUND"){jsReason="worker-failed";}}
let audit=null;
try { audit=(await get("field-purpose.ts")).auditFieldFinding; }catch(e){if(e?.code!=="ERR_MODULE_NOT_FOUND")throw e;}
const invocations={pythonSingle:0,pythonProject:0,pqWorker:0,nodeProject:0,missingPythonControl:0};
const py=(p)=>p.endsWith(".py");
const js=(p)=>/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(p);
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const key=(f)=>JSON.stringify([f.path,f.line,f.algorithm,f.callee,f.role]);
const role=(f)=>f.dataFlow?.operation??(
 f.dataFlow?.resolvedCallee?.startsWith("hashlib.")?"digest":
 f.dataFlow?.resolvedCallee==="hmac.new"?"mac":
 /createHmac$/.test(f.dataFlow?.resolvedCallee??"")?"mac":
 /(?:createHash|\.hash)$/.test(f.dataFlow?.resolvedCallee??"")?"digest":"unknown");
const facts=(findings)=>findings.filter(f=>f.dataFlow).map(f=>({path:f.file,line:f.line,column:f.column??1,algorithm:f.dataFlow.algorithm,callee:f.dataFlow.resolvedCallee,role:role(f),evidence:"bound-static",method:f.dataFlow.method,context:f.sourceContext?.kind??"unknown",algorithmStatus:f.dataFlow.algorithmStatus,hasCaller:!!f.dataFlow.callChains?.length,conditional:!!f.dataFlow.conditional}));
const counts=(arr)=>{const m=new Map();for(const f of arr){const k=key(f);m.set(k,(m.get(k)??0)+1);}return m;};
const difference=(a,b)=>{const out=[];for(const [k,v] of a){const n=v-(b.get(k)??0);if(n>0)out.push({fact:JSON.parse(k),count:n});}return out;};
function row(c,actual,statuses){
 const a=counts(actual),e=counts(c.expectedFacts??[]),missing=difference(e,a),extra=difference(a,e);
 const unavailable=statuses.some(s=>s.status.includes("unavailable")||s.status==="missing-parser");
 const unavailablePaths=new Set(statuses.filter(s=>s.status.includes("unavailable")||s.status==="missing-parser").map(s=>s.path));
 const knownMissing=missing.filter(x=>!unavailablePaths.has(x.fact[0]));
 const failed=statuses.some(s=>s.status==="worker-failed"||s.status==="project-error");
 const parseError=statuses.some(s=>s.status==="parse-error");
 const allowed=c.allowedAbstentions??[];
 let state="pass",classification=(c.expectedFacts?.length??0)>0?"tp":"tn";
 if(failed||extra.length||(knownMissing.length&&!allowed.length)){state="fail";classification=extra.length?"fp":knownMissing.length?"fn":"worker-failed";}
 else if(unavailable){state="skip";classification="unavailable";}
 else if(knownMissing.length){state="disputed";classification="abstention";}
 else if(parseError){if(allowed.includes("parse-error")){state="pass";classification="parse-control";}else{state="fail";classification="unexpected-parse-error";}}
 // Positive certainty never counts an unbound/extra operation. Optional columns are
 // enforced when present; current frozen plan mostly declares the line multiset.
 const cols=(c.expectedFacts??[]).filter(f=>typeof f.column==="number");
 if(cols.some(f=>!actual.some(a=>key(a)===key(f)&&a.column===f.column))){state="fail";classification="column-mismatch";}
 const langs=new Set(Object.keys(c.files).filter(p=>py(p)||js(p)).map(p=>py(p)?"python":"node"));
 const fidelity=state==="skip"?"unavailable":langs.size===2?"mixed-native":langs.has("python")?"native-python":"native-node-parser";
 return {id:c.id,state,fidelity,classification,expected:c.expectedFacts??[],expectedCardinality:c.cardinality??0,actual:{facts:actual,statuses,reasons:unavailable?["missing-parser"]:[]},missing,extra};
}
async function legacy(c){
 const entries=Object.entries(c.files);
 const pyfiles=entries.filter(([p])=>py(p)).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const jsfiles=entries.filter(([p])=>js(p)).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 let findings=[],statuses=[];
 if(pyfiles.length===1){
  invocations.pythonSingle++;const f=pyfiles[0],r=await annotatePython(f.source,python,f.findings,f.path);
  findings.push(...r.findings);statuses.push({path:f.path,status:r.status,summary:r.flowSummary?{resolvedCalls:r.flowSummary.resolvedCalls,unresolvedCalls:r.flowSummary.unresolvedCalls,limitReached:r.flowSummary.limitReached}:null});
 }else if(pyfiles.length>1){
  invocations.pythonProject++;const r=await annotatePythonProject(pyfiles,python,false,true);
  for(const f of r.files){findings.push(...f.findings);statuses.push({path:f.path,status:f.status,summary:f.flowSummary?{resolvedCalls:f.flowSummary.resolvedCalls,unresolvedCalls:f.flowSummary.unresolvedCalls,limitReached:f.flowSummary.limitReached}:null});}
 }
 if(jsfiles.length){
  if(jsProject){
   invocations.nodeProject++;const r=jsProject(jsfiles);
   for(const f of r.files){findings.push(...f.findings);statuses.push({path:f.path,status:f.status});}
  }else statuses.push(...jsfiles.map(f=>({path:f.path,status:jsReason})));
 }
 return {findings,statuses};
}
function pq(c){
 const files=Object.entries(c.files).filter(([p])=>py(p)).sort(([a],[b])=>cmp(a,b)).map(([path,source],i)=>({path,source,input:i+1}));
 const payload={files};if(c.requirements?.projectRoots)payload.projectRoots=c.requirements.projectRoots;
 invocations.pqWorker++;const r=spawnSync(python,["-I","-S","-B",join(lib,"python-pq-inventory.py")],{input:JSON.stringify(payload),encoding:"utf8",timeout:20000,cwd:root,maxBuffer:4*1024*1024});
 if(r.status!==0)return row(c,[],files.map(f=>({path:f.path,status:"worker-failed"})));
 const result=JSON.parse(r.stdout);
 const actual=result.facts.filter(f=>f.state==="resolved"&&f.provenance==="documented"&&!["reference","configuration","unknown"].includes(f.operation)).map(f=>({path:files.find(a=>a.input===f.input)?.path??"<unknown>",line:f.line,column:f.column,algorithm:f.parameter,callee:f.provider,role:f.operation,evidence:"bound-static",method:"pq-worker"}));
 return row(c,actual,files.map(f=>({path:f.path,status:result.status,reasons:result.reasons})));
}
const skipped=(c,reason)=>({id:c.id,state:"skip",fidelity:"unavailable",classification:"unavailable",expected:c.expectedFacts??[],actual:{reason,reasons:[reason]}});
async function semantic(c){
 if(c.requirements?.analyzer==="pq")return pq(c);
 if(c.requirements?.analyzer==="cli")return skipped(c,"CLI-only control awaits actual CLI lane");
 const r=await legacy(c);
 const all=facts(r.findings);
 // The frozen plan permits these abstentions. Keep every observation and
 // the old all-operations verdict, and require the companion crosswalk
 // to prove exact caller provenance and operation roles.
 const allowed=c.allowedAbstentions??[];
 const alternatives=all.filter(f=>f.conditional && f.hasCaller &&
   all.some(g=>g.conditional && g.hasCaller && g.algorithm!==f.algorithm &&
     g.path===f.path && g.line===f.line && g.column===f.column &&
     g.callee===f.callee && g.role===f.role));
 const withheld=all.filter(f=>
   (allowed.includes("ambiguous-caller") && alternatives.includes(f)) ||
   (allowed.includes("unresolved-key-type") && f.algorithmStatus==="unresolved-key-type" &&
    f.algorithm==="Signature API" && ["signing","verification"].includes(f.role)));
 const original=row(c,all,r.statuses);
 // Withholding never excuses a parser failure or an unrelated extra.
 if(withheld.length && r.statuses.some(s=>s.status!=="parsed"))return original;
 if(!withheld.length)return original;
 const verdict=row(c,all.filter(f=>!withheld.includes(f)),r.statuses);
 verdict.actual.withheldOperations=withheld;
 verdict.actual.allOperationsVerdict=original.state;
 if(verdict.state==="pass")verdict.classification="permitted-abstention";
 return verdict;
}
async function purpose(c){
 if(!audit)return skipped(c,"field-purpose consumer not yet installed");
 const r=await legacy(c);
 const checks=r.findings.map(f=>({line:f.line,rule:f.rule.name,classification:audit(f),bound:!!f.dataFlow,assessment:f.assessment??null}));
 const scores=Object.entries(c.files).filter(([p])=>py(p)).map(([p,s])=>detectPqcSignals(s)).flat();
 const readiness=aggregateResults(r.findings,Object.keys(c.files).length,{filesWithPqc:Number(scores.length>0),signals:scores}).readiness;
 // A targeted verification question for the statically bound HMAC role is
 // allowed; it is not an instruction to change the algorithm or a production claim.
 const bad=checks.filter(f=>f.classification?.recommendation==="purpose-supported"&&
   !(c.requirements.context==="authentication"&&f.bound&&f.classification.reason==="authentication-purpose"));
 const allowed=['none','verify-context','purpose-supported'];
 const malformed=checks.filter(f=>!allowed.includes(f.classification?.recommendation)||!["bound-operation","parsed-candidate","text-only"].includes(f.classification?.evidence)||f.classification.runtimeEvidence!=="not-collected"||f.classification.scoreCredit!==0);
 const noOp=["reference","configuration","comment","text","shadowed"].includes(c.requirements.context);
 const missing=c.requirements.context==="unavailable";
 if(missing){
   const source=c.files["main.py"];
   invocations.missingPythonControl++;const absent=await annotatePython(source,python+".field-synthetic-missing",scanText(source,"main.py"),"main.py");
   const report=aggregateResults(absent.findings,1,{filesWithPqc:0,signals:[]});
   const {reportScope}=await get("web-scan-report.ts");
   const scope=reportScope({...report,coverage:{schemaVersion:"1.0",status:"partial",inputsAttempted:1,inputsScanned:1,inputsUnscanned:0,omittedLines:0,entries:[{input:"upload",index:1,mode:"syntax-fallback",status:"partial",omittedLines:0,reasons:["syntax-unavailable"]}]}});
   return {id:c.id,state:absent.status==="parser-unavailable"&&scope.status==="partial"&&scope.readiness===null?"pass":"fail",fidelity:"native-type-strip",classification:"purpose-guard",expected:c.expectedFacts,expectedCardinality:c.cardinality,actual:{parserStatus:absent.status,coverageStatus:scope.status,readiness:scope.readiness}};
 }
 const fail=bad.length||malformed.length||noOp&&checks.some(f=>f.classification.evidence==="bound-operation");
 return {id:c.id,state:fail?"fail":"pass",fidelity:"native-type-strip",classification:"purpose-guard",expected:c.expectedFacts??[],expectedCardinality:c.cardinality??0,expectedRequirements:c.requirements,actual:{checks,score:readiness.score,statuses:r.statuses}};
}
let cases=plan.decision_units.filter(c=>["PY","JS","X","P"].includes(c.partition));
if(process.env.FIELD_ONLY){const set=new Set(process.env.FIELD_ONLY.split(","));cases=cases.filter(c=>set.has(c.id));}
if(process.env.FIELD_CASE_FILE){
 const candidate=JSON.parse(readFileSync(process.env.FIELD_CASE_FILE,"utf8"));
 const original=plan.decision_units.find(c=>c.id===candidate.id);
 if(!original||!["PY","JS","X"].includes(original.partition)||
    Object.keys(candidate.files).some(p=>!Object.hasOwn(original.files,p))||
    JSON.stringify(candidate.expectedFacts)!==JSON.stringify(original.expectedFacts)||
    JSON.stringify(candidate.requirements)!==JSON.stringify(original.requirements)||
    JSON.stringify(candidate.allowedAbstentions)!==JSON.stringify(original.allowedAbstentions))
   throw new Error("invalid synthetic reduction");
 for(const [p,text] of Object.entries(candidate.files)){
   const old=original.files[p].split("\n"),next=text.split("\n");
   if(old.length!==next.length||next.some((line,i)=>line!==old[i]&&line!==""))throw new Error("reduction must preserve coordinates");
 }
 cases=[{...original,files:candidate.files}];
}
const rows=[];
for(const c of cases){try {rows.push(c.partition==="P"?await purpose(c):await semantic(c));}catch(e){rows.push({id:c.id,state:"fail",fidelity:"native-type-strip",classification:"harness-or-product-failure",expected:c.expectedFacts,actual:{reason:"safe-harness-or-product-error",type:e?.name??"Error"}});}}
const minis=[],variants=[];
if(!process.env.FIELD_ONLY&&!process.env.FIELD_CASE_FILE){
 for(const c of plan.mini_projects)minis.push(await semantic(c));
 for(const c of plan.variants)variants.push(await semantic(c));
}
console.log(JSON.stringify({results:rows,miniProjects:minis,variants,invocations,parser:jsProject?"installed":jsReason}));
