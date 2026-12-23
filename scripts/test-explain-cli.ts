import {pathToFileURL} from "node:url";
/** Dependency-free actual CLI launch and contract tests; scanner receipts below are synthetic controls. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {spawnSync} from "node:child_process";
import {verifyArtifacts,finalizeArtifacts,validateComparison} from "./review-pair-contract";
import {explainFolder,render,worksheet} from "./explain-review-pair";
import {projectCoverage} from "./explain-coverage";
import {TLS_SOURCE_UNVERIFIED} from "../src/lib/source-tls-report";
import {readExplanation} from "../src/lib/explanation";
const results:{id:string;status:"pass"|"fail"}[]=[];
async function test(id:string,f:()=>unknown|Promise<unknown>){try{await f();results.push({id,status:"pass"});}catch{results.push({id,status:"fail"});}}
const tmp=mkdtempSync(join(tmpdir(),"qs-explain CLI Ω "));
const root=resolve(".");
const node=process.execPath;
const cmd=(script:string,args:string[])=>spawnSync(node,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--disable-warning=ExperimentalWarning","--import",pathToFileURL(join(root,"scripts/review-desk-register.mjs")).href,join(root,"scripts",script),...args],{cwd:tmp,encoding:"utf8",timeout:60000,maxBuffer:1024*1024});
async function make(id:string,mode:"restricted"|"detailed"){
 const dir=join(tmp,id);mkdirSync(dir);
 const bytes=readFileSync(join(root,"tests/review-desk/examples",id+".json"));
 const build=spawnSync(node,[join(root,"scripts/build-review-desk.mjs"),join(dir,"review.html")],{cwd:root,encoding:"utf8",timeout:30000});assert.equal(build.status,0);
 writeFileSync(join(dir,"comparison.json"),bytes);
 finalizeArtifacts(dir,await validateComparison(bytes,mode,"closed-only"),mode,process.versions.node,"3.12.16");
 await verifyArtifacts(dir,"closed-only");return dir;
}
try{
 const d=await make("jwt-measured","detailed"),r=await make("restricted","restricted");
 await test("actual-json-one-bounded-object",()=>{const p=cmd("explain-review-pair.ts",[d,"--closed-only","--json"]);assert.equal(p.status,0);assert.equal(p.stderr,"");assert(readExplanation(JSON.parse(p.stdout)));assert(p.stdout.length<16000);assert(!p.stdout.includes(tmp));});
 await test("count-only-stdout",()=>{const p=cmd("explain-review-pair.ts",[d,"--closed-only"]);assert.equal(p.status,0);assert(!p.stdout.includes("verify-signature"));assert(p.stdout.includes("Unequal visible rows"));});
 await test("explicit-detail",async()=>{const e=await explainFolder(d,true);const text=render(e,true);assert(text.includes("verify-signature"));assert(text.includes("disabled"));assert(text.includes("enabled"));});
 await test("restricted-after-detailed",async()=>{const e=await explainFolder(r,true),s=render(e,true);assert(s.includes("Restricted"));assert(!s.includes("verify-signature"));assert.equal(e.explanation.unequalRows,0);});
 await test("worksheet-pending-only",async()=>{const w=worksheet(await explainFolder(d,true));assert.equal(w.questions.length,4);assert(w.questions.every(q=>q.state==="pending-human-review"));});
 await test("worksheet-json-actual",()=>{const p=cmd("explain-review-pair.ts",[r,"--closed-only","--worksheet","--json"]);assert.equal(p.status,0);const w=JSON.parse(p.stdout);assert.equal(w.restricted,true);assert(!p.stdout.includes("verify-signature"));});
 await test("invalid-option-safe",()=>{const p=cmd("explain-review-pair.ts",[d,"--detailed","--json"]);assert.equal(p.status,3);assert(!p.stdout.includes(tmp));assert.equal(p.stderr,"");});
 await test("wrong-folder-safe",()=>{const p=cmd("explain-review-pair.ts",[join(tmp,"PRIVATE_CANARY"),"--closed-only","--json"]);assert.equal(p.status,5);assert(!p.stdout.includes("CANARY"));assert(!p.stderr.includes("CANARY"));});
 await test("tampered-html-refusal",()=>{writeFileSync(join(d,"review.html"),"canary html");const p=cmd("explain-review-pair.ts",[d,"--closed-only","--json"]);assert.equal(p.status,5);assert(!p.stdout.includes("canary"));});
 const ledger=(n:number)=>({discovered:n,eligible:n,admitted:n,parsed:n,analyzed:n,unsupported:0,skipped:0,failed:0,notParsed:0,notAnalyzed:0,reasons:[]});
 const receipt={schemaVersion:"1.13",summary:{totalFilesScanned:3,totalFindings:1,incomplete:false},sourceTls:{version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",coverage:{python:{mode:"bounded",inputs:1,reasons:[]},node:{mode:"bounded",inputs:2,reasons:[]}},boundaries:TLS_SOURCE_UNVERIFIED,observations:[],admission:{version:"tls-admission-1",python:ledger(1),node:ledger(2)}},syntaxAnalysis:{pythonAnalyzerVersion:"synthetic",files:[{path:"PRIVATE_SOURCE",status:"parsed"},{path:"ANOTHER",status:"parsed"}]},coverage:{skipped:[],errors:[],longLines:[]}};
 await test("synthetic-census-counts",()=>{const v=projectCoverage(receipt);assert.equal(v.languages.python.counts?.admitted,1);assert.equal(v.languages.node.counts?.analyzed,2);assert.equal(v.parserStatuses?.parsed,2);assert.equal(v.excludedFileCount,null);assert(!JSON.stringify(v).includes("PRIVATE_SOURCE"));});
 await test("synthetic-node-parser-constrained",()=>{const node={...ledger(2),parsed:0,analyzed:0,notParsed:2,reasons:["analysis-failed"]};const v=projectCoverage({...receipt,summary:{...receipt.summary,incomplete:true},sourceTls:{...receipt.sourceTls,coverage:{...receipt.sourceTls.coverage,node:{mode:"partial",inputs:2,reasons:["analysis-failed"]}},admission:{...receipt.sourceTls.admission,node}}});assert.equal(v.languages.node.mode,"partial");assert.equal(v.languages.node.counts?.notParsed,2);assert.equal(v.languages.node.counts?.analyzed,0);});
 await test("synthetic-zero-node-census",()=>{const v=projectCoverage({...receipt,sourceTls:{...receipt.sourceTls,coverage:{...receipt.sourceTls.coverage,node:{mode:"not-inspected",inputs:0,reasons:[]}},admission:{...receipt.sourceTls.admission,node:ledger(0)}}});assert.equal(v.languages.node.counts?.discovered,0);});
 await test("synthetic-flow-limit-separate",()=>{const v=projectCoverage({...receipt,syntaxAnalysis:{...receipt.syntaxAnalysis,files:[{path:"known",status:"parsed",flow:{limitReached:true}}]}});assert.equal(v.parserStatuses?.parsed,1);assert.equal(v.parsedWithFlowLimits,1);});
 await test("coverage-duplicate-status-not-double-counted",()=>{const v=projectCoverage({...receipt,coverage:{skipped:[{}],errors:[{}],longLines:[{}]}});assert.equal(v.reportedSkippedEntries,1);assert.equal(v.reportedErrorEntries,1);assert.equal(v.reportedLongLineEntries,1);assert.equal(v.inventory.scanned,3);});
 await test("synthetic-unavailable",()=>{const v=projectCoverage({...receipt,sourceTls:undefined,syntaxAnalysis:undefined});assert.equal(v.languages.node.counts,null);assert.equal(v.parserStatuses,null);});
 await test("synthetic-null-direction",()=>{const v=projectCoverage({...receipt,syntaxAnalysis:{...receipt.syntaxAnalysis,files:[{path:"private",status:"parser-unavailable"}]}});assert.equal(v.parserStatuses?.["parser-unavailable"],1);});
 await test("synthetic-duplicate-rejected",()=>{assert.throws(()=>projectCoverage({...receipt,syntaxAnalysis:{...receipt.syntaxAnalysis,files:[{path:"same",status:"parsed"},{path:"same",status:"parsed"}]}}));});
 await test("synthetic-unknown-status-safe",()=>{const v=projectCoverage({...receipt,syntaxAnalysis:{...receipt.syntaxAnalysis,files:[{path:"PRIVATE",status:"PRIVATE_CANARY"}]}});assert.equal(v.parserStatuses?.other,1);assert(!JSON.stringify(v).includes("CANARY"));});
 await test("doctor-untrusted-path",()=>{const p=cmd("explain-doctor.ts",["--python","relative-secret","--out-parent",tmp,"--json"]);assert.equal(p.status,3);assert(!p.stdout.includes("secret"));});
 await test("doctor-browser-disabled",()=>{const p=cmd("explain-doctor.ts",["--python",node,"--out-parent",tmp,"--browser-off","--json"]);assert.equal(p.status,4);const d=JSON.parse(p.stdout);assert(!d.scanEvidence);assert.equal(d.checks.find((x:{id:string})=>x.id==="browser-test").state,"disabled");});
 await test("doctor-invalid-output-parent",()=>{const p=cmd("explain-doctor.ts",["--python",node,"--out-parent",join(tmp,"missing"),"--json","--browser-off"]);assert.equal(p.status,4);assert.equal(JSON.parse(p.stdout).checks.find((x:{id:string})=>x.id==="output-parent").state,"unavailable");});
 await test("coverage-help",()=>{const p=cmd("explain-coverage.ts",["--help"]);assert.equal(p.status,0);assert(p.stdout.includes("INVENTORY_REPORT"));});
 await test("coverage-malformed",()=>{const path=join(tmp,"bad-private.json");writeFileSync(path,"PRIVATE");const p=cmd("explain-coverage.ts",[path,"--json"]);assert.equal(p.status,5);assert(!p.stdout.includes("PRIVATE"));assert(!p.stderr.includes("PRIVATE"));});
 await test("tour-prereq-no-output",()=>{const p=cmd("tour-review-pair.ts",["--python",node,"--out",join(tmp,"tour-new"),"--json"]);assert.equal(p.status,4);assert.equal(JSON.parse(p.stdout).status,"prerequisites-unavailable");});
}finally{rmSync(tmp,{recursive:true,force:true});}
console.log(JSON.stringify({version:1,lane:"native actual CLI + synthetic receipt projections; installed stack not credited",results}));
if(results.some(r=>r.status==="fail"))process.exitCode=1;
