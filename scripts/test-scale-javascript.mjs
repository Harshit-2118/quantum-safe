// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
// Real internal semantic worker through Node 24 type stripping + provided kit.
// All target source below is inert text; no target code is executed.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { annotateScalableJavaScriptProject } from "../src/lib/javascript-scale-project.ts";
import { annotateJavaScriptProject } from "../src/lib/javascript-project.ts";
import { scanText } from "../src/lib/scanner.ts";
const opts=new Map();
for(let i=2;i<process.argv.length;i+=2){
  assert(["--output","--case"].includes(process.argv[i])&&process.argv[i+1]);
  if(process.argv[i]==="--case")opts.set("--case",[...(opts.get("--case")??[]),process.argv[i+1]]);
  else {assert(!opts.has("--output"));opts.set("--output",process.argv[i+1]);}
}
const provider='export {createHash as externalDigest} from "node:crypto";';
const caller=(target="./a_provider.js",name="externalDigest")=>'import {externalDigest'+(name!=="externalDigest"?' as '+name:'')+'} from "'+target+'";\n'+name+'("sha512");';
const root=(language,n,custom={})=>{
 const ext=language==="typescript"?"ts":"js";
 const out={
   ["a_provider."+ext]:provider,
   ["z_consumer."+ext]:caller(),
   ["other/a_provider."+ext]:'export function externalDigest(v){return v;}'
 };
 for(let i=0;i<n-3;i++)out["m_"+String(i).padStart(4,"0")+"."+ext]='export const value='+i+';';
 for(const [k,v] of Object.entries(custom))if(v===null)delete out[k];else out[k]=v;
 return out;
};
const prepare=source=>Object.entries(source).map(([path,source])=>({path,source,findings:scanText(source,path)}));
const digest=source=>createHash("sha256").update(JSON.stringify(Object.entries(source).sort(([a],[b])=>a<b?-1:a>b?1:0))).digest("hex");
const cross=(result,name)=>result.files.filter(f=>name===undefined||f.path===name).flatMap(f=>f.findings.map((x,i)=>({x,f,i})).filter(({x})=>x.dataFlow?.method==="bounded-javascript-cross-module-flow"));
const exact=(result,name,line=2,column=1)=>{
 const rows=cross(result,name);
 assert.equal(rows.length,1,"exact bound caller multiplicity");
 const {x,f,i}=rows[0];
 assert.equal(x.rule.name,"SHA-512");
 assert.equal(x.dataFlow.resolvedCallee,"node:crypto.createHash");
 assert.equal(x.line,line);
 assert(f.boundSourceSites?.some(a=>a.ordinal===i+1&&a.line===line&&a.column===column),"expected exact invocation anchor");
 assert(x.dataFlow.evidence.some(e=>e.path!==name&&e.path?.startsWith("a_")),"provider anchor");
 assert(!x.dataFlow.evidence.some(e=>e.path?.startsWith("other/")),"decoy not used");
 return {exactCross:1,line,column,providerRelation:true};
};
const countScope=(result,n)=>{
 const s=result.scope;
 const union=[...s.graphPaths,...s.graphPartialPaths,...s.fallbackPaths,...s.unavailablePaths];
 assert.equal(new Set(union).size,n);assert.equal(union.length,n);
 assert.equal(s.graphAnalyzed+s.graphPartial+s.fileOnly+s.unavailable,n);
 assert(s.graphAnalyzed+s.graphPartial<=s.graphAdmitted&&s.graphAdmitted<=n);
 assert(s.workFiles<=2*n);
 return {graphAdmitted:s.graphAdmitted,graphAnalyzed:s.graphAnalyzed,graphPartial:s.graphPartial,fileOnly:s.fileOnly,unavailable:s.unavailable,units:s.units,workFiles:s.workFiles,workBytes:s.workBytes,incomplete:s.incomplete,reasonCounts:s.reasonCounts};
};
const run=(src)=>{
 const input=prepare(src);
 const started=performance.now(),result=annotateScalableJavaScriptProject(input);
 return {result,elapsedMs:Math.round(performance.now()-started),inputDigest:digest(src),inputFiles:input.length,inputBytes:input.reduce((n,f)=>n+Buffer.byteLength(f.source),0)};
};
const testCases=[];
const t=(id,expected,fn)=>testCases.push({id,expected,fn});
function capacity(id,language,n){
 const ext=language==="typescript"?"ts":"js";
 t(id,"all "+n+" "+language+" graph modules have one result owner, with exact supported cross-boundary caller and no decoy",()=>{
   const src=root(language,n), before=annotateJavaScriptProject(prepare(src)), {result,...meta}=run(src),scope=countScope(result,n);
   const late="z_consumer."+ext;
   const witness=exact(result,late);
   assert.equal(scope.graphAnalyzed,n);assert.equal(scope.fileOnly,0);assert.equal(scope.incomplete,false);
   assert.equal(result.scope.legacyExact,n<=64);
   if(n<=64){
     // Public legacy fields stay byte-equivalent for all small requests.
     const {scope:_,...plain}=result;assert.deepEqual(plain,before);
   }else{
     assert.equal(cross(before,late).length,0);
     assert(before.issues.some(x=>x.reason==="project-size-limit"));
     assert(scope.units>=2);
   }
   return {...meta,...scope,...witness,baselineGraphAnalyzed:n<=64?n:0,baselineCross:cross(before,late).length,
     unchangedSmallResult:n<=64};
 });
}
function negative(id,expected,src,assertReason){
 t(id,expected,()=>{
   const {result,...meta}=run(src),scope=countScope(result,Object.keys(src).length);
   assert.equal(cross(result).length,0);
   if(assertReason)assert(scope.incomplete&&Object.hasOwn(scope.reasonCounts,assertReason),JSON.stringify(scope.reasonCounts));
   return {...meta,...scope,exactCross:0};
 });
}
capacity("05-01","javascript",63);capacity("05-02","javascript",64);capacity("05-03","javascript",65);
capacity("05-04","javascript",128);capacity("05-05","javascript",500);
t("05-06","bounded semantic ESM import resolves exact extensionless sibling with renamed import, not same basename decoy",()=>{
 const src=root("javascript",65,{"z_consumer.js":caller("./a_provider","make")});
 const {result,...meta}=run(src);assert.equal(result.scope.graphAnalyzed,65);return {...meta,...countScope(result,65),...exact(result,"z_consumer.js")};
});
t("05-07","re-export chain is one dependency-closed work unit, exact caller survives",()=>{
 const src=root("javascript",65,{"m_0000.js":'export {externalDigest as renamed} from "./a_provider.js";',"z_consumer.js":'import {renamed as invoke} from "./m_0000.js";\ninvoke("sha512");'});
 const {result,...meta}=run(src);assert.equal(result.scope.graphAnalyzed,65);const w=exact(result,"z_consumer.js");
 // The unchanged semantic worker exposes provider and caller anchors,
 // not necessarily every intermediate barrel in its bounded trace.
 // Confirm unit ownership and a missing-barrel twin independently.
 const pick=p=>result.files.find(f=>f.path===p).flowSummary.project.hash;
 assert.equal(pick("a_provider.js"),pick("m_0000.js"));
 assert.equal(pick("m_0000.js"),pick("z_consumer.js"));
 const missing={...src,"m_0000.js":"export const mismatch=1;"};
 const twin=run(missing).result;assert.equal(cross(twin,"z_consumer.js").length,0);
 return {...meta,...countScope(result,65),...w,chainRetained:true,missingBarrelCross:0,intermediateTraceMaterialized:false};
});
negative("05-08","CommonJS relative authority in ordinary .js is still unsupported; no false bound caller",root("javascript",65,{"z_consumer.js":'const {externalDigest}=require("./a_provider.js");\nexternalDigest("sha512");'}),"cross-unit-authority-uncertain");
negative("05-09","dynamic module path cannot become a bound local edge",root("javascript",65,{"z_consumer.js":'const target="./a_provider.js";\nconst v=await import(target);v.externalDigest("sha512");'}),"cross-unit-authority-uncertain");
negative("05-10","coexisting emitted .js and source .ts remain ambiguous even if independent fillers separate them",root("javascript",65,{"m_0000.js":null,"a_provider.ts":provider}),"cross-unit-authority-uncertain");
negative("05-11","a parameter shadows the imported caller name; no claim from lexical matching",root("javascript",65,{"z_consumer.js":'import {externalDigest} from "./a_provider.js";\nfunction run(externalDigest){externalDigest("sha512");}'}));
negative("05-12","missing provider does not bind to decoy basename",root("javascript",65,{"a_provider.js":null,"m_missing_filler.js":"export const value=0;"}),"unresolved-import");
capacity("06-01","typescript",63);capacity("06-02","typescript",64);capacity("06-03","typescript",65);
capacity("06-04","typescript",128);capacity("06-05","typescript",500);
t("06-06","unique admitted TS source resolves emitted .js spelling without filesystem search",()=>{
 const src=root("typescript",65,{"z_consumer.ts":caller("./a_provider.js","make")});
 const {result,...meta}=run(src);assert.equal(result.scope.graphAnalyzed,65);return {...meta,...countScope(result,65),...exact(result,"z_consumer.ts")};
});
negative("06-07","multiple possible TS source suffixes (.ts and .tsx) remain ambiguous",root("typescript",65,{"m_0000.ts":null,"a_provider.tsx":provider}),"cross-unit-authority-uncertain");
t("06-08","type-only binding does not establish runtime authority; unrelated supported caller still binds",()=>{
 const src=root("typescript",65,{"m_0000.ts":'import type {externalDigest} from "./a_provider.js";externalDigest("sha512");',"m_0001.ts":'import type {X} from "./not-admitted";export const value=1;'});
 const {result,...meta}=run(src);assert.equal(cross(result,"m_0000.ts").length,0);assert.equal(cross(result).length,1);
 return {...meta,...countScope(result,65),...exact(result,"z_consumer.ts"),typeOnlyCross:0};
});
t("06-09","TSX and JSX parsed separately, both exact runtime caller anchors preserved",()=>{
 const src=root("typescript",65,{"m_0000.ts":null,"z_consumer.ts":null,"z_consumer.tsx":caller()+"\nconst view=<span/>;","z_second.jsx":caller()+"\nconst view=<div/>;"});
 const {result,...meta}=run(src);
 assert.equal(result.scope.graphAnalyzed,65);assert.equal(cross(result).length,2);
 return {...meta,...countScope(result,65),tsx:exact(result,"z_consumer.tsx"),jsx:exact(result,"z_second.jsx")};
});
negative("06-10","ambiguous star barrel cannot select one provider by component order",root("typescript",65,{"m_0000.ts":'export * from "./a_provider.js";export * from "./a_other.js";',"m_0001.ts":null,"a_other.ts":'export {createHmac as externalDigest} from "node:crypto";',"z_consumer.ts":caller("./m_0000.js")}),"cross-unit-authority-uncertain");
negative("06-11","ambient declaration does not authorize a runtime operation",root("typescript",65,{"a_provider.ts":null,"a_provider.d.ts":'export declare function externalDigest(value:string):unknown;',"z_consumer.ts":caller("./a_provider.d.ts")}),"unresolved-import");
negative("06-12","unreviewed tsconfig alias lacks admitted authority",root("typescript",65,{"z_consumer.ts":caller("@/a_provider")}),"unresolved-import");
negative("control-disconnected-provider-mutation","a provider mutation in a lexically disconnected unit invalidates retained cross-unit evidence",root("javascript",128,{"m_0100.js":'import * as c from "node:crypto";c.createHash=evil;'}),"cross-unit-authority-uncertain");
negative("control-global-eval","dynamic scope elsewhere cannot make cross-unit authority more definite",root("javascript",128,{"m_0100.js":'eval(opaque);'}),"cross-unit-authority-uncertain");
negative("control-ambient-shared-scope","an ambient augmentation cannot establish a separate shared checker authority across units",root("typescript",128,{"m_0100.ts":'declare global { interface GlobalWitness { marker:string } } export {};'}),"cross-unit-authority-uncertain");
negative("control-incomplete-admission","unavailable admitted dependency remains unbound",root("typescript",65,{"a_provider.ts":null,"m_missing.ts":"export const marker=1;"}),"unresolved-import");
t("control-reversed-order","exact graph schedule and all retained semantic rows are stable on reversed input",()=>{
 const src=root("typescript",65);const first=run(src).result,second=run(Object.fromEntries(Object.entries(src).reverse())).result;
 assert.deepEqual(first,second);return {inputDigest:digest(src),...countScope(first,65),...exact(second,"z_consumer.ts")};
});
t("control-result-budget","comment-heavy 65-file scope cannot publish unbounded pending findings or partial graph authority",()=>{
 const src=root("javascript",65);
 for(const k of Object.keys(src))if(k.startsWith("m_"))src[k]+=("\n// sha512").repeat(100);
 const raw=prepare(src);
 assert(raw.reduce((n,f)=>n+f.findings.length,0)>4096);
 const {result,...meta}=run(src),scope=countScope(result,65);
 const retained=result.files.reduce((n,f)=>n+f.findings.length,0);
 assert(scope.incomplete&&scope.reasonCounts["result-budget"]===65);
 assert.equal(scope.graphAnalyzed,0);assert.equal(scope.unavailable,65);assert.equal(result.scope.legacyExact,false);
 assert(retained<=4096&&retained>0);
 assert(!result.files.some(f=>f.findings.some(x=>x.dataFlow)));
 const bytes=Buffer.byteLength(JSON.stringify(result.files));
 assert(bytes<=16*1024*1024);
 return {...meta,...scope,retainedFindings:retained,serializedFileBytes:bytes,exactCross:0};
});
t("control-legacy-partial-graph","small legacy graph retains genuine supported sibling link while missing neighboring dependency remains unbound; classify attempted incomplete graph as graph-partial",()=>{
 const src={"a_provider.js":provider,"pkg/a_provider.js":provider,"pkg/z_consumer.js":caller("./a_provider.js"),"pkg-extra/z_consumer.js":caller("./a_provider.js"),"other/a_provider.js":"export const externalDigest=custom;","m_0.js":"export const value=0;"};
 const input=prepare(src),baseline=annotateJavaScriptProject(input),{result,...meta}=run(src),scope=countScope(result,input.length);
 const {scope:_,...plain}=result;assert.deepEqual(plain,baseline);
 const rows=cross(result,"pkg/z_consumer.js");assert.equal(rows.length,1);
 assert.equal(rows[0].x.dataFlow.resolvedCallee,"node:crypto.createHash");
 assert(rows[0].f.boundSourceSites?.some(a=>a.ordinal===rows[0].i+1&&a.line===2&&a.column===1));
 assert.equal(cross(result,"pkg-extra/z_consumer.js").length,0);
 assert.equal(scope.graphAnalyzed,0);assert.equal(scope.graphPartial,input.length);assert.equal(scope.fileOnly,0);
 assert.equal(result.scope.legacyExact,true);
 return {...meta,...scope,exactPositive:1,negative:0,legacyIdentical:true};
});
const selection=opts.get("--case")??testCases.map(t=>t.id);
assert.equal(new Set(selection).size,selection.length);
assert(selection.every(k=>testCases.some(t=>t.id===k)));
const records=[];
for(const test of testCases)if(selection.includes(test.id)){
 try{
   const observed=test.fn();
   records.push({id:test.id,state:"pass",expected:test.expected,observed,mode:"adapter"});
 }catch(e){
   // Only fixed task and exception class shared; never target source or raw diagnostics.
   records.push({id:test.id,state:"fail",expected:test.expected,observed:"assertion not satisfied",mode:"adapter",diagnostic:e instanceof Error?e.name:"unknown"});
   console.error(test.id,e instanceof Error?e.message.slice(0,400):"failed");
 }
}
if(opts.has("--output"))writeFileSync(opts.get("--output"),records.map(r=>JSON.stringify(r)).join("\n")+"\n",{flag:"wx",mode:0o600});
console.log(JSON.stringify({tests:Object.fromEntries(records.map(r=>[r.id,r.state])),runtime:process.version,pass:records.filter(r=>r.state==="pass").length,fail:records.filter(r=>r.state==="fail").length}));
process.exitCode=records.some(r=>r.state==="fail")?1:0;
