import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { annotateJavaScriptProject } from "../src/lib/javascript-project";
import { scanText } from "../src/lib/scanner";
import { identifyFindings } from "../src/lib/cli-evidence";
import { assertContract } from "../src/lib/report-contracts";

const helper='import {createHash} from "node:crypto";\nexport function digest(name){return createHash(name)}';
const run=(sources:Record<string,string>)=>annotateJavaScriptProject(Object.entries(sources).map(([path,source])=>({path,source,findings:scanText(source,path)})));
const positives:[string,Record<string,string>][]=[
  ["named import",{"helper.ts":helper,"app.ts":'import {digest} from "./helper";digest("m"+"d5");'}],
  ["renamed import",{"helper.ts":helper,"app.ts":'import {digest as make} from "./helper";make("m"+"d5");'}],
  ["default function",{"helper.ts":helper.replace('export function digest','export default function digest'),"app.ts":'import make from "./helper";make("m"+"d5");'}],
  ["default expression",{"helper.ts":helper+'\nexport default digest;',"app.ts":'import make from "./helper";make("m"+"d5");'}],
  ["namespace",{"helper.ts":helper,"app.ts":'import * as helpers from "./helper";helpers.digest("m"+"d5");'}],
  ["namespace destructuring",{"helper.ts":helper,"app.ts":'import * as helpers from "./helper";const {digest:make}=helpers;make("m"+"d5");'}],
  ["renamed re-export",{"helper.ts":helper,"barrel.ts":'export {digest as make} from "./helper";',"app.ts":'import {make} from "./barrel";make("m"+"d5");'}],
  ["star re-export",{"helper.ts":helper,"barrel.ts":'export * from "./helper";',"app.ts":'import {digest} from "./barrel";digest("m"+"d5");'}],
  ["local renamed export",{"helper.ts":helper.replace('export function','function')+'\nexport {digest as make};',"app.ts":'import {make} from "./helper";make("m"+"d5");'}],
  ["source js extension mapping",{"helper.ts":helper,"app.ts":'import {digest} from "./helper.js";digest("m"+"d5");'}],
  ["directory index",{"lib/index.ts":helper,"app.ts":'import {digest} from "./lib";digest("m"+"d5");'}],
  ["imported constant",{"config.ts":'export const name="m"+"d5";',"app.ts":'import {createHash} from "crypto";import {name} from "./config";createHash(name);'}],
  ["returned callable",{"helper.ts":'import {createHash} from "crypto";export function factory(){return createHash}',"app.ts":'import {factory} from "./helper";factory()("m"+"d5");'}],
  ["JavaScript modules",{"helper.js":helper,"app.js":'import {digest} from "./helper.js";digest("m"+"d5");'}],
  ["namespace re-export",{"helper.ts":helper,"barrel.ts":'export * as helpers from "./helper";',"app.ts":'import {helpers} from "./barrel";helpers.digest("m"+"d5");'}],
  ["two-level module calls",{"helper.ts":helper,"wrapper.ts":'import {digest} from "./helper";export function run(name){return digest(name)}',"app.ts":'import {run} from "./wrapper";run("m"+"d5");'}],
  ["missing type-only dependency",{"helper.ts":'import type {Unused} from "./not-scanned";\n'+helper,"app.ts":'import {digest} from "./helper";digest("m"+"d5");'}],
];

const negatives:[string,Record<string,string>,string?][]=[
  ["missing helper",{"app.ts":'import {digest} from "./missing";digest("md5");'},"missing-or-excluded-module"],
  ["outside root",{"app.ts":'import {digest} from "../outside";digest("md5");'},"outside-root-module"],
  ["ambiguous extension",{"helper.ts":helper,"helper.js":helper,"app.ts":'import {digest} from "./helper";digest("md5");'},"ambiguous-local-module"],
  ["import cycle",{"helper.ts":helper+'\nimport "./app";',"app.ts":'import {digest} from "./helper";digest("md5");'},"import-cycle"],
  ["type-only",{"helper.ts":helper,"app.ts":'import type {digest} from "./helper";digest("md5");'}],
  ["parameter shadow",{"helper.ts":helper,"app.ts":'import {digest} from "./helper";function run(digest){digest("md5");}'}],
  ["reassigned export",{"helper.ts":helper.replace('export function digest(name){return createHash(name)}','export let digest=name=>createHash(name);digest=custom;'),"app.ts":'import {digest} from "./helper";digest("md5");'}],
  ["namespace mutation",{"helper.ts":helper,"app.ts":'import * as helpers from "./helper";helpers.digest=custom;helpers.digest("md5");'},"module-namespace-mutation-or-escape"],
  ["namespace escape",{"helper.ts":helper,"app.ts":'import * as helpers from "./helper";configure(helpers);helpers.digest("md5");'},"module-namespace-mutation-or-escape"],
  ["ambiguous stars",{"one.ts":helper,"two.ts":helper,"barrel.ts":'export * from "./one";export * from "./two";',"app.ts":'import {digest} from "./barrel";digest("md5");'},"ambiguous-star-export"],
  ["CommonJS boundary",{"helper.ts":helper,"app.js":'const helpers=require("./helper");helpers.digest("md5");'},"unsupported-commonjs-module"],
  ["dynamic module boundary",{"helper.ts":helper,"app.ts":'const helpers=import("./helper");helpers.digest("md5");'},"unsupported-dynamic-import"],
  ["path alias boundary",{"helper.ts":helper,"app.ts":'import {digest} from "@/helper";digest("md5");'},"unsupported-path-alias"],
  ["no global script leakage",{"helper.ts":helper.replace('export function','function'),"app.ts":'digest("md5");'}],
  ["unknown argument",{"helper.ts":helper,"app.ts":'import {digest} from "./helper";digest(runtimeName);'}],
  ["missing export",{"helper.ts":helper,"app.ts":'import {other} from "./helper";other("md5");'},"missing-or-unsupported-export"],
  ["missing default",{"helper.ts":helper,"app.ts":'import digest from "./helper";digest("md5");'},"missing-or-unsupported-export"],
  ["broken re-export",{"helper.ts":helper,"barrel.ts":'export {other} from "./helper";',"app.ts":'import {other} from "./barrel";other("md5");'},"missing-or-unsupported-export"],
  ["unparseable dependency",{"helper.ts":helper+'\nconst x=(;',"app.ts":'import {digest} from "./helper";digest("md5");'},"parse-error"],
  ["type-only re-export",{"helper.ts":helper,"barrel.ts":'export type {digest} from "./helper";',"app.ts":'import {digest} from "./barrel";digest("md5");'},"missing-or-unsupported-export"],
  ["reassigned namespace alias",{"helper.ts":helper,"app.ts":'import * as helpers from "./helper";let x="";x=helpers;x.digest=custom;helpers.digest("md5");'},"module-namespace-mutation-or-escape"],
];

function main() {
  for(const [name,sources] of positives) {
    const result=run(sources);
    assert.equal(result.issues.length,0,name+JSON.stringify(result.issues));
    const found=result.files.flatMap(file=>file.findings).filter(f=>f.dataFlow?.method==="bounded-javascript-cross-module-flow");
    assert.equal(found.length,1,name+JSON.stringify(result.files));
    assert.equal(found[0].rule.name,"MD5",name);
    assert.equal(found[0].dataFlow?.projectHash,result.hash,name);
    assert.equal(result.files.reduce((total,file)=>total+(file.flowSummary?.resolvedCalls||0),0),result.files[0].flowSummary?.project?.aggregate?.resolvedCalls,name+": per-file counts must not duplicate project totals");
    assert.equal(result.files.reduce((total,file)=>total+(file.flowSummary?.interproceduralCalls||0),0),result.files[0].flowSummary?.project?.aggregate?.interproceduralCalls,name+": helper counts are attributed to caller files");
    assert(new Set(found[0].dataFlow?.evidence.map(e=>e.path)).size>1 || found[0].dataFlow?.callChains?.some(chain=>chain.some(e=>e.path!==e.functionPath)),name);
  }
  for(const [name,sources,reason] of negatives) {
    const result=run(sources);
    assert.equal(result.files.flatMap(file=>file.findings).filter(f=>f.dataFlow?.method==="bounded-javascript-cross-module-flow").length,0,name);
    if(reason) assert(result.issues.some(issue=>issue.reason===reason),name+JSON.stringify(result.issues));
  }
  const sources={"helper.ts":helper,"app.ts":'import {digest} from "./helper";digest("m"+"d5");'};
  const first=run(sources),second=run(Object.fromEntries(Object.entries(sources).reverse()));
  assert.equal(first.hash,second.hash);
  for(const file of first.files) assert.deepEqual(identifyFindings(file.findings,sources[file.path as keyof typeof sources]),
    identifyFindings(second.files.find(f=>f.path===file.path)!.findings,sources[file.path as keyof typeof sources]));
  const changed=run({...sources,"unrelated.ts":"export const value=1;"});
  const old=first.files.find(f=>f.path==="helper.ts")!.findings.find(f=>f.dataFlow)!;
  const updated=changed.files.find(f=>f.path==="helper.ts")!.findings.find(f=>f.dataFlow)!;
  assert.equal(identifyFindings([old],helper)[0].id,identifyFindings([updated],helper)[0].id);
  assert.notEqual(identifyFindings([old],helper)[0].evidenceHash,identifyFindings([updated],helper)[0].evidenceHash);
  const limited=run(Object.fromEntries(Array.from({length:65},(_,i)=>[`f${i}.ts`,"export const value=1;"])));
  assert(limited.issues.some(issue=>issue.reason==="project-size-limit"));
  const longChain=run(Object.fromEntries(Array.from({length:18},(_,i)=>[`f${i}.ts`,i===17?helper:`export * from "./f${i+1}";`])));
  assert(longChain.issues.some(issue=>issue.reason==="import-depth-limit"));
  const collision=run({"Helper.ts":helper,"helper.ts":helper});
  assert(collision.issues.some(issue=>issue.reason==="invalid-or-ambiguous-input-path"));
  assert(!Object.hasOwn(globalThis,"__qsModuleExecutionCanary"));
  run({"helper.ts":'globalThis.__qsModuleExecutionCanary=true;\n'+helper,"app.ts":sources["app.ts"]});
  assert(!Object.hasOwn(globalThis,"__qsModuleExecutionCanary"),"Captured modules must never execute");
  const cjs=run({"local.cjs":'const c=require("crypto");c.createHash("m"+"d5");'});
  assert.equal(cjs.issues.length,0);
  assert.equal(cjs.files[0].flowSummary?.resolvedCalls,1,"Preserve single-file Node CommonJS crypto bindings");
  const existing=run(Object.fromEntries(["etag/etag.ts","cookie-signature/cookie-signature.js"].map(file=>[file,readFileSync("tests/real-sources/"+file,"utf8")])));
  assert.equal(existing.issues.length,0);
  assert.equal(existing.files.reduce((sum,file)=>sum+(file.flowSummary?.resolvedCalls||0),0),3,"Preserve prior real-source construction evidence in project mode");
  // Actual production files, not adapted examples. Missing dependencies remain
  // visible because this deliberately supplied two-file scope is incomplete.
  const real=run(Object.fromEntries(["src/lib/cli-evidence.ts","src/lib/migration-actions.ts"].map(file=>[file,readFileSync(file,"utf8")])));
  const evidence=real.files.flatMap(file=>file.findings).filter(f=>f.dataFlow?.callChains?.some(chain=>chain.some(edge=>edge.path==="src/lib/migration-actions.ts"&&edge.functionPath==="src/lib/cli-evidence.ts")));
  assert(evidence.some(f=>f.rule.name==="SHA-256"),JSON.stringify(real));
  assert(real.issues.some(issue=>issue.reason==="missing-or-excluded-module"));
  const fixture=mkdtempSync(path.join(tmpdir(),"qs-js-modules-"));
  assert(path.resolve(fixture).startsWith(path.resolve(tmpdir())+path.sep));
  try {
    for(const [file,source] of Object.entries(sources)) writeFileSync(path.join(fixture,file),source);
    const runCLI=(...args:string[])=>spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",fixture,"--format","json",...args],{encoding:"utf8",timeout:30000});
    const child=runCLI();assert.equal(child.status,0,child.stderr);
    const report=JSON.parse(child.stdout);assert.equal(report.schemaVersion,"1.13");
    const invalid=structuredClone(report);invalid.syntaxAnalysis.files[0].flow.project.hash="bad";
    assert.throws(()=>assertContract("inventory",invalid),"Project evidence hash must be validated");
    assert(report.inventory.some((i:any)=>i.locations.some((l:any)=>l.dataFlow?.method==="bounded-javascript-cross-module-flow")));
    const excluded=runCLI("--exclude","helper.ts");assert.equal(excluded.status,2,excluded.stderr);
    assert(JSON.parse(excluded.stdout).summary.incomplete);
  } finally {rmSync(fixture,{recursive:true,force:true});}
  console.log(`JS/TS module regressions passed: ${positives.length} positive and ${negatives.length} negative cases, stable evidence, limits, actual QuantumSafe source and CLI.`);
}
try {main();} catch(error) {console.error(error);process.exitCode=1;}
