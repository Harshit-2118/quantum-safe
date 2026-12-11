import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {evaluateFrozen,interval,sha256,canonical,type EvaluationInput} from "../src/lib/frozen-evaluation";
import {checkFreeze,readJson} from "./evaluation-freeze";
const freeze=checkFreeze(),reserved=readJson("tests/holdout/manifest.json").repositories;
const archived=readJson("evaluation/archives/reservation-01/freeze.json");
const prior=readJson("evaluation/archives/reservation-01/holdout-manifest.json");
assert.equal(archived.holdoutSha256,sha256(canonical(prior)));
assert.equal(archived.protocolSha256,sha256(readFileSync("evaluation/archives/reservation-01/protocol.md","utf8").replace(/\r\n/g,"\n")));
assert.notEqual(freeze.freezeId,archived.freezeId);assert.equal(freeze.detectorCommit,archived.detectorCommit);
const base:EvaluationInput={kind:"synthetic",freezeId:freeze.freezeId,detectorCommit:freeze.detectorCommit,configurationSha256:freeze.configurationSha256,
  run:{nodeVersion:"synthetic-node",pythonVersion:"synthetic-python",cleanCheckout:true,artifactSha256:"1".repeat(64)},
  repositories:[{repository:"synthetic/python",commit:"1".repeat(40)},{repository:"synthetic/js",commit:"2".repeat(40)}],
  coverage:{complete:true,fileListSha256:"2".repeat(64)},review:{status:"completed",independent:false,reviewer:"synthetic-fixture",evidence:"invented test only",labelsBeforeResults:true},
  labels:[
    {id:"rsa",repository:"synthetic/python",path:"a.py",sourceSha256:"3".repeat(64),start:0,end:10,language:"Python",family:"RSA",kind:"operation",expectedAction:"review",purpose:"synthetic",rationale:"invented operation"},
    {id:"miss",repository:"synthetic/python",path:"a.py",sourceSha256:"3".repeat(64),start:11,end:20,language:"Python",family:"AES-GCM",kind:"operation",expectedAction:"inventory",purpose:"synthetic",rationale:"invented unresolved operation"},
    {id:"ref",repository:"synthetic/js",path:"a.ts",sourceSha256:"4".repeat(64),start:0,end:5,language:"TypeScript",family:"RSA",kind:"reference",expectedAction:"inventory",purpose:"synthetic",rationale:"invented reference"}],
  candidates:[{id:"one",labelId:"rsa",family:"RSA",resolution:"resolved",action:"review"},{id:"duplicate-rule",labelId:"rsa",family:"RSA",resolution:"resolved",action:"review"},
    {id:"unknown",labelId:"miss",family:"AES-GCM",resolution:"unsupported",action:"unknown"},{id:"fp",labelId:"ref",family:"RSA",resolution:"resolved",action:"replace"}]};
const run=(input=base)=>evaluateFrozen(input,freeze,reserved);
const report=run();assert.equal(report.status,"synthetic-only");assert.equal(report.overall.tp,1);assert.equal(report.overall.fp,2);assert.equal(report.overall.fn,1);
assert.equal(report.overall.metrics?.precision,1/3);assert.equal(report.overall.metrics?.recall,1/2);
assert.equal(report.overall.metrics?.falseReplacementRecommendations,1);assert.equal(report.overall.unknownCandidates,1);
assert.equal(report.perLanguage.find(l=>l.language==="TypeScript")?.metrics?.precision,0);
assert.equal(report.perFamily.length,3);assert.equal(interval(0,0),null);assert(interval(1,1)!.low>0&&interval(1,1)!.high<=1);
const modify=(fn:(x:EvaluationInput)=>void)=>{const x=structuredClone(base);fn(x);return x;};
for(const change of [(x:EvaluationInput)=>{x.review.status="pending";},(x:EvaluationInput)=>{x.coverage.complete=false;},(x:EvaluationInput)=>{x.run.cleanCheckout=false;}])assert.equal(run(modify(change)).overall.metrics,null);
for(const change of [
  (x:EvaluationInput)=>{x.freezeId="wrong";},(x:EvaluationInput)=>{x.detectorCommit="0".repeat(40);},
  (x:EvaluationInput)=>{x.configurationSha256="0".repeat(64);},(x:EvaluationInput)=>{x.candidates[0].labelId="unreviewed";},
  (x:EvaluationInput)=>{x.candidates[1].id="one";},(x:EvaluationInput)=>{x.labels[1].start=2;},
  (x:EvaluationInput)=>{x.labels[0].path="../escape";},(x:EvaluationInput)=>{x.labels[0].sourceSha256="invalid";},
  (x:EvaluationInput)=>{x.review.evidence=null;},(x:EvaluationInput)=>{x.review.labelsBeforeResults=false;},
  (x:EvaluationInput)=>{x.kind="holdout";},(x:EvaluationInput)=>{x.repositories[0].repository="real/project";},
])assert.throws(()=>run(modify(change)));
const wrong=modify(x=>{x.candidates[0].family="EC";x.candidates[1].family="EC";});assert.equal(run(wrong).overall.tp,0);assert.equal(run(wrong).overall.fn,2);
const unknownAction=modify(x=>{x.labels[2].expectedAction="unknown";});
assert.equal(run(unknownAction).overall.metrics?.falseReplacementRecommendations,0);
assert.equal(run(unknownAction).overall.metrics?.unadjudicatedActions,1);
const empty=modify(x=>{x.labels=[];x.candidates=[];});assert.equal(run(empty).overall.metrics?.precision,null);assert.equal(run(empty).overall.metrics?.recall,null);
const pending=modify(x=>{x.kind="holdout";x.repositories=reserved.map((r:any)=>({repository:r.repository,commit:r.commit}));x.labels=[];x.candidates=[];x.coverage.complete=false;x.review={status:"pending",independent:false,reviewer:null,evidence:null,labelsBeforeResults:false};});
assert.equal(run(pending).overall.metrics,null,"Reservation metadata alone cannot produce holdout accuracy");
const directory=mkdtempSync(path.join(tmpdir(),"qs-frozen-report-"));assert(path.resolve(directory).startsWith(path.resolve(tmpdir())+path.sep));
try{
  const tampered=structuredClone(freeze);tampered.files[0].sha256="0".repeat(64);
  const badFreeze=path.join(directory,"bad-freeze.json");writeFileSync(badFreeze,JSON.stringify(tampered));assert.throws(()=>checkFreeze(badFreeze));
  const input=path.join(directory,"input.json"),output=path.join(directory,"report.json");writeFileSync(input,JSON.stringify(base));
  const child=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/evaluation-report.ts","--input",input,"--output",output],{encoding:"utf8",timeout:30000});
  assert.equal(child.status,0,child.stderr);assert.equal(JSON.parse(readFileSync(output,"utf8")).status,"synthetic-only");
}finally{rmSync(directory,{recursive:true,force:true});}
console.log("Frozen evaluation checks passed: manifest hashes, TP/FP/FN, overlap collapse, intervals, unknowns, advice, pending gates, invalid inputs and JSON-only CLI.");
