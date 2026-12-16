import {spawnSync} from "node:child_process";
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import {canonical,sha256} from "../src/lib/frozen-evaluation";
import {reconcile,type Submission} from "./reconcile-labels";
const base:Submission={freezeId:"synthetic-freeze",kind:"synthetic",repositories:[{repository:"synthetic/project",commit:"1".repeat(40)}],files:[{repository:"synthetic/project",path:"a.py",sourceSha256:"2".repeat(64),bytes:100,inScope:true,reviewed:true,exclusionReason:null}],fileListSha256:"",blindLabelsSha256:"",candidateArtifactSha256:"",labels:[{id:"op",repository:"synthetic/project",path:"a.py",sourceSha256:"2".repeat(64),start:0,end:10,family:"RSA",language:"Python",kind:"operation",expectedAction:"review",purpose:"synthetic",rationale:"invented fixture"}],candidates:[{id:"candidate",repository:"synthetic/project",path:"a.py",sourceSha256:"2".repeat(64),start:0,end:3}],mappings:[{candidateId:"candidate",labelId:"op",reviewer:"synthetic-reviewer",rationale:"invented mapping"}],disagreements:[]};
const seal=(s:Submission)=>{s.fileListSha256=sha256(canonical(s.files));s.blindLabelsSha256=sha256(canonical(s.labels));s.candidateArtifactSha256=sha256(canonical(s.candidates));return s;};
seal(base);const run=(s=base)=>reconcile(s,"synthetic-freeze",["RSA"],[]);
assert.equal(run().status,"structurally-reconciled");assert.equal(run().independentReview,"pending");assert.equal(run().metrics,null);
const change=(fn:(s:Submission)=>void)=>{const s=structuredClone(base);fn(s);return s;};
assert.equal(run(seal(change(s=>{s.files[0].reviewed=false;}))).status,"reconciliation-pending");
assert.deepEqual(run(change(s=>{s.mappings=[];})).unmatchedCandidates,["candidate"]);
assert.deepEqual(run(seal(change(s=>{s.candidates=[];s.mappings=[];}))).labelsWithoutCandidates,["op"]);
const dispute=change(s=>{s.disagreements=[{id:"d",labelId:"op",status:"open",firstDecision:"operation",secondDecision:"reference",resolution:null,adjudicator:null}];});assert.equal(run(dispute).status,"reconciliation-pending");
for(const mutate of [
  (s:Submission)=>{s.freezeId="stale";},(s:Submission)=>{s.labels[0].purpose="changed after freezing";},
  (s:Submission)=>{s.mappings.push(s.mappings[0]);},(s:Submission)=>{s.mappings[0].labelId="missing";},
  (s:Submission)=>{s.candidates[0].sourceSha256="3".repeat(64);seal(s);},
  (s:Submission)=>{s.labels[0].end=101;seal(s);},(s:Submission)=>{s.files[0].path="../outside";seal(s);},
  (s:Submission)=>{s.files[0].inScope=false;s.files[0].exclusionReason="excluded";seal(s);},
  (s:Submission)=>{s.labels.push({...s.labels[0],id:"overlap"});seal(s);},
  (s:Submission)=>{s.candidates[0].start=20;s.candidates[0].end=25;seal(s);},
  (s:Submission)=>{s.disagreements=[{id:"d",labelId:"op",status:"resolved",firstDecision:"a",secondDecision:"b",resolution:null,adjudicator:null}];},
  (s:Submission)=>{s.kind="holdout";},
])assert.throws(()=>run(change(mutate)));
const emptyFile=seal(change(s=>{s.files.push({...s.files[0],path:"empty.py"});}));assert.deepEqual(run(emptyFile).filesWithoutLabels,["synthetic/project:empty.py"]);
const duplicate=seal(change(s=>{s.candidates.push({...s.candidates[0],id:"second-rule"});s.mappings.push({...s.mappings[0],candidateId:"second-rule"});}));assert.equal(run(duplicate).counts.mappedCandidates,2,"Overlapping rule predictions may map to one label");
console.log("Reconciliation regressions passed: hashes, bounds, exclusions, overlap, unmatched records, disagreements, duplicates and pending metrics; synthetic inputs only.");

const directory=mkdtempSync(path.join(tmpdir(),"qs-reconcile-"));assert(path.resolve(directory).startsWith(path.resolve(tmpdir())+path.sep));
try{
 const fixture=structuredClone(base);fixture.freezeId=JSON.parse(readFileSync("evaluation/freeze.json","utf8")).freezeId;
 const input=path.join(directory,"input.json"),output=path.join(directory,"output.json");writeFileSync(input,JSON.stringify(fixture));
 const child=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/reconcile-labels.ts","--input",input,"--output",output],{encoding:"utf8",timeout:60000});
 assert.equal(child.status,0,child.stderr);const report=JSON.parse(readFileSync(output,"utf8"));assert.equal(report.independentReview,"pending");assert.equal(report.metrics,null);
}finally{rmSync(directory,{recursive:true,force:true});}
