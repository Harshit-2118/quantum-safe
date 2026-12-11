import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,readdirSync} from "node:fs";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
import {scanText} from "../src/lib/scanner";
import {validateReservation} from "./evaluation-freeze";

async function main(){
  const js=`import {generateKeyPairSync as gen} from 'crypto';
switch(kind){case 'Ed25519': gen('ed25519',options);break;}
console.log('Running ECDSA and Ed25519');
throw new Error('Expected X448 or Ed448');`;
  const result=annotateSource(js,"review.ts",scanText(js,"review.ts"));
  assert.equal(result.status,"parsed");
  assert(result.findings.filter(f=>[3,4].includes(f.line)).every(f=>f.assessment==="inventory-only"));
  assert(result.findings.some(f=>f.dataFlow?.operation==="key-generation"&&f.assessment==="needs-review"));
  assert(!scanText('"A128CBC-HS256"',"a.ts").some(f=>f.rule.name==="JWT HS256"));
  assert(scanText('"HS256"',"a.ts").some(f=>f.rule.name==="JWT HS256"));
  const py=`from cryptography.hazmat.primitives.asymmetric import rsa
skip(skip_message='Requires X448')
load('aes-192-gcm-siv.txt')
isinstance(key, dsa.DSAPublicKey)
name = 'ssh-rsa'
client.sign(algorithm='ssh-rsa')
rsa.generate_private_key(65537,1024)`;
  const parsed=await annotatePython(py,process.env.QS_TEST_PYTHON||"python",scanText(py,"review.py"),"review.py");
  assert.equal(parsed.status,"parsed");
  for(const line of [2,3,4,5]) {const found=parsed.findings.filter(f=>f.line===line);assert(found.length);assert(found.every(f=>f.assessment==="inventory-only"));}
  assert(parsed.findings.some(f=>f.line===6&&f.assessment==="needs-review"));
  assert(parsed.findings.some(f=>f.dataFlow?.operation==="key-generation"&&f.assessment==="needs-review"));

  const read=(file:string)=>JSON.parse(readFileSync(file,"utf8").replace(/^\uFEFF/,""));
  const before=read("tests/api-sources/review-before.json"), review=read("tests/api-sources/implementation-review.json");
  const candidates=before.cases.flatMap((c:any)=>c.reviewCandidates);
  assert.equal(candidates.length,189);assert.equal(review.records.length,189);
  assert.equal(review.baselineReportSha256,createHash("sha256").update(readFileSync("tests/api-sources/review-before.json")).digest("hex"));
  assert.deepEqual(review.records.map((r:any)=>r.candidateId).sort(),candidates.map((r:any)=>r.candidateId).sort());
  const dev=read("tests/api-sources/manifest.json");
  for(const record of review.records){
    const entry=dev.cases.find((e:any)=>e.id===record.caseId);
    assert.equal(readFileSync("tests/api-sources/"+entry.file,"utf8").split(/\r?\n/)[record.line-1],record.sourceLine);
    assert(record.rationale&&record.disposition);assert.equal(record.independent,false);
  }
  assert.equal(review.independentReview.status,"pending");
  const holdout=read("tests/holdout/manifest.json");
  assert.equal(holdout.status,"reserved-unopened");assert.equal(holdout.independentReview,"pending");
  const existing=new Set([...dev.cases,...read("tests/real-sources/manifest.json").cases].map((e:any)=>e.repository));
  validateReservation(holdout);
  const prior=read("evaluation/archives/reservation-01/holdout-manifest.json");
  for(const entry of prior.repositories)assert.deepEqual(holdout.repositories.find((r:any)=>r.repository===entry.repository),entry,"Initial pins must be preserved");
  for(const mutate of [
    (r:any)=>r.repositories.pop(),
    (r:any)=>{r.repositories[1].repository=r.repositories[0].repository.toUpperCase();},
    (r:any)=>{r.repositories[0].language="JavaScript";},
    (r:any)=>{r.repositories[0].sourceFetched=true;},
    (r:any)=>{r.repositories[0].repository="pyca/cryptography";},
    (r:any)=>{r.repositories[0].commit="HEAD";},
    (r:any)=>{r.independentReview="completed";},
  ]){const invalid=structuredClone(holdout);mutate(invalid);assert.throws(()=>validateReservation(invalid));}
  for(const entry of holdout.repositories){
    assert(!existing.has(entry.repository));assert.match(entry.commit,/^[a-f0-9]{40}$/);
    assert.equal(entry.sourceFetched,false);assert.equal(entry.sourceInspected,false);assert.equal(entry.scanned,false);
    assert.equal(entry.labels,null);assert.equal(entry.results,null);
  }
  assert(readdirSync("tests/holdout").every(f=>["manifest.json","README.md"].includes(f)),"Holdout directory must contain metadata only");
  console.log("Review pass checks passed: routing, active-call retention, all 189 records, source integrity and unopened disjoint holdout.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});
