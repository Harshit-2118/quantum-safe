import assert from "node:assert/strict";
import {readFileSync,readdirSync} from "node:fs";
import ts from "typescript";
import Ajv from "ajv";
import {sha256} from "../src/lib/frozen-evaluation";
import {readJson} from "./evaluation-freeze";
const root="evaluation/calibration/",manifest=readJson(root+"manifest.json"),key=readJson(root+"facilitator/answer-key.json"),worksheet=readJson(root+"worksheet.template.json");
assert.equal(manifest.independentReview,"pending");assert.equal(manifest.holdoutAccess,"none");assert.equal(key.independent,false);assert.equal(key.independentReview,"pending");
assert.equal(manifest.cases.length,8);assert.equal(new Set(manifest.cases.map((c:any)=>c.id)).size,8);
assert.equal(manifest.cases.filter((c:any)=>c.language==="Python").length,4);
assert.equal(manifest.cases.filter((c:any)=>["JavaScript","TypeScript"].includes(c.language)).length,4);
assert.deepEqual(worksheet.cases.map((c:any)=>c.caseId),manifest.cases.map((c:any)=>c.id));assert.equal(worksheet.status,"unstarted");assert.equal(worksheet.startedAt,null);assert.equal(worksheet.submittedAt,null);assert.equal(worksheet.reviewer,null);assert.equal(worksheet.priorAnswerKeyAccess,null);
assert(worksheet.cases.every((c:any)=>c.labels.length===0&&c.questions.length===0&&c.confidence===null));
const validate=new Ajv({allErrors:true,coerceTypes:false}).compile(readJson("evaluation/reviewer-handoff/label-row.schema.json"));
let count=0;
for(const entry of manifest.cases){
  assert(/^cases\/[a-z]\d\d\.(py|js|ts)$/.test(entry.file));
  const bytes=readFileSync(root+entry.file);assert.equal(sha256(bytes),entry.sourceSha256);assert.equal(bytes.length,entry.bytes);
  assert.equal(entry.provenance,"Original synthetic development fixture; no holdout source used");
  if(!entry.file.endsWith(".py")){const source=ts.createSourceFile(entry.file,bytes.toString("utf8"),ts.ScriptTarget.Latest,true);assert.equal((source as any).parseDiagnostics.length,0);}
  if(entry.id==="p01")assert(bytes.includes(Buffer.from([0xc3,0xa9])),"Keep the non-ASCII offset exercise");
  const answers=key.cases.filter((c:any)=>c.caseId===entry.id);assert.equal(answers.length,1);
  if(entry.id==="p01")assert.equal(answers[0].labels[0].start,bytes.indexOf(Buffer.from("MD5")));
  for(const label of answers[0].labels){
    assert(validate(label),JSON.stringify(validate.errors));assert.equal(label.repository,"synthetic/calibration");assert.equal(label.sourceSha256,entry.sourceSha256);assert.equal(label.path,entry.file);
    assert(label.start>=0&&label.end>label.start&&label.end<=bytes.length);
    const span=bytes.subarray(label.start,label.end);assert.equal(Buffer.from(span.toString("utf8")).toString("hex"),span.toString("hex"));count++;
  }
}
assert.equal(key.cases.length,8);assert.equal(count,13);
assert.equal(readdirSync(root+"cases").length,8);
const holdout=readJson("tests/holdout/manifest.json");assert.equal(holdout.status,"reserved-unopened");assert.equal(holdout.independentReview,"pending");
assert(holdout.repositories.every((r:any)=>!r.sourceFetched&&!r.sourceInspected&&!r.scanned&&r.labels===null&&r.results===null));
console.log("Calibration checks passed: 8 original development cases, 13 proposed spans, byte hashes, blank worksheet, schema and JS/TS syntax; holdout untouched.");
