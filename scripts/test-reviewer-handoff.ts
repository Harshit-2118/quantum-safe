import assert from "node:assert/strict";
import {readFileSync,readdirSync} from "node:fs";
import Ajv from "ajv";
import {checkHandoff,handoffDirectory} from "./reviewer-handoff";
import {readJson} from "./evaluation-freeze";
const packet=checkHandoff(),reservation=readJson("tests/holdout/manifest.json"),freeze=readJson("evaluation/freeze.json");
assert.equal(packet.status,"prepared-not-assigned");assert.equal(packet.independentReview,"pending");assert.equal(packet.holdoutStatus,"reserved-unopened");
assert.equal(packet.projects.length,40);assert.equal(packet.freezeId,freeze.freezeId);
assert.deepEqual(packet.projects.map((p:any)=>[p.repository,p.commit]),reservation.repositories.map((p:any)=>[p.repository,p.commit]));
assert.equal(packet.projects.filter((p:any)=>p.intendedLanguage==="Python").length,20);
assert.equal(packet.projects.filter((p:any)=>["JavaScript","TypeScript"].includes(p.intendedLanguage)).length,20);
for(const project of packet.projects){
  assert.equal(project.reviewer,null);assert.equal(project.adjudicator,null);assert.equal(project.labels,null);assert.equal(project.results,null);
  assert.equal(project.sourceFetched,false);assert.equal(project.sourceInspected,false);assert.equal(project.scanned,false);assert.equal(project.detectorOutputSeen,false);
  assert.equal(project.blindLabelsSha256,null);assert.equal(project.fileInventorySha256,null);assert.equal(project.reviewStatus,"pending");
}
const ajv=new Ajv({allErrors:true,coerceTypes:false,useDefaults:false,removeAdditional:false});
const validate=ajv.compile(readJson(handoffDirectory+"/label-row.schema.json"));
assert(!validate(readJson(handoffDirectory+"/label-row.template.json")),"Blank row cannot masquerade as completed label");
const invented={id:"synthetic-op",repository:"synthetic/repo",path:"invented.py",sourceSha256:"1".repeat(64),start:0,end:12,language:"Python",family:"RSA",kind:"operation",expectedAction:"unknown",purpose:"invented fixture",rationale:"No holdout source used"};
assert(validate(invented),JSON.stringify(validate.errors));
for(const changes of [{family:"not-in-frozen-ontology"},{sourceSha256:"unknown"},{start:-1},{kind:"verified-protection"},{expectedAction:"safe"},{rationale:null},{extra:"unexpected"}])assert(!validate({...invented,...changes}));
assert.equal(readJson(handoffDirectory+"/labels.template.json").labels.length,0);
assert.equal(readJson(handoffDirectory+"/intake.template.json").independenceDeclaration,null);
for(const name of readdirSync(handoffDirectory).filter(f=>f.endsWith(".csv")))assert.equal(readFileSync(handoffDirectory+"/"+name,"utf8").trim().split(/\r?\n/).length,1,"No access, mapping or disagreement events have occurred");
assert(readdirSync("tests/holdout").every(f=>["manifest.json","README.md"].includes(f)));
console.log("Reviewer handoff checks passed: all 40 pins, empty draft records, frozen schema, synthetic-only validation and pending unopened status.");
