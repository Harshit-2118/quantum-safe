import assert from "node:assert/strict";
import { digest, identifyFindings, identifyPrivateFindings, resolveFindingReview, type Review } from "../src/lib/cli-evidence";
import { sourceAction, type ActionRecord } from "../src/lib/migration-actions";
import { scanText } from "../src/lib/scanner";
import { writePrivateSiteLookup } from "../src/lib/private-site-lookup";

const text = 'import hashlib\nhashlib.md5(payload)\n';
const files = (names: string[]) => names.flatMap(file => scanText(text,file)).filter(hit=>hit.rule.name==="MD5")
  .map(hit=>({...hit,assessment:"needs-review" as const}));
const protectedSet = (names: string[]) => identifyPrivateFindings(files(names));
const sourceSet = (name: string) => identifyFindings(files([name]),text)[0];
const review = (finding: {id: string; evidenceHash: string}, evidenceScope?: Review["evidenceScope"]): Review =>
  ({findingId:finding.id,evidenceHash:finding.evidenceHash,...(evidenceScope?{evidenceScope}:{}),decision:"dismissed",
    reviewer:"OPERATOR_CANARY",reason:"HISTORY_CANARY",reviewedAt:"2026-01-01T00:00:00Z"});
const action = (finding: {id: string; evidenceHash: string}, evidenceScope?: ActionRecord["evidenceScope"]): ActionRecord =>
  ({actionId:"qsa1-"+digest("source:"+finding.id),evidenceHash:finding.evidenceHash,...(evidenceScope?{evidenceScope}:{}),
    requestedState:"inventory-observation",owner:"OPERATOR_CANARY",reason:"HISTORY_CANARY",
    updatedBy:"OPERATOR_CANARY",updatedAt:"2026-01-01T00:00:00Z",plan:null});
const home="src/zeta.py";
const initial=protectedSet([home,"src/helper.js"]);
const original=initial.find(finding=>finding.file===home)!;
const prevReview=review(original,"metadata-only");
const prevAction=action(original,"metadata-only");
const byId=new Map([[original.id,prevReview]]);
const byActionId=new Map([[prevAction.actionId,prevAction]]);

for (const files of [
  [home,"src/helper.js"],["src/helper.js",home],["a-new.ts","src/helper.js",home],[home],
]) {
  const entries=protectedSet(files);
  const target=entries.find(finding=>finding.file===home)!;
  assert.equal(target.id,original.id);
  assert.equal(target.evidenceHash,original.evidenceHash);
  for (const found of entries) {
    const current=resolveFindingReview(found,byId.get(found.id));
    const currentAction=sourceAction(found,current,byActionId.get("qsa1-"+digest("source:"+found.id)));
    assert.equal(current.status,found.file===home?"metadata-match":"unreviewed");
    assert.equal(currentAction.recordStatus,found.file===home?"metadata-match":"unreviewed");
    assert.equal(current.decisionApplied,false);
    assert.equal(currentAction.recordApplied,false);
    assert.equal(currentAction.state,"review-required");
    assert.notEqual(currentAction.evidenceStatus,"reviewer-confirmed");
  }
  let output="";
  writePrivateSiteLookup(original.id,{stdinIsTTY:true,stdoutIsTTY:true,stderrIsTTY:true,conflictingOptions:false,
    scanComplete:true,sites:entries,write:text=>{output+=text;}});
  assert.match(output,/src\/zeta\.py/);
  assert(!/helper|a-new|HISTORY_CANARY|OPERATOR_CANARY/.test(output));
}
for (const entries of [protectedSet(["src/renamed.py","src/helper.js"]),protectedSet(["src/helper.js"])]) {
  assert(!entries.some(finding=>byId.has(finding.id)));
  assert(!entries.some(finding=>byActionId.has("qsa1-"+digest("source:"+finding.id))));
  assert.throws(()=>writePrivateSiteLookup(original.id,{stdinIsTTY:true,stdoutIsTTY:true,stderrIsTTY:true,conflictingOptions:false,
    scanComplete:true,sites:entries,write:()=>assert.fail("Removed site was disclosed")}));
}
assert.equal(resolveFindingReview(original,review(original)).status,"scope-unknown");
assert.equal(sourceAction(original,resolveFindingReview(original,review(original)),action(original)).recordStatus,"scope-unknown");
assert.equal(resolveFindingReview(original,review(original,"source-bound")).status,"scope-unknown");
assert.equal(sourceAction(original,resolveFindingReview(original,null),action(original,"source-bound")).recordStatus,"scope-unknown");

const ordinary=sourceSet(home);
const sourceReview=resolveFindingReview(ordinary,review(ordinary));
assert.equal(sourceReview.decisionApplied,true); // legacy record plus a real fresh digest
const ordinaryAction=sourceAction(ordinary,sourceReview,action(ordinary));
assert.equal(ordinaryAction.recordApplied,true);
assert.equal(ordinaryAction.state,"inventory-observation");
assert.equal(ordinaryAction.evidenceStatus,"reviewer-confirmed");
assert.notEqual(ordinary.id,original.id); // privacy lane change cannot transfer authority
const elsewhere=sourceSet("src/renamed.py");
assert.notEqual(elsewhere.id,ordinary.id);
assert.equal(resolveFindingReview(elsewhere,review(ordinary)).decisionApplied,false);
assert.equal(sourceAction(elsewhere,resolveFindingReview(elsewhere,null),action(ordinary)).recordApplied,false);
const stale=identifyFindings(files([home]),text+"# additional unrelated content\n")[0];
assert.equal(stale.id,ordinary.id);
assert.equal(resolveFindingReview(stale,review(ordinary)).status,"stale");
assert.equal(sourceAction(stale,resolveFindingReview(stale,null),action(ordinary)).recordStatus,"stale");
assert.equal(resolveFindingReview(structuredClone(ordinary),review(ordinary)).status,"scope-unknown");
assert.equal(sourceAction(structuredClone(ordinary),sourceReview,action(ordinary)).recordApplied,false);
console.log("Mixed add/sort/remove/rename, protected and ordinary review/action identity controls passed");
