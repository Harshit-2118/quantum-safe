import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {resolve} from "node:path";
import {fileURLToPath} from "node:url";
const {readPolicyDiff}=await import("../src/lib/policy-diff-contract.ts");
const {parseReviewDesk,filterDesk,exportDesk,readDeskSummary}=await import("../src/lib/review-desk.ts");
const dir=fileURLToPath(new URL("../tests/review-desk/examples/",import.meta.url));
const index=JSON.parse(readFileSync(resolve(dir,"index.json"),"utf8"));
const counts=[];
let validateSchema;
if(process.argv.includes("--ajv")){
 try {
  const {default:Ajv}=await import("ajv");
  const schema=JSON.parse(readFileSync(new URL("../schemas/policy-diff-2.0.schema.json",import.meta.url),"utf8"));
  validateSchema=new Ajv({allErrors:true}).compile(schema);
 } catch(error){
  if(error?.code==="ERR_MODULE_NOT_FOUND"){console.error("Installed Ajv required for schema lane.");process.exit(2);}
  throw error;
 }
}

for(const {id,origin,oracle} of index){
 const bytes=readFileSync(resolve(dir,id+".json"));
 const raw=JSON.parse(bytes);
 assert.ok(readPolicyDiff(raw),id+" shared contract");
 if(validateSchema)assert.ok(validateSchema(raw),id+" installed Ajv schema");
 const parsed=parseReviewDesk(bytes);
 assert.ok(parsed.ok,id+" viewer byte reader");
 assert.deepEqual([parsed.model.before,parsed.model.after],oracle.observations);
 const family=filterDesk(parsed.model,{family:oracle.family});
 const changes=filterDesk(parsed.model,{family:oracle.family,changesOnly:true});
 assert.equal(family.flatMap(s=>s.rows).length,oracle.rows,id+" family filter");
 assert.equal(changes.flatMap(s=>s.rows).length,oracle.changesOnlyRows,id+" changed filter");
 assert.equal(changes.flatMap(s=>s.siteChanges).length,oracle.changesOnlySiteRows,id+" transition filter");
 assert.ok(readDeskSummary(JSON.parse(exportDesk(parsed.model))),id+" exported summary");
 const rows=raw.sections.flatMap(s=>s.rows),sites=raw.sections.flatMap(s=>s.siteChanges);
 assert.deepEqual([raw.inventory.before.observations,raw.inventory.after.observations],oracle.observations);
 assert.deepEqual(raw.sections.filter(s=>s.status==="observed-distribution-changed").map(s=>s.family),oracle.changedSections);
 assert.equal(rows.filter(r=>r.delta!==null&&r.delta!==0).length,oracle.nonzeroRows);
 assert.equal(sites.reduce((n,s)=>n+s.count,0),oracle.siteChanges);
 counts.push({id,origin,sharedContract:"pass",viewerReader:"pass",oracle:"pass",filters:"pass",summaryReader:"pass",schema:validateSchema?"installed-ajv-pass":"not-requested",rows:rows.length,sites:sites.length});
}
console.log(JSON.stringify({runtime:process.version,cases:counts,pass:counts.length}));
