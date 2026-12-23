/** Explicit trusted prior checkout only; never runs code from a result folder. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {validateComparison,finalizeArtifacts,verifyArtifacts} from "./review-pair-contract";
const trusted=process.argv[2];
if(!trusted||process.argv.length!==3)throw Error("Usage: test-explain-viewer-compat.ts TRUSTED_RECONSTRUCTED_PRIOR_CHECKOUT");
const old=resolve(trusted),current=resolve(".");
assert.notEqual(old,current);
const tmp=mkdtempSync(join(tmpdir(),"qs-explain-legacy Ω "));
const results:string[]=[];
function run(root:string,args:string[]){return spawnSync(process.execPath,args,{cwd:root,encoding:"utf8",timeout:60000,maxBuffer:65536});}
try{
 const bytes=readFileSync("tests/review-desk/examples/jwt-measured.json");
 const before=join(tmp,"old folder"),after=join(tmp,"new folder");
 for(const [folder,root] of [[before,old],[after,current]]){
  mkdirSync(folder,{mode:0o700});writeFileSync(join(folder,"comparison.json"),bytes,{mode:0o600,flag:"wx"});
  assert.equal(run(root,["scripts/build-review-desk.mjs",join(folder,"review.html")]).status,0);
  const s=await validateComparison(bytes,"detailed","closed-only");
  finalizeArtifacts(folder,s,"detailed",process.versions.node,"3.12.16");
 }
 const oldVerify=run(old,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs","scripts/verify-review-pair.ts",before,"--closed-only"]);
 assert.equal(oldVerify.status,0);assert.equal(JSON.parse(oldVerify.stdout).status,"verified");results.push("trusted prior closed-only verification accepts prior generated viewer");
 await assert.rejects(()=>verifyArtifacts(before,"closed-only"));results.push("current verifier refuses different viewer despite consistent inner public digests");
 assert(readFileSync(join(before,"comparison.json")).equals(readFileSync(join(after,"comparison.json"))));
 assert(!readFileSync(join(before,"review.html")).equals(readFileSync(join(after,"review.html"))));
 await verifyArtifacts(after,"closed-only");results.push("new trusted viewer and unchanged comparison verified without executing historical HTML");
 const hash=(p:string)=>createHash("sha256").update(readFileSync(p)).digest("hex");
 console.log(JSON.stringify({lane:"native closed-only; trusted prior reconstructed checkout; no browser or installed Ajv evidence",results,viewerBefore:{sha256:hash(join(before,"review.html")),bytes:readFileSync(join(before,"review.html")).length},viewerAfter:{sha256:hash(join(after,"review.html")),bytes:readFileSync(join(after,"review.html")).length},comparisonByteIdentical:true}));
}finally{rmSync(tmp,{recursive:true,force:true});}
