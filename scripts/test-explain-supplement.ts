/** Supplemental original workflow controls; no registry credit, no fixture execution. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,rmSync,readFileSync,writeFileSync,existsSync,linkSync,readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import {runPair,parsePairArgs,boundedChild} from "./review-pair";
import {preparePair,PAIR_ARTIFACTS} from "./review-pair-fs";
import {verifyArtifacts} from "./review-pair-contract";
import {parseReviewDesk,exportDesk,readDeskSummary} from "../src/lib/review-desk";
import type {PolicyDiff} from "../src/lib/policy-diff-types";
const results:{id:string;status:string;reason?:string}[]=[];
async function check(id:string,fn:()=>unknown|Promise<unknown>){try{await fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail",reason:"assertion failed"});}}
async function main(){
 const root=mkdtempSync(join(tmpdir(),"qs-explain-supplement-"));
 try{
  const a=join(root,"before"),b=join(root,"after");mkdirSync(a);mkdirSync(b);
  const tool=join(a,"not-executable");mkdirSync(tool);
  await check("directory-as-tool",async()=>{const output=join(root,"directory-tool");const r=await runPair(parsePairArgs([a,b,"--python",tool,"--out",output]));assert.equal(r.exit,4);assert(!existsSync(output));});
  await check("cancel-publish",()=>{
   const dest=join(root,"publish"),w=preparePair(a,b,dest,{linkFile:(src,target)=>{if(target.endsWith("review.html")){writeFileSync(join(dest,"other-writer"),"sentinel");throw Error("simulated interruption");}linkSync(src,target);}});
   try{for(const n of PAIR_ARTIFACTS)writeFileSync(join(w.artifactDir,n),"inert");assert.throws(()=>w.publish());assert.equal(readFileSync(join(dest,"other-writer"),"utf8"),"sentinel");assert(!existsSync(join(dest,"comparison.json")));assert(!existsSync(join(dest,"manifest.json")));}finally{w.cleanup();}
  });
  // The actual ignored-content control is unavailable without the installed stack.
  const python=process.env.QS_TEST_PYTHON;
  if(python&&["tsx","typescript","ajv"].every(m=>existsSync(join("node_modules",m,"package.json")))){
   await check("privacy-ignored",async()=>{for(const dir of [a,b]){writeFileSync(join(dir,"auth.py"),"import jwt\njwt.decode(token,key)\n");mkdirSync(join(dir,"node_modules"));writeFileSync(join(dir,"node_modules","safe.py"),"# IGNORE_MARK_72af\nimport jwt\njwt.decode(token,key)\n");}
    const output=join(root,"ignored-check"),r=await runPair(parsePairArgs([a,b,"--python",python,"--out",output,"--detailed"]));assert.equal(r.exit,0);const manifest=await verifyArtifacts(output);assert.equal(manifest.summary.before,1);assert.equal(manifest.summary.after,1);for(const n of readdirSync(output))assert(!readFileSync(join(output,n)).includes("IGNORE_MARK_72af"));assert(!JSON.stringify(r).includes("IGNORE_MARK_72af"));
   });
  }else results.push({id:"privacy-ignored",status:"skip",reason:"installed scanner stack or explicit Python unavailable"});
  await check("privacy-summary",()=>{const loaded=parseReviewDesk(readFileSync("tests/review-desk/examples/jwt-measured.json"));assert(loaded.ok);const summary=exportDesk(loaded.model);assert(readDeskSummary(JSON.parse(summary)));assert(!/verify-signature|token-decoding|pyjwt|disabled|enabled/.test(summary));});
  await check("contract-cap",async()=>{const r=await boundedChild([process.execPath,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs","scripts/test-review-desk-site-budget.ts"]);assert.equal(r.code,0);assert.match(r.stdout.toString(),/exact cap accepted, \+128 rejected, paired inventory multiplicity rejected/);});
  await check("contract-reverse",()=>{for(const name of ["jwt-measured","coverage-loss"]){const d=JSON.parse(readFileSync("tests/review-desk/examples/"+name+".json","utf8")) as PolicyDiff;const before=parseReviewDesk(new TextEncoder().encode(JSON.stringify(d)));assert(before.ok);
   const reverse=structuredClone(d);[reverse.inventory.before,reverse.inventory.after]=[d.inventory.after,d.inventory.before];
   const counts=reverse.inventory.counts;[counts.appeared,counts.noLongerObserved]=[counts.noLongerObserved,counts.appeared];[counts.unmatchedBefore,counts.unmatchedAfter]=[counts.unmatchedAfter,counts.unmatchedBefore];reverse.inventory.observationDelta*=-1;

   for(const s of reverse.sections){[s.beforeCoverage,s.afterCoverage]=[s.afterCoverage,s.beforeCoverage];for(const r of s.rows){[r.before,r.after]=[r.after,r.before];r.delta=r.delta===null?null:-r.delta;}}
   // coverage-lost/gained is asymmetric wire vocabulary; use original supported reason ordering if needed.
   if(name==="coverage-loss")reverse.inventory.reasons=["partial-before"];
   const after=parseReviewDesk(new TextEncoder().encode(JSON.stringify(reverse)));assert(after.ok);for(let i=0;i<before.model.sections.length;i++)for(let j=0;j<before.model.sections[i].rows.length;j++){const l=before.model.sections[i].rows[j],r=after.model.sections[i].rows[j];assert.equal(l.before,r.after);assert.equal(l.after,r.before);assert.equal(r.delta,l.delta===null?null:l.delta===0?0:-l.delta);}
  }});
 }finally{rmSync(root,{recursive:true,force:true});}
 console.log(JSON.stringify({runtime:process.version,results}));process.exitCode=results.some(r=>r.status==="fail")?1:results.some(r=>r.status==="skip")?2:0;
}
void main().catch(()=>{console.error("supplement failed");process.exitCode=1;});
