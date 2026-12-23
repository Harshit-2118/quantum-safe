/** Native contract verification; no scans; exact bundled examples only. */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, unlinkSync, mkdtempSync, rmSync, symlinkSync, linkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { validateComparison, finalizeArtifacts, verifyArtifacts } from "./review-pair-contract";

const source=(name:string)=>readFileSync("tests/review-desk/examples/"+name+".json");
const encode=(v:unknown)=>new TextEncoder().encode(JSON.stringify(v));
const lane=process.argv.includes("--installed")?"installed":"closed-only";
const results:{id:string;status:"pass"|"fail"|"skip"}[]=[];
async function check(id:string,f:()=>unknown|Promise<unknown>){
  try{await f();results.push({id,status:"pass"});}catch{results.push({id,status:"fail"});}
}
async function main(){
  for(const name of ["jwt-measured","tls-aggregate","coverage-loss","unknowns","no-change","caller-swaps"]){
    await check("accept-"+name,async()=>{await validateComparison(source(name),"detailed",lane);});
  }
  const detail=source("jwt-measured"),restricted=source("restricted");
  await check("restricted",async()=>assert((await validateComparison(restricted,"restricted",lane)).restricted));
  await check("restricted-not-promoted",async()=>assert.rejects(validateComparison(restricted,"detailed",lane)));
  await check("detailed-not-default",async()=>assert.rejects(validateComparison(detail,"restricted",lane)));
  await check("duplicate-byte-key",async()=>assert.rejects(validateComparison(Buffer.from(detail.toString().replace('"format":','"format":"qs-canary","format":')),"detailed",lane)));
  await check("arithmetic-rejected",async()=>{const v=JSON.parse(detail.toString());v.inventory.observationDelta=8;await assert.rejects(validateComparison(encode(v),"detailed",lane));});
  const temp=mkdtempSync(join(tmpdir(),"qs-pair-contract-"));
  try {
    writeFileSync(join(temp,"comparison.json"),detail);
    const built=spawnSync(process.execPath,["scripts/build-review-desk.mjs",join(temp,"review.html")],{shell:false,timeout:30000,maxBuffer:65536});
    assert.equal(built.status,0);
    const s=await validateComparison(detail,"detailed",lane);
    finalizeArtifacts(temp,s,"detailed",process.version,"3.12.16");
    const manifestPath=join(temp,"manifest.json"),manifest=readFileSync(manifestPath);
    const htmlPath=join(temp,"review.html"),html=readFileSync(htmlPath);
    const readmePath=join(temp,"README.md"),readme=readFileSync(readmePath);
    await check("valid-four-artifacts",async()=>assert.deepEqual((await verifyArtifacts(temp,lane)).summary,s));
    await check("no-extra",async()=>{const f=join(temp,"unexpected-private-inventory.json");writeFileSync(f,"{}");try{await assert.rejects(verifyArtifacts(temp,lane));}finally{unlinkSync(f);}});
    await check("missing-artifact",async()=>{unlinkSync(readmePath);try{await assert.rejects(verifyArtifacts(temp,lane));}finally{writeFileSync(readmePath,readme);}});
    await check("swapped-comparison",async()=>{writeFileSync(join(temp,"comparison.json"),restricted);try{await assert.rejects(verifyArtifacts(temp,lane));}finally{writeFileSync(join(temp,"comparison.json"),detail);}});
    const mutate=async(id:string,change:(v:any)=>void)=>check(id,async()=>{const v=JSON.parse(manifest.toString());change(v);writeFileSync(manifestPath,JSON.stringify(v,null,2)+"\n");try{await assert.rejects(verifyArtifacts(temp,lane));}finally{writeFileSync(manifestPath,manifest);}});
    await mutate("wrong-version",v=>{v.schemaVersion="2.0";});
    await mutate("unexpected-manifest-key",v=>{v.path="qs-canary";});
    await mutate("inconsistent-count",v=>{v.summary.after+=1;});
    await mutate("duplicate-file",v=>{v.files.push(v.files[0]);});
    await mutate("path-as-data",v=>{v.files[0].name="../private";});
    await check("duplicate-manifest-key",async()=>{writeFileSync(manifestPath,manifest.toString().replace('"format":','"format":"qs-canary","format":'));try{await assert.rejects(verifyArtifacts(temp,lane));}finally{writeFileSync(manifestPath,manifest);}});
    await check("viewer-injection-even-rehashed",async()=>{
      const modified=Buffer.concat([html,Buffer.from("<!-- qs-private-canary -->")]);writeFileSync(htmlPath,modified);
      const v=JSON.parse(manifest.toString());const file=v.files.find((x:{name:string})=>x.name==="review.html");file.bytes=modified.length;file.sha256=createHash("sha256").update(modified).digest("hex");
      writeFileSync(manifestPath,JSON.stringify(v,null,2)+"\n");
      try{await assert.rejects(verifyArtifacts(temp,lane));}finally{writeFileSync(htmlPath,html);writeFileSync(manifestPath,manifest);}
    });
    const linkPath=join(temp,"comparison.json");
    unlinkSync(linkPath);
    let supported=false;
    try{symlinkSync(readmePath,linkPath,"file");supported=true;}catch{}
    try{
      if(supported)await check("linked-artifact",async()=>assert.rejects(verifyArtifacts(temp,lane)));
      else results.push({id:"linked-artifact",status:"skip"});
    }finally{if(supported)unlinkSync(linkPath);writeFileSync(linkPath,detail);}
    const external=mkdtempSync(join(tmpdir(),"qs-hardlink-control-"));
    try {
      let hardSupported=false;
      try{linkSync(linkPath,join(external,"linked"));hardSupported=true;}catch{}
      if(hardSupported)await check("hardlinked-artifact",async()=>assert.rejects(verifyArtifacts(temp,lane)));
      else results.push({id:"hardlinked-artifact",status:"skip"});
    } finally {rmSync(external,{recursive:true,force:true});}
    const prefix=lane==="installed"?["node_modules/tsx/dist/cli.mjs"]:["--import","./scripts/review-desk-register.mjs"];
    const suffix=lane==="closed-only"?["--closed-only"]:[];
    await check("verifier-one-json-success",()=>{
      const run=spawnSync(process.execPath,[...prefix,"scripts/verify-review-pair.ts",temp,...suffix],
        {encoding:"utf8",shell:false,timeout:30000,maxBuffer:65536});
      assert.equal(run.status,0);const obj=JSON.parse(run.stdout);assert.equal(obj.status,"verified");assert(!run.stdout.includes(temp));
    });
    await check("verifier-failure-canary",()=>{
      const canary="QS_PRIVATE_CANARY_ROOT";
      const run=spawnSync(process.execPath,[...prefix,"scripts/verify-review-pair.ts",join(temp,canary),...suffix],
        {encoding:"utf8",shell:false,timeout:30000,maxBuffer:65536});
      assert.equal(run.status,5);assert.equal(JSON.parse(run.stdout).status,"verification-failed");
      assert(!run.stdout.includes(canary));assert(!run.stderr.includes(canary));
    });
  }finally{rmSync(temp,{recursive:true,force:true});}
  console.log(JSON.stringify({lane:lane==="installed"?"installed Ajv and closed contract/artifact":"native closed-only contract/artifact",results}));
  if(results.some(r=>r.status==="fail"))process.exitCode=1;
}
main().catch(()=>{console.error("contract harness failed");process.exitCode=1;});
