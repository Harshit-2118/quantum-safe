/** Installed end-to-end entry-point test; no source fixture is ever executed. */
import assert from "node:assert/strict";
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from "node:fs";
import {join,resolve,dirname,isAbsolute} from "node:path";
import {tmpdir} from "node:os";
import {fileURLToPath,pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
import {verifyArtifacts} from "./review-pair-contract";
import type {PolicyDiff} from "../src/lib/policy-diff-types";
const root=resolve(dirname(fileURLToPath(import.meta.url)),".."),python=process.argv[2];
const ids=["detailed","restricted","partial","reverse","unchanged"] as const;
type ID=typeof ids[number];
async function main(){
  if(!python||!isAbsolute(python))throw Error("explicit absolute Python required");
  if(!["tsx","typescript","ajv"].every(n=>existsSync(join(root,"node_modules",n,"package.json")))){
    console.log(JSON.stringify({version:1,fidelity:"installed workflow",cases:ids.map(id=>({id,status:"skip",reason:"installed scanner stack unavailable"}))}));return 2;
  }
  const temp=mkdtempSync(join(tmpdir(),"qs-demo-review Ω "));
  const reports=new Map<ID,PolicyDiff>();
  const results:{id:ID;status:string;exit?:number;reason?:string}[]=[];
  try{
    const argv=[process.execPath,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",pathToFileURL(join(root,"scripts","review-desk-register.mjs")).href,join(root,"scripts","review-pair.ts")];
    for(const id of ids){
      try{
        const destination=join(temp,id+" output");
        const flags=id==="restricted"?[]:["--detailed",...(id==="detailed"?[]:["--"+id])];
        const run=spawnSync(argv[0],[...argv.slice(1),"--demo","--python",python,"--out",destination,"--json",...flags],{cwd:temp,encoding:"utf8",timeout:600000,maxBuffer:65536});
        assert.ifError(run.error);assert.equal(run.stderr,"");
        assert.equal(run.status,id==="partial"?2:0);
        const receipt=JSON.parse(run.stdout);
        assert.equal(receipt.status,id==="partial"?"partial":"complete");
        assert.deepEqual(readdirSync(destination).sort(),["README.md","comparison.json","manifest.json","review.html"]);
        const manifest=await verifyArtifacts(destination);
        assert.equal(manifest.disclosure,id==="restricted"?"restricted":"detailed");
        const report=JSON.parse(readFileSync(join(destination,"comparison.json"),"utf8")) as PolicyDiff;
        assert.equal(report.inventory.mode,"aggregate");
        if(id==="restricted")assert(report.sections.every(s=>!s.rows.length&&!s.siteChanges.length));
        else {
          assert(report.inventory.reasons.includes("different-project"));
          assert(report.sections.every(s=>s.rows.every(r=>r.delta===null)&&!s.siteChanges.length));
        }
        if(id==="partial")assert(report.inventory.before.incomplete||report.inventory.after.incomplete);
        reports.set(id,report);results.push({id,status:"pass",exit:run.status!});
      }catch{results.push({id,status:"fail",reason:"installed demo assertion failed"});}
    }
    function signatures(id:ID){const sec=reports.get(id)?.sections.find(s=>s.family==="python-jwt");assert(sec);return sec.rows.filter(r=>r.setting==="verify-signature");}
    if(results.every(r=>r.status==="pass")){
      const original=reports.get("detailed")!,reverse=reports.get("reverse")!;
      assert.equal(original.inventory.before.observations,original.inventory.after.observations);
      assert.equal(reverse.inventory.before.observations,original.inventory.after.observations);
      const d=signatures("detailed"),r=signatures("reverse"),same=signatures("unchanged");
      assert(d.some(x=>x.value==="disabled"&&x.before===1&&x.after===0));
      assert(d.some(x=>x.value==="enabled"&&x.before===0&&x.after===1));
      assert.deepEqual(d.map(x=>[x.value,x.before,x.after]),r.map(x=>[x.value,x.after,x.before]));
      assert(same.length&&same.every(x=>x.before===x.after));
    }
    console.log(JSON.stringify({version:1,fidelity:"installed workflow",cases:results}));
    return results.some(x=>x.status==="fail")?1:0;
  }finally{rmSync(temp,{recursive:true,force:true});}
}
main().then(x=>{process.exitCode=x;}).catch(()=>{console.error("Installed demo verification failed.");process.exitCode=1;});
