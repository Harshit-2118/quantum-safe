import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {assertContract} from "../src/lib/report-contracts";

// Scanner-only invocations, no built-in crypto or fixture module execution.
const root=path.resolve(__dirname,"..");
const tmp=mkdtempSync(path.join(tmpdir(),"qs-kdf-projection-"));
const argv=[path.join(root,"node_modules","tsx","dist","cli.mjs"),"scripts/cli.ts",tmp,"--format","json"];
const base='import {scryptSync} from "node:crypto";\n';
const canary="SYNTHETIC_OPT_FIELD_639";
type Inventory={inventory:{locations:{dataFlow?:{resolvedCallee?:string;
 kdf?:{parameters:{N?:number;r?:number;p?:number};unknownParameters:string[];sourceWitness?:unknown}}}[]}[]};
const run=(redact:boolean)=>{
 const child=spawnSync(process.execPath,[...argv,...(redact?["--redact"]:[])],
  {cwd:root,encoding:"utf8",timeout:30_000,maxBuffer:4*1024*1024});
 assert.equal(child.status,0,"scanner child did not return a complete report");
 const parsed:unknown=JSON.parse(child.stdout);
 assertContract(redact?"redacted":"inventory",parsed);
 return {parsed,text:child.stdout};
};
try{
 writeFileSync(path.join(tmp,canary+".ts"),base+
   'scryptSync(password,salt,32,{...runtime,N:16384});\n'+
   'scryptSync(password,salt,32,{...{p:2},N:8192});\n',"utf8");
 const native=run(false);
 const rows=(native.parsed as Inventory).inventory.flatMap(x=>x.locations).flatMap(x=>
   x.dataFlow?.resolvedCallee==="node:crypto.scryptSync"&&x.dataFlow.kdf?[x.dataFlow.kdf]:[]);
 assert.equal(rows.length,2);
 assert.equal(rows.filter(r=>r.parameters.N===undefined&&r.unknownParameters.includes("N")).length,1);
 assert.equal(rows.filter(r=>r.parameters.N===8192&&r.parameters.p===2).length,1);
 assert(rows.every(r=>!Object.hasOwn(r,"sourceWitness")));
 const malformed=structuredClone(native.parsed) as Inventory;
 const bad=malformed.inventory.flatMap(x=>x.locations).find(x=>x.dataFlow?.kdf)?.dataFlow?.kdf;
 assert(bad);bad.sourceWitness=[{name:"N",literal:16384}];
 assert.throws(()=>assertContract("inventory",malformed));
 const restricted=run(true);
 assert(!restricted.text.includes(canary)&&!restricted.text.includes("sourceWitness")&&
   !restricted.text.includes('"unknownParameters"')&&!restricted.text.includes('8192'));
 console.log("COV-K01-PROJECTION native CLI/real Ajv/protected result passed");
}finally{rmSync(tmp,{recursive:true,force:true});}
