/** Actual CLI/Ajv and in-process Next POST on the native installed stack. */
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {NextRequest} from "next/server";
import {POST} from "../src/app/api/route";
import {assertContract} from "../src/lib/report-contracts";
import {readWebReport} from "../src/lib/web-scan-report";
import type {TlsSourceReport} from "../src/lib/source-tls-report";
type Coord={source:string;file:string;consumer:string;sites:[number,number,string][]};
const root=path.resolve(__dirname,"..");
const {coordinates}=JSON.parse(readFileSync(path.join(__dirname,"fixtures","implementation-paired.json"),"utf8")) as
 {coordinates:{node:Coord;python:Coord}};
const positions=(r:TlsSourceReport,c:Coord,input:number)=>r.observations.filter(x=>x.consumer===c.consumer&&x.input===input)
 .flatMap(x=>x.settings.filter(s=>s.name==="trust-chain").map(s=>[x.line,x.column,s.value]));
async function main(){
 const tmp=mkdtempSync(path.join(tmpdir(),"qs-pair-coords-"));
 try{
  for(const c of Object.values(coordinates))writeFileSync(path.join(tmp,c.file),c.source,"utf8");
  const cli=spawnSync(process.execPath,[path.join(root,"node_modules","tsx","dist","cli.mjs"),
   "scripts/cli.ts",tmp,"--format","json","--source-tls","--source-tls-project",
   "--python-syntax",process.env.QS_TEST_PYTHON||(process.platform==="win32"?"python":"python3")],
  {cwd:root,encoding:"utf8",timeout:35_000,maxBuffer:4*1024*1024});
  assert.equal(cli.status,0);
  const report=JSON.parse(cli.stdout);
  assertContract("inventory",report);
  assert.deepEqual(positions(report.sourceTls,coordinates.python,1),coordinates.python.sites);
  assert.deepEqual(positions(report.sourceTls,coordinates.node,2),coordinates.node.sites);
  console.log("IMP-COORD-CLI pass");
 }finally{rmSync(tmp,{recursive:true,force:true});}
 const form=new FormData();
 form.append("sourceTls","1");
 form.append("files",new File([coordinates.node.source],coordinates.node.file));
 const reply=await POST(new NextRequest("http://localhost/api",{method:"POST",body:form}));
 assert.equal(reply.status,200);
 const web=readWebReport(await reply.json());
 assert(web?.sourceTls);
 assert.deepEqual(positions(web.sourceTls,coordinates.node,1),coordinates.node.sites);
 assert.equal(web.sourceTls.coverage.python.mode,"not-inspected");
 console.log("IMP-COORD-WEB pass");
}
void main().catch(()=>{console.error("Actual CLI/web coordinate gate failed.");process.exitCode=1;});
