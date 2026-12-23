/** Real async orchestration with explicitly doubled scan/compare; actual private
 * staging, verifier, standalone builder and exclusive filesystem publication. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,readFileSync,rmSync,readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {runPair,boundedChild,type PairDependencies,type PairOptions} from "./review-pair";
import {validateComparison,verifyArtifacts} from "./review-pair-contract";

async function main(){
const dir=mkdtempSync(join(tmpdir(),"qs-pair-concurrency Ω "));
const a=join(dir,"before"),b=join(dir,"after");mkdirSync(a);mkdirSync(b);
const sample=readFileSync("tests/review-desk/examples/jwt-measured.json");
const report=JSON.parse(sample.toString("utf8"));
const cases:string[]=[];
function options(output:string):PairOptions{return {before:a,after:b,output,python:process.execPath,demo:false,detailed:true,json:true,partial:false,reverse:false,unchanged:false};}
function barrier(){let release!:()=>void;const waiting=new Promise<void>(r=>release=r);let count=0;return async()=>{if(++count===2)release();await waiting;};}
function doubles(ready:()=>Promise<void>,controller?:AbortController):Partial<PairDependencies>{
 return {
  available:async()=>({nodeVersion:process.versions.node,pythonVersion:"3.12.16"}),
  execute:async(phase,argv,signal)=>{
   if(phase==="scan-before"){await ready();controller?.abort();}
   if(phase==="scan-before"||phase==="scan-after"){
    const side=report.inventory[phase==="scan-before"?"before":"after"];
    return {code:0,stdout:Buffer.from(JSON.stringify({schemaVersion:"1.13",inventory:[],summary:{totalFindings:side.observations,incomplete:false}}))};
   }
   if(phase==="compare")return {code:0,stdout:sample};
   return boundedChild(argv,signal);
  },
  validate:(bytes,mode)=>validateComparison(bytes,mode,"closed-only"),
  verify:folder=>verifyArtifacts(folder,"closed-only")
 };
}
try{
 const output=join(dir,"shared review"),ready=barrier();
 const results=await Promise.all([runPair(options(output),doubles(ready)),runPair(options(output),doubles(ready))]);
 assert.deepEqual(results.map(x=>x.exit).sort(),[0,3]);
 assert.equal(results.find(x=>x.exit===3)?.status,"output-exists");
 await verifyArtifacts(output,"closed-only");cases.push("two overlapping attempts; one exclusive winner");
 const bytes=readFileSync(join(output,"manifest.json"));
 const retry=await runPair(options(output),doubles(async()=>{}));
 assert.equal(retry.exit,3);assert.deepEqual(readFileSync(join(output,"manifest.json")),bytes);
 cases.push("retry cannot overwrite existing output");
 const output2=join(dir,"shared interrupted"),ready2=barrier(),abort=new AbortController();
 const ended=await Promise.all([runPair(options(output2),doubles(ready2,abort),abort.signal),runPair(options(output2),doubles(ready2))]);
 assert.equal(ended[0].exit,130);assert.equal(ended[1].exit,0);
 await verifyArtifacts(output2,"closed-only");
 assert(!readdirSync(dir).some(n=>n.startsWith(".qs-review-pair-")));
 cases.push("interrupted attempt preserves sibling output and removes owned staging");
 console.log(JSON.stringify({runtime:process.version,lane:"async orchestration with explicit scan/comparison doubles; real FS/build/verification",cases,status:"pass"}));
}finally{rmSync(dir,{recursive:true,force:true});}

}
void main().catch(error=>{console.error(error);process.exitCode=1;});
