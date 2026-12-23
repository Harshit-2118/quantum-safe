/** Native dependency-free orchestration controls. Scan/compare children are explicit test doubles. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,existsSync,rmSync,readdirSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {runPair,parsePairArgs,boundedChild,formatPairResult,type PairDependencies,type PairPhase} from "./review-pair";
import {validateComparison,verifyArtifacts} from "./review-pair-contract";

async function main(){
const tmp=mkdtempSync(join(tmpdir(),"qs-pair-cli-"));
let n=0;
const before=join(tmp,"before sentinel"),after=join(tmp,"after Ω");mkdirSync(before);mkdirSync(after);
const raw=readFileSync("tests/review-desk/examples/jwt-measured.json");
const restricted=readFileSync("tests/review-desk/examples/restricted.json");
const report=(sample:Buffer,mode:boolean,side:"before"|"after")=>{
  const v=JSON.parse(sample.toString("utf8")).inventory[side];
  return Buffer.from(JSON.stringify({schemaVersion:mode?"1.13":"1.0",...(mode?{}:{format:"quantumsafe-redacted"}),inventory:[],summary:{incomplete:v.incomplete,totalFindings:v.observations}}));
};
const test=async(name:string,fn:()=>unknown|Promise<unknown>)=>{await fn();n++;console.log(name);};
try {
  const opts=(out:string,detailed=true)=>parsePairArgs([before,after,"--out",join(tmp,out),"--python",process.execPath,...(detailed?["--detailed"]:[]),"--json"]);
  const fake=(detailed=true,options:{fail?:PairPhase;abort?:AbortController;abortOn?:PairPhase;contradict?:boolean;partial?:boolean}={}):Partial<PairDependencies>=>{
    const bytes=options.partial?readFileSync("tests/review-desk/examples/coverage-loss.json"):detailed?raw:restricted;
    return {
      available:async()=>({nodeVersion:process.versions.node,pythonVersion:"3.12.16"}),
      execute:async(phase,argv,signal)=>{
        if(options.abort&&phase===options.abortOn)options.abort.abort();
        if(phase===options.fail)throw new Error("SYNTHETIC_SECRET_CHILD");
        if(phase==="scan-before"||phase==="scan-after"){
          const side=phase==="scan-before"?"before":"after";const b=report(bytes,detailed,side);const partial=JSON.parse(b.toString()).summary.incomplete;
          return {code:options.contradict?2:partial?2:0,stdout:b};
        }
        if(phase==="compare")return {code:0,stdout:bytes};
        if(phase==="build")return boundedChild(argv,signal);
        throw new Error("unknown phase");
      },
      validate:(b,m)=>validateComparison(b,m,"closed-only"),
      verify:dir=>verifyArtifacts(dir,"closed-only"),
    };
  };
  await test("invalid option and duplicate flags",()=>{assert.throws(()=>parsePairArgs([before,after,"--python",process.execPath,"--out","x","--out","y"]));assert.throws(()=>parsePairArgs([before,after,"--python","relative","--out","x"]));});
  await test("valid detailed pipeline with real build/reader/manifest",async()=>{const result=await runPair(opts("one"),fake());assert.equal(result.exit,0);assert.equal(result.status,"complete");assert.equal(readdirSync(join(tmp,"one")).sort().join(","),"README.md,comparison.json,manifest.json,review.html");});
  await test("restricted default",async()=>{const result=await runPair(opts("two",false),fake(false));assert.equal(result.exit,0);assert.equal(result.comparison?.restricted,true);assert(readFileSync(join(tmp,"one","review.html")).equals(readFileSync(join(tmp,"two","review.html"))));});
  await test("partial retained",async()=>{const result=await runPair(opts("partial"),fake(true,{partial:true}));assert.equal(result.exit,2);assert(existsSync(join(tmp,"partial","manifest.json")));});
  await test("existing result not overwritten",async()=>{const path=join(tmp,"one","manifest.json");const old=readFileSync(path);assert.equal((await runPair(opts("one"),fake())).exit,3);assert(old.equals(readFileSync(path)));});
  await test("contradictory scan receipt rejected",async()=>{assert.equal((await runPair(opts("contradict"),fake(true,{contradict:true}))).exit,5);assert(!existsSync(join(tmp,"contradict")));});
  for(const phase of ["scan-before","scan-after","compare","build"] as const){
    await test("synthetic failure "+phase,async()=>{const result=await runPair(opts("fail-"+phase),fake(true,{fail:phase}));assert.equal(result.exit,5);assert(!existsSync(join(tmp,"fail-"+phase)));assert(!formatPairResult(result,true).includes("SECRET"));});
    await test("interruption "+phase,async()=>{const controller=new AbortController();const result=await runPair(opts("abort-"+phase),fake(true,{abort:controller,abortOn:phase}),controller.signal);assert.equal(result.exit,130);assert(!existsSync(join(tmp,"abort-"+phase)));});
  }
  await test("bounded child success",async()=>{assert.equal((await boundedChild([process.execPath,"-e","process.stdout.write('ok')"],undefined,8,2000)).stdout.toString(),"ok");});
  await test("bounded child output overflow",async()=>{await assert.rejects(boundedChild([process.execPath,"-e","process.stdout.write('123456789')"],undefined,8,2000));});
  await test("bounded child stderr hidden",async()=>{await assert.rejects(boundedChild([process.execPath,"-e","process.stderr.write('SECRET')"],undefined,8,2000));});
  await test("bounded child timeout",async()=>{await assert.rejects(boundedChild([process.execPath,"-e","setTimeout(()=>{},10000)"],undefined,8,50));});
  await test("bounded child interrupted",async()=>{const c=new AbortController();const p=boundedChild([process.execPath,"-e","setTimeout(()=>{},10000)"],c.signal,8,5000);setTimeout(()=>c.abort(),50);await assert.rejects(p);});
  console.log(JSON.stringify({lane:"native Node orchestration; explicit scan and comparator doubles; real reader and artifact build/verifier",checks:n,status:"pass"}));
}finally{rmSync(tmp,{recursive:true,force:true});}

}
void main().catch(error=>{console.error(error);process.exitCode=1;});
