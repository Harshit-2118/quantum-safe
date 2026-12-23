/** Offline bounded pure report benchmark. No scanned sources or provider code are used. */
import {strict as assert} from "node:assert";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";
import { createHash } from "node:crypto";
import type { ComparisonInput } from "../src/lib/report-comparison";

const text=(v:unknown)=>JSON.stringify(v);
const bytes=(s:string)=>new TextEncoder().encode(s);
const uri=(root:string,file:string)=>pathToFileURL(resolve(root,file)).href;
const median=(v:number[])=>[...v].sort((a,b)=>a-b)[Math.floor(v.length/2)];
const argv=process.argv.slice(process.argv.findIndex(x=>/[\\/]?benchmark-policy-diff\.ts$/.test(x))+1);
if(argv.length>1 || argv.length===1&&argv[0]!=="--baseline-v1")throw new Error("Usage: benchmark-policy-diff.ts [--baseline-v1]");
const old=argv[0]==="--baseline-v1";
const root=process.cwd();
const core=old?null:await import("../src/lib/policy-diff");
const {compareReports: compatible}=await import(uri(root,"src/lib/report-comparison.ts"));
const {parseComparisonInput}=await import(uri(root,"src/lib/comparison-input.ts"));
const {TLS_SOURCE_UNVERIFIED}=await import(uri(root,"src/lib/source-tls-report.ts"));

function report(n:number,changed:boolean,other=false,duplicateSites=false){
  const certainty=changed?"enabled":"disabled";
  const files=["a.py","b.py","c.py","d.py"];
  const algorithms=["MD5","SHA-1"];
  const inventory=algorithms.map((algorithm,group)=>{
    const locations=Array.from({length:n/2},(_,i)=>({
      id:group+"-"+i,path:files[i%4],line:duplicateSites?1+i%7:1+i,column:7,
      evidenceScope:"source-bound",assessment:changed&&i%4===0?"inventory-only":"needs-review",
    }));
    return {algorithm,occurrences:locations.length,locations};
  });
  return {
    schemaVersion:"1.13",summary:{totalFilesScanned:4,totalFindings:n,incomplete:false},inventory,
    provenance:{ruleSetVersion:"bench-rules",toolVersion:"bench-tool",projectIdentity:other?"other":"same",
      findingIdVersion:"qs1",options:{exclusions:[]},sourceFiles:files.map(path=>({path}))},
    syntaxAnalysis:{analyzerVersion:"bench-node",pythonAnalyzerVersion:"bench-python",
      files:files.map(path=>({path,status:"parsed"}))},
    coverage:{skipped:[],errors:[],longLines:[]},
    sourceTls:{version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
      coverage:{python:{mode:"bounded",inputs:4,reasons:[]},
        node:{mode:"not-inspected",inputs:0,reasons:[]}},
      boundaries:TLS_SOURCE_UNVERIFIED,
      observations:Array.from({length:Math.min(n,2048)},(_,i)=>({
        input:i%4+1,line:3+i,column:i%2?8:20,consumer:"python.requests.request",role:"client",confidence:"high",
        settings:[{name:"trust-chain",value:i%3?certainty:"unknown"},{name:"hostname-check",value:"default"}],
      })),
    },
  };
}
const sizes=[24,240,1000,2400] as const;
const measurements: Array<{
  observations:number; tlsRows:number; inputBytes:number[]; outputBytes:number; compatibilitySha:string;
  textBytes:number; textFormattingTimed:boolean; case:string; samples:Record<string,number[]>;
  mediansMs:Record<string,number|null>;
}>=[];
const record=<T>(fn:()=>T)=>{
  const start=performance.now();
  const output=fn();
  const wall=Number((performance.now()-start).toFixed(3));
  return {output,wall};
};
for (const n of sizes){
  const a=report(n,false);
  const b=report(n,true,n===1000,n===2400);
  const both=[text(a),text(b)];
  const input=both.map(bytes);
  const digest=(o:unknown)=>text(o);
  const samples:Record<string,number[]>={
    lexicalDecode:[],baselineV1:[],candidateV1:[],candidateDetailed:[],detailedSerialization:[],detailedText:[],
  };
  let wire="", compatibilitySha="", textBytes=0;
  for (let i=0;i<4;i++){
    const decoded=record(()=>input.map(parseComparisonInput));
    const order=old ? ["baselineV1"] : i%2===0 ? ["candidateV1","candidateDetailed"] : ["candidateDetailed","candidateV1"];
    const runs:Record<string,{output:unknown,wall:number}>={};
    for(const lane of order){
      const fn=lane==="candidateDetailed"?core!.comparePolicyDiff:compatible;
      runs[lane]=record(()=>fn(a as unknown as ComparisonInput,b as unknown as ComparisonInput));
    }
    const v1=runs[old?"baselineV1":"candidateV1"].output;
    const selected=old?v1:runs.candidateDetailed.output;
    const serialization=record(()=>text(selected));
    if(wire)assert.equal(serialization.output,wire);
    wire=serialization.output as string;
    compatibilitySha=createHash("sha256").update(digest(v1)).digest("hex");
    const printed=core ? record(()=>core.policyDiffText(runs.candidateDetailed.output as ReturnType<typeof core.comparePolicyDiff>)) : null;
    if(printed)textBytes=bytes(printed.output).length;
    if(i){
      samples.lexicalDecode.push(decoded.wall);
      for(const lane of order)samples[lane].push(runs[lane].wall);
      samples.detailedSerialization.push(serialization.wall);
      if(printed)samples.detailedText.push(printed.wall);
    }
  }
  measurements.push({observations:n,tlsRows:Math.min(n,2048),inputBytes:input.map(x=>x.length),outputBytes:bytes(wire).length,
    compatibilitySha,textBytes,textFormattingTimed:samples.detailedText.length>0,
    case:n===1000?"different-project":n===2400?"ambiguous-sites":"shared-source",
    samples,mediansMs:Object.fromEntries(Object.entries(samples).map(([k,v])=>[k,v.length?median(v):null]))});
}
const invalid=[
  bytes('{"inventory":[],"inventory":[]}'),
  bytes('{"inventory":[],"nest":'+"[".repeat(51)+"null"+"]".repeat(51)+"}"),
  bytes(text({inventory:[{locations:Array(3001).fill({})}]})),
  new Uint8Array([0xff]),
];
const refusals=invalid.map(raw=>{
  const sample=record(()=>{try{parseComparisonInput(raw);return false;}catch{return true;}});
  assert.equal(sample.output,true);return {bytes:raw.length,ms:sample.wall,refused:true};
});
console.log(JSON.stringify({version:1,revisionMode:old?"baseline-v1":"candidate",scope:"direct synthetic comparator; schema validation and scanning not timed in pure lane",
  runtime:{node:process.versions.node,platform:process.platform,arch:process.arch},warmSamplesPerLane:3,
  processPeakRssKiB:process.platform==="linux"?process.resourceUsage().maxRSS:null,measurements,refusals}));
