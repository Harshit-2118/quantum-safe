/** Bounded synthetic-only benchmark. Optional reviewed alternate runner is a
 * test seam, never an option of the shipped review-pair command. No scanned code is executed. */
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { runPair, boundedChild, type PairOptions, type PairDependencies, type PairPhase } from "./review-pair";
import { validateComparison, verifyArtifacts, finalizeArtifacts } from "./review-pair-contract";

const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
const cli=join(root,"scripts","cli.ts"), cmp=join(root,"scripts","compare-reports.ts");
const tsx=join(root,"node_modules","tsx","dist","cli.mjs");
type RecordSample={size:number;sample:number;directMs:number;orchestrationMs:number;phases:Record<string,number>;bytes:Record<string,number>;hashes:Record<string,string>};
async function main(){
  const args=process.argv.slice(2),python=args[0];
  if(!python||args.length!==1&&!(args.length===3&&args[1]==="--alternate-runner"))throw new Error("usage");
  const alternate=args[1]==="--alternate-runner";
  const prefix=alternate?JSON.parse(args[2]) as unknown:[process.execPath,tsx];
  if(!Array.isArray(prefix)||prefix.length===0||!prefix.every(x=>typeof x==="string"&&x.length))throw new Error("invalid runner");
  if(!alternate&&(!existsSync(tsx)||!existsSync(join(root,"node_modules/ajv/package.json")))){console.log(JSON.stringify({status:"unavailable",reason:"installed scanner stack required"}));return 2;}
  const scratch=mkdtempSync(join(tmpdir(),"qs-pair-bench Ω "));
  const v=await boundedChild([python,"-I","-S","-B","-c","import sys; print('.'.join(map(str,sys.version_info[:3])))"],undefined,256,10000);
  const pythonVersion=v.stdout.toString("utf8").trim();
  const records:RecordSample[]=[];
  const config=["--format","json","--python-syntax",python,"--source-tls","--source-tls-project"];
  const hash=(b:Buffer)=>createHash("sha256").update(b).digest("hex");
  const changes=(n:number,enabled:boolean)=>Array.from({length:n},(_,i)=>`jwt.decode(token${i}, key${i}, algorithms=["RS256"], options={"verify_signature": ${enabled?"True":"False"}})\n`).join("");
  try{
    for(const size of [4,80]){
      const a=join(scratch,"before "+size), b=join(scratch,"after "+size);
      mkdirSync(a,{mode:0o700});mkdirSync(b,{mode:0o700});
      writeFileSync(join(a,"auth.py"),"import jwt\n"+changes(size,false),{mode:0o600});
      writeFileSync(join(b,"auth.py"),"import jwt\n"+changes(size,true),{mode:0o600});
      let prior:Record<string,string>|undefined;
      for(let sample=0;sample<3;sample++){
        const direct=join(scratch,`direct-${size}-${sample}`);mkdirSync(direct,{mode:0o700});
        const output=join(scratch,`review-${size}-${sample}`);
        const t0=performance.now();
        const before=await boundedChild([...prefix,cli,a,...config]),after=await boundedChild([...prefix,cli,b,...config]);
        assert.equal(before.code,0);assert.equal(after.code,0);
        const pa=join(direct,"before.json"),pb=join(direct,"after.json");
        writeFileSync(pa,before.stdout,{mode:0o600});writeFileSync(pb,after.stdout,{mode:0o600});
        const directComparison=await boundedChild([...prefix,cmp,pa,pb,"--policy-diff"]);
        assert.equal(directComparison.code,0);
        const directMs=performance.now()-t0;
        rmSync(direct,{recursive:true,force:true});
        const phases:Record<string,number>={};
        async function time<T>(name:string,action:()=>Promise<T>):Promise<T>{const start=performance.now();try{return await action();}finally{phases[name]=(phases[name]??0)+performance.now()-start;}}
        const mode=alternate?"closed-only":"installed";
        const deps:Partial<PairDependencies>={
          execute:(phase:PairPhase,argv:readonly string[],signal?:AbortSignal)=>time(phase,()=>boundedChild(phase==="build"?argv:[...prefix,...argv.slice(2)],signal)),
          validate:(bytes,disclosure)=>time("validate",()=>validateComparison(bytes,disclosure,mode)),
          finalize:(...argv)=>{const start=performance.now();try{return finalizeArtifacts(...argv);}finally{phases.finalize=performance.now()-start;}},
          verify:(dir)=>time("verify-and-rebuild",()=>verifyArtifacts(dir,mode)),
          ...(alternate?{available:async()=>({nodeVersion:process.versions.node,pythonVersion,pythonPath:python})}:{})
        };
        const options:PairOptions={before:a,after:b,output,python,detailed:true,json:true,demo:false,partial:false,reverse:false,unchanged:false};
        const start=performance.now();
        const result=await runPair(options,deps);
        const orchestrationMs=performance.now()-start;
        assert.equal(result.exit,0,JSON.stringify({phase:result.phase,status:result.status}));
        assert.deepEqual(readFileSync(join(output,"comparison.json")),directComparison.stdout);
        const bytes:Record<string,number>={},hashes:Record<string,string>={};
        for(const name of ["comparison.json","review.html","README.md","manifest.json"]){const data=readFileSync(join(output,name));bytes[name]=data.length;hashes[name]=hash(data);}
        if(prior)assert.deepEqual(hashes,prior);prior=hashes;
        records.push({size,sample,directMs,orchestrationMs,phases,bytes,hashes});
      }
    }
    console.log(JSON.stringify({version:1,status:"pass",fidelity:alternate?"actual CPython/alternate Draft7 CLI adapter + production workflow, closed viewer validation; not installed Ajv/tsx":"installed CLI and validators",runtime:{node:process.version,python:pythonVersion,platform:process.platform,arch:process.arch},records,baseline:"direct scan-before, scan-after, compare; no preview or verifier",unavailable:["fresh Windows", "browser render"]}));
    return 0;
  }finally{rmSync(scratch,{recursive:true,force:true});}
}
main().then(code=>{process.exitCode=code;}).catch(()=>{console.error("ReviewPair synthetic benchmark failed.");process.exitCode=1;});
