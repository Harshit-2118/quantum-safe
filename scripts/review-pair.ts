/** Local-only orchestration. Target snapshots are inert inputs, never subprocess working directories. */
import { parseArgs } from "node:util";
import { spawn } from "node:child_process";
import { existsSync, lstatSync, realpathSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { resolve, join, dirname, relative, isAbsolute, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { preparePair, PairFsError } from "./review-pair-fs";
import { validateComparison, finalizeArtifacts, verifyArtifacts, type PairSummary } from "./review-pair-contract";
import { parseComparisonInput } from "../src/lib/comparison-input";

export type PairPhase="arguments"|"paths"|"toolchain"|"scan-before"|"scan-after"|"compare"|"validate"|"build"|"publish"|"done";
export type PairOptions={before?:string;after?:string;output:string;python:string;detailed:boolean;json:boolean;demo:boolean;partial:boolean;reverse:boolean;unchanged:boolean};
type Status="complete"|"partial"|"invalid-input"|"output-exists"|"toolchain-unavailable"|"pipeline-failed"|"publication-failed"|"interrupted";
export type PairResult={version:1;exit:0|2|3|4|5|130;status:Status;phase:PairPhase;comparison?:PairSummary};
export const USAGE="Usage: review-pair BEFORE AFTER --python ABSOLUTE_EXECUTABLE --out NEW_DIRECTORY [--detailed] [--json]\n       review-pair --demo --python ABSOLUTE_EXECUTABLE --out NEW_DIRECTORY [--detailed] [--partial|--reverse|--unchanged] [--json]";
class PairError extends Error { readonly status:Status; readonly exit:PairResult["exit"]; constructor(status:Status,exit:PairResult["exit"]){super(status);this.status=status;this.exit=exit;} }
const refuse=(status:Status,exit:PairResult["exit"]):never=>{throw new PairError(status,exit);};
const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
const node=process.execPath;
const tsx=join(root,"node_modules","tsx","dist","cli.mjs");
const cap=8*1024*1024;
export function parsePairArgs(argv:string[]):PairOptions{
  const {values,positionals,tokens}=parseArgs({args:argv,tokens:true,allowPositionals:true,options:{
    python:{type:"string"},out:{type:"string"},detailed:{type:"boolean"},json:{type:"boolean"},
    demo:{type:"boolean"},partial:{type:"boolean"},reverse:{type:"boolean"},unchanged:{type:"boolean"}
  }});
  const names=tokens.filter(x=>x.kind==="option").map(x=>x.name);
  if(names.length!==new Set(names).size) return refuse("invalid-input",3);
  if(!values.python||!isAbsolute(values.python)||!values.out||values.out.trim()===""||
    (values.demo?positionals.length!==0:positionals.length!==2)||
    (!values.demo&&(values.partial||values.reverse||values.unchanged))||
    [values.partial,values.reverse,values.unchanged].filter(Boolean).length>1)
    return refuse("invalid-input",3);
  return {before:positionals[0],after:positionals[1],output:values.out,python:values.python,
    detailed:!!values.detailed,json:!!values.json,demo:!!values.demo,partial:!!values.partial,reverse:!!values.reverse,unchanged:!!values.unchanged};
}
export type PairDependencies={
  available:(python:string,before:string,after:string,signal?:AbortSignal)=>Promise<{nodeVersion:string;pythonVersion:string;pythonPath?:string}>;
  execute:(phase:PairPhase,argv:readonly string[],signal?:AbortSignal)=>Promise<{code:number;stdout:Buffer}>;
  validate:typeof validateComparison;finalize:typeof finalizeArtifacts;verify:typeof verifyArtifacts;
};
function aborted(signal?:AbortSignal){if(signal?.aborted)refuse("interrupted",130);}
function below(parent:string,child:string):boolean{
  const rel=relative(parent,child);return rel===""||(!isAbsolute(rel)&&rel!==".."&&!rel.startsWith(".."+sep));
}
/** Child pipes are drained and bounded; no raw stream is printed or embedded in a receipt. */
export async function boundedChild(argv:readonly string[],signal?:AbortSignal,limit=cap,ms=180000):Promise<{code:number;stdout:Buffer}>{
  aborted(signal);
  return new Promise((resolveChild,reject)=>{
    // Preserve required platform environment variables for Node/Python process startup,
    // but not interpreter injection hooks or user Node preload settings.
    const env={...process.env};
    for(const key of Object.keys(env))if(/^(?:NODE_OPTIONS|NODE_PATH|PYTHON.*|TSX_.*|NODE_V8_COVERAGE|NODE_EXTRA_CA_CERTS)$/i.test(key))delete env[key];
    const child=spawn(argv[0],argv.slice(1),{cwd:root,shell:false,windowsHide:true,detached:process.platform!=="win32",env,stdio:["ignore","pipe","pipe"]});
    let stdout:Buffer[]=[],bytes=0,errors=0,failed=false,settled=false;
    let grace:ReturnType<typeof setTimeout>|undefined;
    const fail=()=>{
      if(settled||failed)return;
      failed=true;stdout=[];
      try{if(process.platform!=="win32"&&child.pid)process.kill(-child.pid,"SIGKILL");else child.kill("SIGKILL");}
      catch{try{child.kill("SIGKILL");}catch{/* already exited */}}
      child.stdout.destroy();child.stderr.destroy();
      grace=setTimeout(()=>{if(!settled){settled=true;cleanup();reject(new PairError(signal?.aborted?"interrupted":"pipeline-failed",signal?.aborted?130:5));}},2000);
    };
    const timer=setTimeout(fail,ms);
    const cancel=()=>fail();
    const cleanup=()=>{clearTimeout(timer);if(grace!==undefined)clearTimeout(grace);signal?.removeEventListener("abort",cancel);};
    signal?.addEventListener("abort",cancel,{once:true});
    if(signal?.aborted)cancel();
    child.stdout.on("data",(chunk:Buffer)=>{bytes+=chunk.length;if(bytes>limit)fail();else if(!failed)stdout.push(chunk);});
    child.stderr.on("data",(chunk:Buffer)=>{errors+=chunk.length;if(errors>65536)fail();});
    child.once("error",()=>{if(!settled){settled=true;cleanup();reject(new PairError(signal?.aborted?"interrupted":"pipeline-failed",signal?.aborted?130:5));}});
    child.once("close",(code)=>{
      if(settled)return;settled=true;cleanup();
      if(failed||code===null||errors!==0)reject(new PairError(signal?.aborted?"interrupted":"pipeline-failed",signal?.aborted?130:5));
      else resolveChild({code,stdout:Buffer.concat(stdout)});
    });
  });
}
async function availability(python:string,before:string,after:string,signal?:AbortSignal){
  try{
    const exe=realpathSync(python);
    if(!isAbsolute(python)||!lstatSync(exe).isFile()||below(before,exe)||below(after,exe)||below(before,python)||below(after,python))return refuse("toolchain-unavailable",4);
    if(!existsSync(tsx)||!["tsx","typescript","ajv"].every(name=>existsSync(join(root,"node_modules",name,"package.json"))))return refuse("toolchain-unavailable",4);
    const commands=[["node",node],["python",exe]] as const;
    if(commands.some(([,p])=>below(before,realpathSync(p))||below(after,realpathSync(p))))return refuse("toolchain-unavailable",4);
    const probe=await boundedChild([exe,"-I","-S","-B","-c","import sys; print('.'.join(map(str,sys.version_info[:3])))"],signal,256,10000);
    const v=probe.stdout.toString("utf8").trim();
    if(probe.code!==0||!/^3\.\d+\.\d+$/.test(v)||Number(v.split(".")[1])<11)return refuse("toolchain-unavailable",4);
    // Resolve and import the actual installed toolchain from the trusted checkout.
    const js="await import('tsx'); await import('typescript'); await import('ajv');";
    if((await boundedChild([node,"--input-type=module","-e",js],signal,256,10000)).code!==0)return refuse("toolchain-unavailable",4);
    return {nodeVersion:process.versions.node,pythonVersion:v,pythonPath:exe};
  }catch{aborted(signal);return refuse("toolchain-unavailable",4);}
}
const actual:PairDependencies={available:availability,execute:(_p,argv,signal)=>boundedChild(argv,signal),validate:validateComparison,finalize:finalizeArtifacts,verify:verifyArtifacts};
function demoSnapshots(opts:PairOptions){
  const dir=mkdtempSync(join(tmpdir(),"qs-pair-demo-"));
  try{
    const a=join(dir,"snapshot before"),b=join(dir,"snapshot after");
    mkdirSync(a,{mode:0o700});mkdirSync(b,{mode:0o700});
    const first='import jwt\njwt.decode(token, key, algorithms=["RS256"], options={"verify_signature": False})\n';
    const second=opts.unchanged?first:first.replace("False","True");
    const js='import { pbkdf2Sync } from "node:crypto";\npbkdf2Sync(password, salt, 200000, 32, "sha256");\n';
    for(const [folder,py] of [[a,first],[b,second]]){writeFileSync(join(folder,"auth.py"),py,{flag:"wx",mode:0o600});writeFileSync(join(folder,"kdf.ts"),js,{flag:"wx",mode:0o600});}
    if(opts.partial)writeFileSync(join(b,"incomplete.py"),"def broken(\n",{flag:"wx",mode:0o600});
    return {dir,before:opts.reverse?b:a,after:opts.reverse?a:b};
  }catch(e){rmSync(dir,{recursive:true,force:true});throw e;}
}
function scanReceipt(bytes:Buffer,code:number,mode:"restricted"|"detailed"){
  if(!bytes.length||bytes.length>cap||!(code===0||code===2))return refuse("pipeline-failed",5);
  const raw=parseComparisonInput(bytes) as {schemaVersion?:string;format?:string;summary?:{incomplete?:boolean;totalFindings?:number}};
  if(!raw||typeof raw!=="object"||
    (mode==="restricted"?(raw.schemaVersion!=="1.0"||raw.format!=="quantumsafe-redacted"):(raw.schemaVersion!=="1.13"))||
    typeof raw.summary?.incomplete!=="boolean"||raw.summary.incomplete!==(code===2)||
    !Number.isSafeInteger(raw.summary.totalFindings)||raw.summary.totalFindings!<0)return refuse("pipeline-failed",5);
  return {incomplete:raw.summary.incomplete,findings:raw.summary.totalFindings};
}
export async function runPair(opts:PairOptions,overrides:Partial<PairDependencies>={},signal?:AbortSignal):Promise<PairResult>{
  const deps={...actual,...overrides};
  let phase:PairPhase="paths";
  let w:ReturnType<typeof preparePair>|undefined;
  let demo:ReturnType<typeof demoSnapshots>|undefined;
  let result:PairResult;
  const finish=(exit:PairResult["exit"],status:Status,p:PairPhase,comparison?:PairSummary):PairResult=>({version:1,exit,status,phase:p,...(comparison?{comparison}:{})});
  try{
    aborted(signal);
    if(below(root,resolve(opts.output))||(!opts.demo&&[opts.before,opts.after].some(p=>p&&(below(root,resolve(p))||below(resolve(p),root)))))refuse("invalid-input",3);
    if(opts.demo)demo=demoSnapshots(opts);
    w=preparePair(demo?.before??opts.before!,demo?.after??opts.after!,opts.output);
    if([w.before,w.after].some(p=>below(root,p)||below(p,root))||below(root,w.output))refuse("invalid-input",3);
    phase="toolchain";const tool=await deps.available(opts.python,w.before,w.after,signal);aborted(signal);
    const mode=opts.detailed?"detailed":"restricted";
    const args=[node,tsx,join(root,"scripts","cli.ts")];
    const config=["--format","json","--python-syntax",tool.pythonPath??opts.python,"--source-tls","--source-tls-project",...(opts.detailed?[]:["--redact"])];
    const receipts:{incomplete:boolean;findings:number|undefined}[]=[];
    for(const [label,input] of [["before",w.before],["after",w.after]] as const){
      phase=label==="before"?"scan-before":"scan-after";aborted(signal);
      const child=await deps.execute(phase,[...args,input,...config],signal);aborted(signal);
      const receipt=scanReceipt(child.stdout,child.code,mode);receipts.push(receipt);
      writeFileSync(join(w.privateDir,label+".json"),child.stdout,{flag:"wx",mode:0o600});
    }
    phase="compare";const compared=await deps.execute(phase,[node,tsx,join(root,"scripts","compare-reports.ts"),join(w.privateDir,"before.json"),join(w.privateDir,"after.json"),"--policy-diff"],signal);
    aborted(signal);if(compared.code!==0||!compared.stdout.length||compared.stdout.length>cap)refuse("pipeline-failed",5);
    phase="validate";const summary=await deps.validate(compared.stdout,mode);aborted(signal);
    if(summary.beforeIncomplete!==receipts[0].incomplete||summary.afterIncomplete!==receipts[1].incomplete||summary.before!==receipts[0].findings||summary.after!==receipts[1].findings)refuse("pipeline-failed",5);
    writeFileSync(join(w.artifactDir,"comparison.json"),compared.stdout,{flag:"wx",mode:0o600});
    phase="build";const built=await deps.execute(phase,[node,"--disable-warning=ExperimentalWarning","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON",join(root,"scripts","build-review-desk.mjs"),join(w.artifactDir,"review.html")],signal);
    aborted(signal);if(built.code!==0||built.stdout.length>65536)refuse("pipeline-failed",5);
    phase="validate";deps.finalize(w.artifactDir,summary,mode,tool.nodeVersion,tool.pythonVersion);aborted(signal);
    await deps.verify(w.artifactDir);aborted(signal);
    phase="publish";w.publish();phase="done";
    const partial=receipts.some(r=>r.incomplete);
    result=finish(partial?2:0,partial?"partial":"complete",phase,summary);
  }catch(e){
    if(signal?.aborted)result=finish(130,"interrupted",phase);
    else if(e instanceof PairError)result=finish(e.exit,e.status,phase);
    else if(e instanceof PairFsError)result=e.code==="invalid-path"?finish(3,"invalid-input",phase):e.code==="output-exists"?finish(3,"output-exists",phase):e.code==="publication-failed"?finish(5,"publication-failed",phase):finish(5,"pipeline-failed",phase);
    else result=finish(5,phase==="publish"?"publication-failed":"pipeline-failed",phase);
  }finally{
    try{w?.cleanup();}catch{result=finish(5,"pipeline-failed",phase);}
    try{if(demo)rmSync(demo.dir,{recursive:true,force:true});}catch{result=finish(5,"pipeline-failed",phase);}
  }
  return result;
}
const hints:Record<Status,string>={complete:"Open review.html locally and select comparison.json. Static observations are not approval.",partial:"Comparison saved with partial coverage. Inspect limitations before conclusions.", "invalid-input":"Select two distinct local snapshots and a new output directory. See --help.", "output-exists":"Choose a new output directory; the existing destination was not replaced.", "toolchain-unavailable":"Use existing installed tsx, TypeScript, Ajv and an explicit Python 3.11+ executable.", "pipeline-failed":"Verify local prerequisites and retry with a new output directory.", "publication-failed":"Check destination permissions and choose a new output directory.", interrupted:"Interrupted; inspect the destination before retrying."};
export function formatPairResult(result:PairResult,json:boolean){return json?JSON.stringify(result)+"\n":`Review pair: ${result.status} (${result.phase}). ${hints[result.status]}\n`;}
async function main(){
  const argv=process.argv.slice(2);
  if(argv.length===1&&argv[0]==="--help"){process.stdout.write(USAGE+"\n");return;}
  const controller=new AbortController(),stop=()=>controller.abort();
  process.once("SIGINT",stop);process.once("SIGTERM",stop);
  let result:PairResult;
  try{result=await runPair(parsePairArgs(argv),{},controller.signal);}
  catch{result={version:1,exit:3,status:"invalid-input",phase:"arguments"};}
  finally{process.removeListener("SIGINT",stop);process.removeListener("SIGTERM",stop);}
  process.stdout.write(formatPairResult(result,argv.includes("--json")));process.exitCode=result.exit;
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))void main();
