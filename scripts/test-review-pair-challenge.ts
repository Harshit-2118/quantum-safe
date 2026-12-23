/** Independent challenge against production modules. Scope: inert temp directories and test doubles. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,existsSync,readdirSync,lstatSync,symlinkSync,copyFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,relative} from "node:path";
import {spawnSync} from "node:child_process";
import {validateComparison,finalizeArtifacts,verifyArtifacts} from "./review-pair-contract";
import {createHash} from "node:crypto";
import {parsePairArgs,runPair,boundedChild,formatPairResult,type PairDependencies,type PairPhase} from "./review-pair";
import {preparePair,PAIR_ARTIFACTS} from "./review-pair-fs";

async function main(){
const planBytes=readFileSync(new URL("./review-pair-challenge-plan.json",import.meta.url));
const plan=JSON.parse(planBytes.toString()) as {cases:{id:string;lane:string;expect:string}[]};
const results:{id:string;status:"pass"|"fail"|"skip";lane:string;reason?:string}[]=[];
const seen=new Set<string>();
async function check(id:string,fn:()=>unknown|Promise<unknown>){
 const row=plan.cases.find(r=>r.id===id);assert(row&&!seen.has(id));seen.add(id);
 try{await fn();results.push({id,status:"pass",lane:row.lane});}
 catch{results.push({id,status:"fail",lane:row.lane,reason:"production assertion failed"});}
}
function skip(id:string,reason:string){const row=plan.cases.find(r=>r.id===id);assert(row&&!seen.has(id));seen.add(id);results.push({id,status:"skip",lane:row.lane,reason});}
const tmp=mkdtempSync(join(tmpdir(),"qs-pair-independent-"));
let seq=0;
function roots(){const p=join(tmp,String(++seq));mkdirSync(p);const a=join(p,"before Ω"),b=join(p,"after ä"),o=join(p,"out");mkdirSync(a);mkdirSync(b);return{p,a,b,o};}
function ok(a:string,b:string,o:string){const w=preparePair(a,b,o);w.cleanup();}
function rejected(a:string,b:string,o:string){assert.throws(()=>preparePair(a,b,o));}
function fill(w:ReturnType<typeof preparePair>){for(const n of PAIR_ARTIFACTS)writeFileSync(join(w.artifactDir,n),"synthetic placeholder "+n);}
try{
 await check("path-distinct",()=>{const {a,b,o}=roots();ok(a,b,o);});
 await check("path-identical",()=>{const {a,o}=roots();rejected(a,a,o);});
 await check("path-dot-alias",()=>{const {a,o}=roots();rejected(a,a+"/./",o);});
 await check("path-nested-left",()=>{const {a,o}=roots();const b=join(a,"nested");mkdirSync(b);rejected(a,b,o);});
 await check("path-nested-right",()=>{const {b,o}=roots();const a=join(b,"nested");mkdirSync(a);rejected(a,b,o);});
 await check("path-output-before",()=>{const {a,b}=roots();rejected(a,b,join(a,"out"));});
 await check("path-output-after",()=>{const {a,b}=roots();rejected(a,b,join(b,"out"));});
 await check("path-output-parent",()=>{const {p,a,b}=roots();rejected(a,b,p);});
 await check("path-existing-dir",()=>{const {a,b,o}=roots();mkdirSync(o);rejected(a,b,o);assert.deepEqual(readdirSync(o),[]);});
 await check("path-existing-file",()=>{const {a,b,o}=roots();writeFileSync(o,"preserve");rejected(a,b,o);assert.equal(readFileSync(o,"utf8"),"preserve");});
 for(const id of ["path-link-input","path-link-output-parent","path-link-output-target"]){
  const {p,a,b,o}=roots();const link=join(p,"link");
  try{symlinkSync(a,link,"dir");}catch{skip(id,"symbolic links unavailable");continue;}
  await check(id,()=>{if(id==="path-link-input")rejected(link,b,o);else if(id==="path-link-output-parent")rejected(a,b,join(link,"out"));else rejected(a,b,link);assert(lstatSync(link).isSymbolicLink());});
 }
 await check("path-space-unicode",()=>{const {a,b,p}=roots();ok(a,b,join(p,"review output Ω"));});
 await check("path-missing-input",()=>{const {a,b,o}=roots();rmSync(a,{recursive:true});rejected(a,b,o);});
 await check("path-file-input",()=>{const {a,b,o}=roots();rmSync(a,{recursive:true});writeFileSync(a,"inert");rejected(a,b,o);});
 await check("path-missing-parent",()=>{const {a,b,p}=roots();rejected(a,b,join(p,"missing","out"));});
 await check("path-lexical-overlap-sibling",()=>{const {a,b,p}=roots();ok(a,b,join(p,"before Ω-extra"));});
 await check("path-relative",()=>{const {p,a,b,o}=roots();const cwd=process.cwd();try{process.chdir(p);ok(relative(p,a),relative(p,b),relative(p,o));}finally{process.chdir(cwd);}});
 await check("path-trailing-separator",()=>{const {a,o}=roots();rejected(a,a+"/",o);});
 await check("publish-success",()=>{const {a,b,o}=roots();const w=preparePair(a,b,o);try{fill(w);w.publish();assert.deepEqual(readdirSync(o).sort(),[...PAIR_ARTIFACTS].sort());}finally{w.cleanup();}});
 await check("publish-no-clobber",()=>{const {a,b,o}=roots();const w=preparePair(a,b,o);try{fill(w);w.publish();rejected(a,b,o);assert.equal(readFileSync(join(o,"comparison.json"),"utf8"),"synthetic placeholder comparison.json");}finally{w.cleanup();}});
 await check("publish-concurrent",()=>{const {a,b,o}=roots();const x=preparePair(a,b,o),y=preparePair(a,b,o);try{fill(x);fill(y);x.publish();assert.throws(()=>y.publish());y.cleanup();assert(existsSync(join(o,"manifest.json")));}finally{x.cleanup();}});
 await check("publish-diskerror",()=>{const {a,b,o}=roots();const w=preparePair(a,b,o);try{fill(w);rmSync(join(w.artifactDir,"review.html"));assert.throws(()=>w.publish());assert(!existsSync(o));}finally{w.cleanup();}});
 await check("publish-private",()=>{const {a,b,o}=roots();const w=preparePair(a,b,o);try{if(process.platform!=="win32")assert.equal(lstatSync(w.privateDir).mode&0o077,0);}finally{w.cleanup();}});
 await check("publish-cleanup",()=>{const {a,b,o}=roots();const w=preparePair(a,b,o);try{fill(w);writeFileSync(join(w.privateDir,"raw-private.json"),"PRIVATE");w.publish();}finally{w.cleanup();}assert(!existsSync(w.stage));assert(!existsSync(join(o,"raw-private.json")));});

 const ex=(name:string)=>readFileSync(join("tests/review-desk/examples",name+".json"));
 const measured=ex("jwt-measured"), restricted=ex("restricted");
 const folder=join(tmp,"valid folder");mkdirSync(folder);
 writeFileSync(join(folder,"comparison.json"),measured);
 const built=spawnSync(process.execPath,["scripts/build-review-desk.mjs",join(folder,"review.html")],{stdio:"pipe"});
 assert.equal(built.status,0,"trusted build");
 const summary=await validateComparison(measured,"detailed","closed-only");
 finalizeArtifacts(folder,summary,"detailed","24.24.0","3.12.16");
 const copy=()=>{const p=join(tmp,"artifact-"+(++seq));mkdirSync(p);for(const n of PAIR_ARTIFACTS)copyFileSync(join(folder,n),join(p,n));return p;};
 const modifyManifest=async(edit:(x:any)=>void)=>{const p=copy();const fn=join(p,"manifest.json");const data=JSON.parse(readFileSync(fn,"utf8"));edit(data);writeFileSync(fn,JSON.stringify(data,null,2)+"\n");await assert.rejects(()=>verifyArtifacts(p,"closed-only"));};
 await check("publish-manifest-determinism",async()=>{const p=copy();assert.deepEqual(await verifyArtifacts(folder,"closed-only"),await verifyArtifacts(p,"closed-only"));});
 await check("publish-manifest-missing",async()=>{const p=copy();rmSync(join(p,"README.md"));await assert.rejects(()=>verifyArtifacts(p,"closed-only"));});
 await check("publish-manifest-unexpected",async()=>{const p=copy();writeFileSync(join(p,"raw-private.json"),"PRIVATE");await assert.rejects(()=>verifyArtifacts(p,"closed-only"));});
 await check("publish-manifest-mutated",async()=>{const p=copy();writeFileSync(join(p,"comparison.json"),restricted);await assert.rejects(()=>verifyArtifacts(p,"closed-only"));});
 await check("publish-manifest-wrong-version",()=>modifyManifest(m=>m.schemaVersion="999.0"));
 await check("publish-manifest-swapped",()=>modifyManifest(m=>{const t=m.files[0].sha256;m.files[0].sha256=m.files[1].sha256;m.files[1].sha256=t;}));
 await check("publish-manifest-duplicate",async()=>{const p=copy(),f=join(p,"manifest.json");const t=readFileSync(f,"utf8").replace('"format":','"format":"quantumsafe-review-pair","format":');writeFileSync(f,t);await assert.rejects(()=>verifyArtifacts(p,"closed-only"));});
 await check("publish-manifest-path",()=>modifyManifest(m=>m.files[0].name="../../private-secret"));
 await check("publish-manifest-count",()=>modifyManifest(m=>m.summary.before+=1));
 await check("privacy-restricted-default",async()=>{const v=await validateComparison(restricted,"restricted","closed-only");assert(v.restricted&&v.changedFamilies===0);await assert.rejects(()=>validateComparison(measured,"restricted","closed-only"));});
 await check("privacy-detailed-option",async()=>{const v=await validateComparison(measured,"detailed","closed-only");assert(!v.restricted);await assert.rejects(()=>validateComparison(restricted,"detailed","closed-only"));});
 await check("contract-reader",async()=>{assert.equal(summary.before,summary.after);assert(summary.changedFamilies>0);});
 await check("contract-arithmetic",async()=>{const d=JSON.parse(measured.toString());d.inventory.observationDelta=99;await assert.rejects(()=>validateComparison(Buffer.from(JSON.stringify(d)),"detailed","closed-only"));});
 await check("contract-aggregate-tls",async()=>{const v=await validateComparison(ex("tls-aggregate"),"detailed","closed-only");assert.equal(v.before,0);assert.equal(v.after,0);assert(v.changedFamilies>0);});
 await check("contract-caller-swaps",async()=>{const v=await validateComparison(ex("caller-swaps"),"detailed","closed-only");assert.equal(v.changedFamilies,0);});

 const opts=(r:ReturnType<typeof roots>,more:string[]=[])=>parsePairArgs([r.a,r.b,"--out",r.o,"--python",process.execPath,...more]);
 const scan=(findings:number,incomplete=false)=>Buffer.from(JSON.stringify({schemaVersion:"1.13",inventory:[],summary:{totalFindings:findings,incomplete}}));
 const make=(r:ReturnType<typeof roots>,overrides:Partial<PairDependencies>={}, report=measured)=>{
  const raw=JSON.parse(report.toString()),calls:PairPhase[]=[],argvs:readonly string[][]=[] as string[][];
  const deps:Partial<PairDependencies>={
   available:async()=>({nodeVersion:"24.24.0",pythonVersion:"3.12.16"}),
   execute:async(phase,argv)=>{
    calls.push(phase);(argvs as string[][]).push([...argv]);
    if(phase==="build"){copyFileSync(join(folder,"review.html"),argv.at(-1)!);return {code:0,stdout:Buffer.from("{}")};}
    if(phase==="compare")return{code:0,stdout:report};
    const side=phase==="scan-before"?raw.inventory.before:raw.inventory.after;
    return{code:side.incomplete?2:0,stdout:scan(side.observations,side.incomplete)};
   },
   validate:(bytes,mode)=>validateComparison(bytes,mode,"closed-only"),verify:(path)=>verifyArtifacts(path,"closed-only"),...overrides};
  return {deps,calls,argvs,run:(signal?:AbortSignal)=>runPair(opts(r,["--detailed"]),deps,signal)};
 };
 await check("missing-input",()=>assert.throws(()=>parsePairArgs(["--out","x","--python",process.execPath])));
 await check("unknown-option",()=>assert.throws(()=>parsePairArgs(["a","b","--bogus","--out","x","--python",process.execPath])));
 await check("demo-conflict",()=>assert.throws(()=>parsePairArgs(["a","b","--demo","--out","x","--python",process.execPath])));
 await check("unavailable-tools",async()=>{const r=roots(),v=await runPair(opts(r));assert.equal(v.exit,4);assert(!existsSync(r.o));});
 await check("equal-settings",async()=>{const r=roots(),m=make(r);const v=await m.run();assert.equal(v.exit,0);assert.deepEqual(m.argvs[0].slice(4),m.argvs[1].slice(4));});
 for(const [id,phase] of [["before-failure","scan-before"],["after-failure","scan-after"],["compare-failure","compare"],["viewer-failure","build"]] as const){
  await check(id,async()=>{const r=roots(),m=make(r),execute=m.deps.execute!;m.deps.execute=async(p,a,s)=>p===phase?{code:1,stdout:Buffer.from("PRIVATE_CHILD_CANARY")}:execute(p,a,s);const result=await m.run();assert.equal(result.exit,5);assert(!existsSync(r.o));assert(!JSON.stringify(result).includes("CANARY"));});
 }
 await check("malformed-receipt",async()=>{const r=roots(),m=make(r,{execute:async()=>({code:0,stdout:Buffer.from("not json")})});assert.equal((await m.run()).exit,5);assert(!existsSync(r.o));});
 await check("inconsistent-receipt",async()=>{const r=roots(),m=make(r,{execute:async()=>({code:0,stdout:scan(2,true)})});assert.equal((await m.run()).exit,5);assert(!existsSync(r.o));});
 await check("contract-failure",async()=>{const r=roots(),m=make(r,{validate:async()=>{throw Error("PRIVATE_TEST");}});assert.equal((await m.run()).exit,5);assert(!existsSync(r.o));});
 await check("oversize-diagnostics",async()=>{await assert.rejects(()=>boundedChild([process.execPath,"-e","process.stderr.write('Q'.repeat(70000))"],undefined,1024,3000));});
 await check("cancel-before",async()=>{const r=roots(),m=make(r),a=new AbortController();a.abort();const v=await m.run(a.signal);assert.equal(v.exit,130);assert.deepEqual(m.calls,[]);assert(!existsSync(r.o));});
 for(const [id,phase] of [["cancel-after","scan-after"],["cancel-compare","compare"]] as const){
  await check(id,async()=>{const controller=new AbortController(),r=roots(),m=make(r),execute=m.deps.execute!;m.deps.execute=async(p,a,s)=>{const v=await execute(p,a,s);if(p===phase)controller.abort();return v;};assert.equal((await m.run(controller.signal)).exit,130);assert(!existsSync(r.o));assert(!readdirSync(r.p).some(n=>n.startsWith(".qs-review-pair-")));});
 }
 await check("retry-safe",async()=>{const r=roots(),bad=make(r,{execute:async()=>({code:1,stdout:Buffer.alloc(0)})});assert.equal((await bad.run()).exit,5);assert.equal((await make(r).run()).exit,0);});
 await check("privacy-child-error",async()=>{const r=roots(),m=make(r,{execute:async()=>{throw Error("PRIVATE_CHILD_CANARY");}});const v=await m.run();assert(!formatPairResult(v,true).includes("CANARY"));assert(!formatPairResult(v,false).includes("CANARY"));});
 await check("privacy-fixed-html",()=>{assert(!readFileSync(join(folder,"review.html"),"utf8").includes("PRIVATE_CANARY"));});

 const command=(argv:string[])=>spawnSync(process.execPath,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs","scripts/review-pair.ts",...argv],{stdio:"pipe",timeout:30000});
 await check("help",()=>{const v=command(["--help"]);assert.equal(v.status,0);assert.match(v.stdout.toString(),/Usage/);assert.equal(v.stderr.length,0);});
 await check("json-invalid",()=>{const v=command(["PRIVATE_ARG_CANARY","--json"]);assert.equal(v.status,3);assert.equal(JSON.parse(v.stdout.toString()).status,"invalid-input");assert(!v.stdout.includes("CANARY"));assert.equal(v.stderr.length,0);});
 await check("text-invalid",()=>{const v=command(["PRIVATE_ARG_CANARY"]);assert.equal(v.status,3);assert.match(v.stdout.toString(),/invalid-input/);assert(!v.stdout.includes("CANARY"));assert.equal(v.stderr.length,0);});
 await check("partial",async()=>{const r=roots(),m=make(r,{},ex("coverage-loss"));const v=await m.run();assert.equal(v.exit,2);assert.equal(v.status,"partial");assert(existsSync(join(r.o,"manifest.json")));});
 await check("no-change",async()=>{const r=roots(),m=make(r,{},ex("no-change"));const v=await m.run();assert.equal(v.exit,0);assert.equal(v.comparison?.changedFamilies,0);});
 await check("interrupted",async()=>{const r=roots(),m=make(r),ctrl=new AbortController();ctrl.abort();const v=await m.run(ctrl.signal);assert.equal(v.exit,130);assert.equal(v.status,"interrupted");});
 await check("privacy-filename",async()=>{const r=roots(),m=make(r);const v=await m.run();assert.equal(v.exit,0);for(const n of PAIR_ARTIFACTS){const data=readFileSync(join(r.o,n));assert(!data.includes(r.a));assert(!data.includes(r.b));}assert(!formatPairResult(v,true).includes(r.a));});
 await check("privacy-source",async()=>{const r=roots();writeFileSync(join(r.a,"dummy.py"),"# PRIVATE_CONTENT_CANARY");const v=await make(r).run();assert.equal(v.exit,0);for(const n of PAIR_ARTIFACTS)assert(!readFileSync(join(r.o,n)).includes("PRIVATE_CONTENT_CANARY"));});
 await check("publish-viewer-identity",async()=>{const r=roots(),m=make(r);assert.equal((await m.run()).exit,0);assert(readFileSync(join(r.o,"review.html")).equals(readFileSync(join(folder,"review.html"))));});

}finally{rmSync(tmp,{recursive:true,force:true});}
for(const r of plan.cases)if(!seen.has(r.id))skip(r.id,"requires an additional integration lane or installed browser/toolchain");
console.log(JSON.stringify({planSha256:createHash("sha256").update(planBytes).digest("hex"),runtime:process.version,results,counts:Object.fromEntries(["pass","fail","skip"].map(s=>[s,results.filter(r=>r.status===s).length]))},null,2));
if(results.some(r=>r.status==="fail"))process.exitCode=1;

}
void main().catch(error=>{console.error(error);process.exitCode=1;});
