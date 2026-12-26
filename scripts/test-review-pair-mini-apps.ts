/** Actual workflow integration over 18 explicitly allowlisted inert mini-app pairs.
 * Optional alternate-loader is a local reviewer-provided validation adapter, never installed stack evidence.
 */
import assert from "node:assert/strict";
import {readFileSync,writeFileSync,mkdirSync,mkdtempSync,rmSync,existsSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,dirname,resolve,isAbsolute} from "node:path";
import {createHash} from "node:crypto";
import {fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
import {parsePairArgs,runPair,boundedChild,type PairDependencies} from "./review-pair";
import {validateComparison,verifyArtifacts} from "./review-pair-contract";
import type {PolicyDiff} from "../src/lib/policy-diff-types";
import {parseReviewDesk} from "../src/lib/review-desk";
import {explainDesk,readExplanation} from "../src/lib/explanation";
import {performance} from "node:perf_hooks";
const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
const python=process.argv[2],adapter=process.argv[3];
if(!python||!isAbsolute(python)||(adapter!==undefined&&!isAbsolute(adapter))||process.argv.length>4)throw Error("Usage: test-review-pair-mini-apps.ts ABSOLUTE_PYTHON [ABSOLUTE_ALTERNATE_LOADER]");
type App={id:string;before:Record<string,string>;after:Record<string,string>};
const fixtures=[["implementation-mini-apps.json","1e678040b8cd3367f54e990fba7e723a8e7202044708f042935b6da5c0b26f83"],["policy-diff-mini-apps.json","26186cfe6f625624de042338231d406593028f0cb4535272ec59631f041a0277"]];
const apps:App[]=fixtures.flatMap(([name,sha])=>{const bytes=readFileSync(join(root,"scripts","fixtures",name));assert.equal(createHash("sha256").update(bytes).digest("hex"),sha);return JSON.parse(bytes.toString()).projects as App[];});
assert.equal(apps.length,18);
const native=adapter===undefined,cap=native?["tsx","typescript","ajv"].every(n=>existsSync(join(root,"node_modules",n,"package.json"))):true;
const results:{project:string;status:string;reason?:string;reports?:unknown[]}[]=[];
const started=performance.now();
const tmp=mkdtempSync(join(tmpdir(),"review pair integration Ω "));
function stage(path:string,sources:Record<string,string>){
 mkdirSync(path);
 for(const [name,code] of Object.entries(sources)){
  assert(/^[A-Za-z0-9_./-]{1,120}$/.test(name)&&!name.startsWith("/")&&!name.split("/").some(x=>["..",".git","node_modules","evaluation","holdout",""].includes(x)));
  const out=join(path,name);mkdirSync(dirname(out),{recursive:true});writeFileSync(out,code,{flag:"wx"});
 }
}
const report=(file:string):PolicyDiff=>JSON.parse(readFileSync(join(file,"comparison.json"),"utf8")) as PolicyDiff;
const overrides:Partial<PairDependencies>= native?{}:{
 available:async()=>({nodeVersion:process.versions.node,pythonVersion:spawnSync(python,["-I","-S","-B","-c","import sys; print('.'.join(map(str,sys.version_info[:3])))"],{encoding:"utf8",timeout:10000}).stdout.trim()}),
 execute:async(phase,argv)=>{
  const command=phase==="build"?argv:[process.execPath,"--disable-warning=ExperimentalWarning","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON",resolve(adapter!),"py-cli-draft7",...argv.slice(2)];
  return boundedChild(command);
 },
 validate:(bytes,mode)=>validateComparison(bytes,mode,"closed-only"),verify:path=>verifyArtifacts(path,"closed-only"),
};
async function runApp(app:App){
  if(!cap||(!native&&[...Object.keys(app.before),...Object.keys(app.after)].some(n=>/\.(?:js|ts)$/.test(n)))){
   results.push({project:app.id,status:"skip",reason:cap?"alternate lane deliberately has no JS/TS scanner":"installed scanner stack unavailable"});return;
  }
  const p=join(tmp,app.id);mkdirSync(p);const a=join(p,"before"),b=join(p,"after");stage(a,app.before);stage(b,app.after);
  const receipts:unknown[]=[];
  try{
   const docs:PolicyDiff[]=[];
   for(const [phase,left,right,detailed] of [["forward",a,b,true],["reverse",b,a,true],["restricted",a,b,false]] as const){
    const output=join(p,phase);
    const opts=parsePairArgs([left,right,"--python",python,"--out",output,...(detailed?["--detailed"]:[])]);
    const v=await runPair(opts,overrides);assert(v.exit===0||v.exit===2,phase+" exit "+v.exit+" "+v.phase);
    const manifest=await verifyArtifacts(output,native?"installed":"closed-only");
    const d=report(output);docs.push(d);
    assert.equal(manifest.disclosure,detailed?"detailed":"restricted");assert.equal(manifest.summary.restricted,!detailed);
    assert(!JSON.stringify(d).includes("review pair integration"));
    const parsed=parseReviewDesk(readFileSync(join(output,"comparison.json")));assert(parsed.ok);
    const projection=explainDesk(parsed.model);assert(readExplanation(projection));
    assert.equal(projection.inventoryBefore,manifest.summary.before);
    assert.equal(projection.inventoryAfter,manifest.summary.after);
    assert.equal(projection.changedFamilies,manifest.summary.changedFamilies);
    assert.equal(projection.limitedFamilies,manifest.summary.limitedFamilies);
    assert.equal(projection.restricted,!detailed);
    if(!detailed)assert.equal(projection.unequalRows+projection.pairedTransitionRows+projection.distributionRows,0);
    receipts.push({phase,exit:v.exit,summary:manifest.summary,projectionVerified:true,projection:{unequalRows:projection.unequalRows,unequalSettings:projection.unequalSettings,pairedTransitionRows:projection.pairedTransitionRows,comparableFamilies:projection.comparableFamilies},bytes:manifest.files.map(f=>({name:f.name,bytes:f.bytes,sha256:f.sha256}))});
   }
   const [f,r,red]=docs;
   assert.equal(f.inventory.before.observations,r.inventory.after.observations);
   assert.equal(f.inventory.after.observations,r.inventory.before.observations);
   assert.equal(f.inventory.mode,"aggregate");assert(f.inventory.reasons.includes("different-project"));
   for(let i=0;i<f.sections.length;i++){
    const a=f.sections[i],b=r.sections[i];assert.equal(a.beforeCoverage,b.afterCoverage);assert.equal(a.afterCoverage,b.beforeCoverage);assert.equal(a.siteChanges.length,0);
    assert.equal(a.rows.length,b.rows.length);for(let j=0;j<a.rows.length;j++){assert.equal(a.rows[j].before,b.rows[j].after);assert.equal(a.rows[j].after,b.rows[j].before);assert.equal(a.rows[j].delta,null);}
   }
   assert(red.sections.every((s:{rows:unknown[];siteChanges:unknown[]})=>!s.rows.length&&!s.siteChanges.length));
   for(const n of ["forward","reverse","restricted"])assert(readFileSync(join(p,n,"review.html")).equals(readFileSync(join(p,"forward","review.html"))));
   results.push({project:app.id,status:"pass",reports:receipts});
  }catch{results.push({project:app.id,status:"fail",reason:"workflow validation or reversal assertion failed",reports:receipts});}
}
// Windows launches multiple scanner and validator children per project.
// Avoid overlapping process trees while keeping all deadlines and assertions.
let next=0;const concurrency=cap&&process.platform!=="win32"?3:1;
try{await Promise.all(Array.from({length:concurrency},async()=>{while(next<apps.length){const app=apps[next++];await runApp(app);}}));}
finally{rmSync(tmp,{recursive:true,force:true});}
results.sort((a,b)=>apps.findIndex(x=>x.id===a.project)-apps.findIndex(x=>x.id===b.project));
console.log(JSON.stringify({fidelity:native?"installed workflow":"alternate scanner CLI with actual CPython and closed-only viewer verification; no native scanner credit",runtime:process.version,concurrency,elapsedMs:performance.now()-started,projectCounts:Object.fromEntries(["pass","fail","skip"].map(s=>[s,results.filter(r=>r.status===s).length])),reports:results.reduce((n,r)=>n+(r.reports?.length??0),0),results}));
process.exitCode=results.some(r=>r.status==="fail")?1:native&&results.some(r=>r.status==="skip")?2:0;
