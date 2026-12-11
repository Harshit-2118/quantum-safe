import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {canonical,sha256,configuration,type Freeze} from "../src/lib/frozen-evaluation";
export const readJson=(file:string)=>JSON.parse(readFileSync(file,"utf8").replace(/^\uFEFF/,""));
const git=(...args:string[])=>execFileSync("git",["-c","safe.directory="+process.cwd(),...args],{maxBuffer:32*1024*1024});
const text=(file:string)=>readFileSync(file,"utf8").replace(/\r\n/g,"\n");
export function buildFreeze(commit:string):Freeze {
  assert(/^[a-f0-9]{40}$/.test(commit));
  const paths=git("ls-tree","-r","--name-only",commit).toString("utf8").trim().split("\n").filter(p=>p.startsWith("src/lib/")||p.startsWith("schemas/")||["scripts/cli.ts","package.json","package-lock.json"].includes(p));
  assert(paths.includes("package-lock.json")&&paths.includes("scripts/cli.ts"));
  const files=paths.sort().map(path=>({path,sha256:sha256(git("show",commit+":"+path))}));
  const reservation=readJson("tests/holdout/manifest.json");
  assert.equal(reservation.status,"reserved-unopened");
  assert(reservation.repositories.every((r:any)=>r.sourceFetched===false&&r.sourceInspected===false&&r.scanned===false&&r.labels===null&&r.results===null));
  const body={schemaVersion:1 as const,detectorCommit:commit,configuration,configurationSha256:sha256(canonical(configuration)),files,
    protocolSha256:sha256(text("docs/EVALUATION_PROTOCOL.md")),reporterSha256:sha256(canonical(Object.fromEntries(["src/lib/frozen-evaluation.ts","scripts/evaluation-freeze.ts","scripts/evaluation-report.ts"].map(p=>[p,text(p)])))),
    holdoutSha256:sha256(canonical(reservation)),independentReview:"pending" as const,holdoutStatus:"reserved-unopened" as const};
  return {...body,freezeId:"qsf1-"+sha256(canonical(body))};
}
export function checkFreeze(file="evaluation/freeze.json") {
  const freeze:Freeze=readJson(file);assert.deepEqual(freeze,buildFreeze(freeze.detectorCommit),"Freeze inputs changed; do not silently reuse the experiment identity");return freeze;
}
if(process.argv[1]?.replace(/\\/g,"/").endsWith("/evaluation-freeze.ts")){
  if(process.argv.includes("--check")){const f=checkFreeze();console.log("Freeze verified: "+f.freezeId+"; holdout remains unopened.");}
  else if(process.argv.includes("--create")){
    const index=process.argv.indexOf("--commit"),commit=process.argv[index+1];assert(index>=0&&commit);
    mkdirSync("evaluation",{recursive:true});writeFileSync("evaluation/freeze.json",JSON.stringify(buildFreeze(commit),null,2)+"\n");console.log("Created freeze for "+commit);
  }else throw new Error("Use --check, or --create --commit <full existing detector commit> for a new experiment.");
}
