/** Isolated synthetic roots; never scans input contents. */
import assert from "node:assert/strict";
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { tmpdir } from "node:os";
import { PAIR_ARTIFACTS, PairFsError, preparePair, type PairFsCode, type PairWorkspace } from "./review-pair-fs";
const cases:{id:string,status:string,reason?:string}[]=[];
const root=mkdtempSync(join(tmpdir(),"qs-pair-fs-Ω "));
function check(id:string,fn:()=>void){try{fn();cases.push({id,status:"pass"});}catch{cases.push({id,status:"fail"});}}
function fails(code:PairFsCode,f:()=>unknown){assert.throws(f,(e:unknown)=>e instanceof PairFsError&&e.code===code);}
function tree(name:string){const p=join(root,name);mkdirSync(p);return p;}
const before=tree("before private Ω"),after=tree("after private Ω"),outside=tree("destinations");
const out=(n:string)=>join(outside,n);
function artifacts(w:PairWorkspace){for(const name of PAIR_ARTIFACTS)writeFileSync(join(w.artifactDir,name),"synthetic "+name,{mode:0o600});}
try{
 check("space-unicode-trailing-separators",()=>{const w=preparePair(before+"/",after,out("one"));try{assert.equal(w.before,before);assert.equal(w.after,after);assert.ok(w.stage.startsWith(outside));artifacts(w);writeFileSync(join(w.privateDir,"raw.json"),"private");w.publish();assert(!existsSync(w.privateDir));assert.deepEqual(readdirSync(w.out).sort(),[...PAIR_ARTIFACTS].sort());}finally{w.cleanup();}assert(!existsSync(w.stage));assert.equal(readFileSync(join(w.out,"manifest.json"),"utf8"),"synthetic manifest.json");});
 check("dot-relative",()=>{const w=preparePair(relative(process.cwd(),before).startsWith("..")?before+"/.":relative(process.cwd(),before),after,out("dot"));w.cleanup();});
 check("identical",()=>fails("invalid-path",()=>preparePair(before,before,out("same"))));
 check("overlapping",()=>{const nested=join(before,"nested");mkdirSync(nested);fails("invalid-path",()=>preparePair(before,nested,out("overlap")));});
 check("out-in-input",()=>fails("invalid-path",()=>preparePair(before,after,join(before,"result"))));
 check("out-ancestor",()=>fails("invalid-path",()=>preparePair(before,after,root)));
 check("out-existing-directory",()=>fails("output-exists",()=>preparePair(before,after,out("one"))));
 check("out-existing-file",()=>{const file=out("sentinel");writeFileSync(file,"untouched");fails("output-exists",()=>preparePair(before,after,file));assert.equal(readFileSync(file,"utf8"),"untouched");});
 check("missing-input",()=>fails("invalid-path",()=>preparePair(join(root,"missing"),after,out("missing"))));
 check("file-input",()=>fails("invalid-path",()=>preparePair(out("sentinel"),after,out("file"))));
 check("missing-destination-parent",()=>fails("invalid-path",()=>preparePair(before,after,join(root,"missing","out"))));
 check("ambiguous-dot-parent",()=>fails("invalid-path",()=>preparePair(before+"/../"+after,after,out("ambiguous"))));
 check("root-input",()=>fails("invalid-path",()=>preparePair(process.platform==="win32"?before.slice(0,3):"/",after,out("root"))));
 if(process.platform!=="win32"){
  check("windows-drive-syntax-on-posix",()=>fails("invalid-path",()=>preparePair("C:\\snapshot",after,out("windows"))));
  check("private-permissions",()=>{const w=preparePair(before,after,out("permissions"));try{for(const dir of [w.stage,w.privateDir,w.artifactDir])assert.equal(lstatSync(dir).mode&0o777,0o700);artifacts(w);w.publish();assert.equal(lstatSync(w.out).mode&0o777,0o700);for(const name of PAIR_ARTIFACTS)assert.equal(lstatSync(join(w.out,name)).mode&0o777,0o600);}finally{w.cleanup();}});
 }
 const alias=join(root,"rootalias");let linkAvailable=true;
 try{symlinkSync(before,alias,process.platform==="win32"?"junction":"dir");}catch{linkAvailable=false;}
 if(linkAvailable){
  check("resolved-link-root",()=>fails("invalid-path",()=>preparePair(alias,after,out("alias"))));
  check("resolved-link-parent",()=>fails("invalid-path",()=>preparePair(before,after,join(alias,"new"))));
  check("existing-out-link",()=>{const target=out("existing-link");symlinkSync(after,target,process.platform==="win32"?"junction":"dir");fails("output-exists",()=>preparePair(before,after,target));});
  check("artifact-link-rejected",()=>{const w=preparePair(before,after,out("linkartifact"));try{artifacts(w);rmSync(join(w.artifactDir,"README.md"));symlinkSync(out("sentinel"),join(w.artifactDir,"README.md"),"file");fails("publication-failed",()=>w.publish());assert(!existsSync(w.out));assert.equal(readFileSync(out("sentinel"),"utf8"),"untouched");}finally{w.cleanup();}});
 }else cases.push({id:"link-controls",status:"skip",reason:"platform denied local link creation"});
 check("incomplete-artifacts",()=>{const w=preparePair(before,after,out("partial"));try{writeFileSync(join(w.artifactDir,"comparison.json"),"incomplete");fails("publication-failed",()=>w.publish());assert(!existsSync(w.out));}finally{w.cleanup();}});
 check("extra-artifacts",()=>{const w=preparePair(before,after,out("extra"));try{artifacts(w);writeFileSync(join(w.artifactDir,"private-canary.json"),"synthetic");fails("publication-failed",()=>w.publish());assert(!existsSync(w.out));}finally{w.cleanup();}});
 check("simulated-artifact-read-failure",()=>{const w=preparePair(before,after,out("lost"));try{artifacts(w);renameSync(w.artifactDir,join(w.stage,"removed"));fails("publication-failed",()=>w.publish());assert(!existsSync(w.out));}finally{w.cleanup();}});
 check("interleaved-attempts-same-target",()=>{const a=preparePair(before,after,out("race")),b=preparePair(before,after,out("race"));try{artifacts(a);artifacts(b);a.publish();fails("output-exists",()=>b.publish());b.cleanup();assert.equal(readFileSync(join(a.out,"manifest.json"),"utf8"),"synthetic manifest.json");}finally{a.cleanup();b.cleanup();}});
 check("output-created-before-publish",()=>{const w=preparePair(before,after,out("interloper"));try{artifacts(w);mkdirSync(w.out);writeFileSync(join(w.out,"untouched"),"keep");fails("output-exists",()=>w.publish());assert.equal(readFileSync(join(w.out,"untouched"),"utf8"),"keep");}finally{w.cleanup();}});
 check("simulated-disk-failure-mid-publication",()=>{let links=0;const w=preparePair(before,after,out("disk-failed"),{linkFile:(source,target)=>{if(++links===2)throw new Error("synthetic EIO private canary");linkSync(source,target);}});try{artifacts(w);fails("publication-failed",()=>w.publish());assert.equal(links,2);assert(!existsSync(w.out));}finally{w.cleanup();}});
 check("rollback-leaves-foreign-file",()=>{let links=0;const dest=out("disk-foreign");const w=preparePair(before,after,dest,{linkFile:(source,target)=>{if(++links===2){writeFileSync(join(dest,"foreign"),"keep");throw new Error("synthetic EIO");}linkSync(source,target);}});try{artifacts(w);fails("publication-failed",()=>w.publish());assert.deepEqual(readdirSync(dest),["foreign"]);assert.equal(readFileSync(join(dest,"foreign"),"utf8"),"keep");}finally{w.cleanup();}});
 check("cleanup-private-raw-inventory",()=>{const w=preparePair(before,after,out("cleanup"));writeFileSync(join(w.privateDir,"raw-private.json"),"synthetic");w.cleanup();w.cleanup();assert(!existsSync(w.stage));assert(!existsSync(w.out));});
 check("private-root-identity-changed",()=>{const w=preparePair(before,after,out("private-replaced"));try{artifacts(w);renameSync(w.privateDir,join(w.stage,"moved-private"));mkdirSync(w.privateDir);writeFileSync(join(w.privateDir,"foreign"),"keep until explicit stage cleanup");fails("publication-failed",()=>w.publish());assert(!existsSync(w.out));assert.equal(readFileSync(join(w.privateDir,"foreign"),"utf8"),"keep until explicit stage cleanup");}finally{w.cleanup();}});
 check("stage-root-identity-changed",()=>{const w=preparePair(before,after,out("stage-replaced"));const moved=join(outside,"moved-stage");renameSync(w.stage,moved);mkdirSync(w.stage);writeFileSync(join(w.stage,"foreign"),"do not delete");fails("workspace-failed",()=>w.cleanup());assert.equal(readFileSync(join(w.stage,"foreign"),"utf8"),"do not delete");rmSync(w.stage,{recursive:true});rmSync(moved,{recursive:true});});
 check("repeat-publish-never-overwrites",()=>{const w=preparePair(before,after,out("repeat"));try{artifacts(w);w.publish();fails("publication-failed",()=>w.publish());assert.equal(readFileSync(join(w.out,"comparison.json"),"utf8"),"synthetic comparison.json");}finally{w.cleanup();}});
 check("failed-attempt-does-not-delete-other-stage",()=>{const a=preparePair(before,after,out("abandon")),b=preparePair(before,after,out("retry"));try{writeFileSync(join(b.privateDir,"canary"),"owned by b");a.cleanup();assert.equal(readFileSync(join(b.privateDir,"canary"),"utf8"),"owned by b");}finally{b.cleanup();}});
 check("no-stage-residue",()=>assert(!readdirSync(outside).some(x=>x.startsWith(".qs-review-pair-"))));
}finally{rmSync(root,{recursive:true,force:true});}
console.log(JSON.stringify({runtime:process.version,platform:process.platform,cases}));
if(cases.some(c=>c.status==="fail"))process.exitCode=1;
