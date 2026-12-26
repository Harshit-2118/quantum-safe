/** Installed CLI subprocess integration with inert source text only. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,symlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
import {parsePqAnyInventory,type PqProjectInventory} from "../src/lib/pq-project-report";
const cli=fileURLToPath(new URL("./pq-inventory.ts",import.meta.url));
const loader=pathToFileURL(fileURLToPath(new URL("./review-desk-register.mjs",import.meta.url))).href;
const temp=mkdtempSync(join(tmpdir(),"qs-project-cli-")),root=join(temp,"PRIVATE_CANARY_26 workspace Ω");
const py=process.argv[2],canary="PRIVATE_CANARY_26";
const pass:string[]=[],skip:string[]=[];
const config={version:1,pythonRoots:["app/src"],node:{roots:["."],aliases:{},packages:{}}};
function check(id:string,fn:()=>void){fn();pass.push(id);}
function run(args:string[]){
 const p=spawnSync(process.execPath,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",loader,cli,...args],{cwd:temp,encoding:"utf8",timeout:30000,maxBuffer:4*1024*1024});
 assert(!p.error);assert(!p.stderr.includes(canary));return p;
}
function saveConfig(value:unknown=config){writeFileSync(join(root,"roots.json"),JSON.stringify(value));}
function scan(args:string[]=[],project=true){
 const p=run(["scan",root,"--format","json",...(project?["--project-config","roots.json"]:[]),...args]);
 assert(!p.stdout.includes(canary));const r=parsePqAnyInventory(new TextEncoder().encode(p.stdout));return {p,r};
}
function explicit(args:string[]=[]){const {p,r}=scan(args);assert.equal(r.kind,"quantumsafe-pq-project-inventory");return {p,r:r as PqProjectInventory};}
try{
 mkdirSync(join(root,"app","src","pkg"),{recursive:true});
 writeFileSync(join(root,"app","src","pkg","__init__.py"),"");
 writeFileSync(join(root,"app","src","pkg","helper.py"),"from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\ndef make():\n    return MLKEM768PrivateKey.generate()\n");
 writeFileSync(join(root,"app","main.py"),"from pkg.helper import make\nmake()\n");
 saveConfig();
 check("dry-plan-explicit",()=>{
  const p=run(["plan-project",root,"--project-config","roots.json","--format","json"]);assert.equal(p.status,0);const r=JSON.parse(p.stdout);
  assert.equal(r.sourceAnalysis,"not-run");assert.equal(r.selected.pythonRoots,1);assert(!p.stdout.includes(canary));
 });
 check("missing-parser-visible",()=>{
  const {p,r}=explicit();assert.equal(p.status,2);assert.equal(r.inventory.receipts[0].observed,null);assert.equal(r.configToken,null);assert.equal(r.project.sourceUnits,3);
 });
 check("ambient-config-never-read",()=>{
  writeFileSync(join(root,"roots.json"),"{"+canary);const {r,p}=scan([],false);assert.equal(p.status,2);assert.equal(r.kind,"quantumsafe-pq-inventory");
  saveConfig();
 });
 check("malformed-config-and-path",()=>{
  writeFileSync(join(root,"roots.json"),'{"version":1,"version":1}');assert.equal(run(["scan",root,"--project-config","roots.json","--format","json"]).status,1);saveConfig();
  for(const name of ["../roots.json",join(root,"roots.json"),"missing.json","-"]){const p=run(["scan",root,"--project-config",name,"--format","json"]);assert.equal(p.status,1);assert.equal(p.stdout,"");}
  assert.equal(run(["scan",root,"--project-config","roots.json","--exclude","roots.json"]).status,1);
 });
 check("missing-physical-root",()=>{
  saveConfig({...config,pythonRoots:["absent"]});
  const {r,p}=explicit();assert.equal(p.status,2);assert.equal(r.coverage.python.missingPhysicalRoots,1);assert(r.project.incomplete);
  saveConfig();
 });
 check("safe-output-and-restricted-worksheet",()=>{
  const path=join(temp,"new Ω.json"),{p,r}=explicit(["--local","--output",path]);assert.equal(p.status,2);assert.equal(r.inventory.disclosure,"local");
  assert.deepEqual(parsePqAnyInventory(readFileSync(path)),r);
  const collision=run(["scan",root,"--project-config","roots.json","--format","json","--output",path]);assert.equal(collision.status,1);assert.equal(readFileSync(path,"utf8"),p.stdout);
  const w=run(["worksheet",path,"--format","json"]);assert.equal(w.status,2);assert(!w.stdout.includes(r.configToken!));assert(!w.stdout.includes(canary));
  const e=run(["explain-resolution",path,"--format","json"]);assert.equal(e.status,2);assert(!e.stdout.includes(r.configToken!));assert(JSON.parse(e.stdout).next.some((x:{reason:string})=>x.reason==="parser-unavailable"));
 });
 check("symlink-config-and-root-rejected",()=>{
  const win=process.platform==="win32";
  const s=join(root,win?"linked-config":"linked.json");
  if(win){
   mkdirSync(join(root,"configs"));writeFileSync(join(root,"configs","roots.json"),JSON.stringify(config));
   symlinkSync(join(root,"configs"),s,"junction");
  }else symlinkSync(join(root,"roots.json"),s);
  assert.equal(run(["scan",root,"--project-config",win?"linked-config/roots.json":"linked.json"]).status,1);rmSync(s);
  const l=join(root,"linked-dir");symlinkSync(join(root,"app","src"),l,win?"junction":"dir");
  saveConfig({...config,pythonRoots:["linked-dir"]});assert.equal(run(["scan",root,"--project-config","roots.json"]).status,1);rmSync(l);saveConfig();
 });
 if(py){
  check("native-python-root-recovery",()=>{
   const before=scan(["--python-syntax",py],false),after=explicit(["--python-syntax",py,"--local"]);
   assert.equal(before.p.status,2);assert.equal(before.r.kind,"quantumsafe-pq-inventory");
   if(before.r.kind==="quantumsafe-pq-inventory")assert.equal(before.r.totals.resolved,0);
   assert.equal(after.p.status,0);assert.equal(after.r.inventory.totals.resolved,1);
  });
  check("native-root-collision-abstains",()=>{
   mkdirSync(join(root,"other","src","pkg"),{recursive:true});
   writeFileSync(join(root,"other","src","pkg","__init__.py"),"");writeFileSync(join(root,"other","src","pkg","helper.py"),"def make():\n    return unrelated()\n");
   saveConfig({...config,pythonRoots:["app/src","other/src"]});
   const {p,r}=explicit(["--python-syntax",py]);assert.equal(p.status,2);assert.equal(r.inventory.totals.resolved,0);
   rmSync(join(root,"other"),{recursive:true});saveConfig();
  });
  check("explicit-exclusion-withholds-resolved",()=>{
   writeFileSync(join(root,"app","extra.py"),"# intentionally excluded\n");
   const {p,r}=explicit(["--python-syntax",py,"--exclude","extra.py"]);assert.equal(p.status,2);
   assert.equal(r.inventory.totals.resolved,0);assert.equal(r.coverage.python.withheldResolved,1);assert(r.coverage.python.graphIncomplete);
   rmSync(join(root,"app","extra.py"));
  });
  check("case-prefix-collision-withholds",()=>{
   // Distinct NTFS names with identical Unicode lowercase prefixes.
   const [upper,lower]=process.platform==="win32"?["\u0130Dir","i\u0307dir"]:["CaseDir","casedir"];
   assert.equal(upper.toLowerCase(),lower.toLowerCase());
   mkdirSync(join(root,upper));mkdirSync(join(root,lower));
   writeFileSync(join(root,upper,"a.py"),"# source A\n");writeFileSync(join(root,lower,"b.py"),"# source B\n");
   const {p,r}=explicit(["--python-syntax",py]);assert.equal(p.status,2);assert(r.coverage.python.graphIncomplete);assert.equal(r.inventory.totals.resolved,0);
   assert.equal(r.coverage.python.withheldResolved,1);assert.equal(r.inventory.receipts[0].discovered,5);assert.equal(r.inventory.receipts[0].admitted,3);
   rmSync(join(root,upper),{recursive:true});rmSync(join(root,lower),{recursive:true});
  });
  check("same-and-changed-root-compare",()=>{
   const a=join(temp,"a.json"),b=join(temp,"b.json"),c=join(temp,"c.json");
   const x=explicit(["--python-syntax",py,"--local","--output",a]);assert.equal(x.p.status,0);
   explicit(["--python-syntax",py,"--local","--output",b]);
   const same=run(["compare",a,b,"--format","json"]);assert.equal(same.status,0);assert.equal(JSON.parse(same.stdout).comparable,true);
   saveConfig({...config,pythonRoots:["."]});explicit(["--python-syntax",py,"--local","--output",c]);saveConfig();
   const diff=run(["compare",a,c,"--format","json"]);assert.equal(JSON.parse(diff.stdout).configComparison,"different");
   assert.equal(JSON.parse(diff.stdout).comparable,false);assert(!diff.stdout.includes(x.r.configToken!));
  });
 }else skip.push("native-python-root-recovery","native-root-collision-abstains","explicit-exclusion-withholds-resolved","case-prefix-collision-withholds","same-and-changed-root-compare");
 check("mixed-parser-isolation",()=>{
  writeFileSync(join(root,"app","demo.js"),"// PQC only; same provider name as Python\n");
  const {p,r}=explicit(py?["--python-syntax",py]:[]);assert.equal(r.inventory.receipts[1].admitted,1);
  if(r.inventory.receipts[1].status==="unavailable"){assert.equal(p.status,2);if(py)assert.equal(r.inventory.totals.resolved,1);}
  rmSync(join(root,"app","demo.js"));
 });
 console.log(JSON.stringify({passed:pass.length,pass,skip}));
 if(skip.length)process.exitCode=2;
}finally{rmSync(temp,{recursive:true,force:true});}
