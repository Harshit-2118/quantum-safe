/** Offline prerequisite check. No scan evidence, no installs, no source traversal. */
import {lstatSync,realpathSync,mkdtempSync,rmSync,writeFileSync,linkSync,existsSync} from "node:fs";
import {isAbsolute,join,resolve,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {parseArgs} from "node:util";
import {boundedChild} from "./review-pair";
const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
type State="available"|"unavailable"|"disabled";
type Check={id:string;mandatory:boolean;state:State;next:string};
export async function doctor(python:string,parent:string,browserOff=false){
 const checks:Check[]=[];
 function put(id:string,mandatory:boolean,state:State,next:string){checks.push({id,mandatory,state,next:state==="available"?"none":next});}
 const [major,minor]=process.versions.node.split(".").map(Number);
 put("node-runtime",true,major>22||major===22&&minor>=15?"available":"unavailable","Use an existing supported Node 22.15+ runtime.");
 try{
  if(!isAbsolute(python)||!lstatSync(realpathSync(python)).isFile())throw Error("python");
  const res=await boundedChild([realpathSync(python),"-I","-S","-B","-c","import sys; print('.'.join(map(str, sys.version_info[:3])))"],undefined,256,10000);
  const version=res.stdout.toString("utf8").trim();
  put("python-runtime",true,res.code===0&&/^3\.\d+\.\d+$/.test(version)&&Number(version.split(".")[1])>=11?"available":"unavailable","Select an explicit trusted Python 3.11+ executable.");
 }catch{put("python-runtime",true,"unavailable","Select an explicit trusted Python 3.11+ executable.");}
 for(const entry of ["typescript","tsx","ajv"]){
  try{
   if(!existsSync(join(root,"node_modules",entry,"package.json")))throw Error("missing");
   const result=await boundedChild([process.execPath,"--disable-warning=ExperimentalWarning","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--input-type=module","-e","await import("+JSON.stringify(entry)+")"],undefined,65536,15000);
   if(result.code!==0)throw Error("import");
   put(entry,true,"available","none");
  }catch{put(entry,true,"unavailable","Use the reviewed checkout with the existing installed dependency.");}
 }
 let scratch:string|undefined;let outputReady=false;
 try{
  const s=lstatSync(parent);if(!s.isDirectory()||s.isSymbolicLink())throw Error("parent");
  scratch=mkdtempSync(join(realpathSync(parent),".qs-doctor-"));
  writeFileSync(join(scratch,"probe"),"probe",{flag:"wx",mode:0o600});linkSync(join(scratch,"probe"),join(scratch,"link"));outputReady=true;
  const result=await boundedChild([process.execPath,"--disable-warning=ExperimentalWarning","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON",join(root,"scripts/build-review-desk.mjs"),join(scratch,"review.html")],undefined,65536,30000);
  put("output-parent",true,"available","none");
  put("viewer-builder",true,result.code===0?"available":"unavailable","Use the trusted standalone builder in a supported Node runtime.");
 }catch{
  put("output-parent",true,outputReady?"available":"unavailable","Choose an existing writable directory with hard-link support.");
  put("viewer-builder",true,"unavailable","Check the output parent, Node runtime and trusted standalone builder.");
 }finally{if(scratch)rmSync(scratch,{recursive:true,force:true});}
 if(browserOff)put("browser-test",false,"disabled","Optional browser checks explicitly disabled.");
 else try{
  const js="import {createRequire} from 'node:module';import {existsSync} from 'node:fs';const req=createRequire(import.meta.url); const p=req('playwright');process.exit(existsSync(p.chromium.executablePath())?0:2);";
  const res=await boundedChild([process.execPath,"--input-type=module","-e",js],undefined,256,10000);
  put("browser-test",false,res.code===0?"available":"unavailable","Use existing local Playwright and Chromium for optional isolated checks.");
 }catch{put("browser-test",false,"unavailable","Use existing local Playwright and Chromium for optional isolated checks.");}
 return {format:"quantumsafe-doctor",version:1,scanEvidence:false,status:checks.some(c=>c.mandatory&&c.state!=="available")?"prerequisites-unavailable":"ready",checks};
}
async function main(argv:string[]){
 if(argv.length===1&&argv[0]==="--help"){console.log("Usage: explain-doctor --python ABSOLUTE_EXECUTABLE --out-parent DIR [--json] [--browser-off]");return 0;}
 try{
  const {values,tokens}=parseArgs({args:argv,tokens:true,options:{python:{type:"string"},"out-parent":{type:"string"},json:{type:"boolean"},"browser-off":{type:"boolean"}}});
  const flags=tokens.filter(t=>t.kind==="option").map(t=>t.name);
  if(new Set(flags).size!==flags.length||!values.python||!isAbsolute(values.python)||!values["out-parent"])throw Error("arg");
  const d=await doctor(values.python,values["out-parent"],values["browser-off"]);
  if(values.json)console.log(JSON.stringify(d));
  else {console.log("Doctor: "+d.status+" (not scan evidence)");for(const c of d.checks)console.log(c.id+" "+c.state+" "+c.next);}
  return d.status==="ready"?0:4;
 }catch{console.log(JSON.stringify({format:"quantumsafe-doctor",version:1,scanEvidence:false,status:"invalid-arguments"}));return 3;}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))void main(process.argv.slice(2)).then(x=>process.exitCode=x);
