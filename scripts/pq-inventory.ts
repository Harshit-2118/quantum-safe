/** Explicit, offline, opt-in PQ source inventory. Existing CLI/report contracts stay unchanged. */
import { constants, lstatSync, openSync, fstatSync, readSync, closeSync, realpathSync, opendirSync, writeFileSync, mkdtempSync, linkSync, unlinkSync, rmdirSync } from "node:fs";
import { resolve,relative,dirname,join,isAbsolute,parse,sep } from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { detectPqcSignals } from "../src/lib/quantum-score";
import { safePhysicalTlsPath } from "../src/lib/tls-project-admission";
import { readPqWorkerResult,type PqWorkerResult } from "../src/lib/pq-inventory-types";
import { parsePqJson, makePqInventory, explainPqRow,
  PQ_REPORT_LIMIT, PQ_LANGUAGES, PQ_COVERAGE_REASONS, type PqReceipt, type PqLanguage, type PqInventory } from "../src/lib/pq-inventory-report";
import {safeProjectPath,readPqProjectConfigBytes,projectConfigSummary,type PqProjectConfig} from "../src/lib/pq-project-config";
import {parsePqAnyInventory,makePqProjectInventory,basePqInventory,partialPqAnyInventory,comparePqAnyInventories,
  worksheetPqAnyInventory,explainPqResolution,type PqAnyInventory,type PqProjectCoverage} from "../src/lib/pq-project-report";
const HELP=`Usage: node --import ./scripts/review-desk-register.mjs scripts/pq-inventory.ts <command>
scan <project> [--python-syntax <absolute executable>] [--local] [--project-config <relative-json>] [--exclude <name-or-path>] [--format text|json] [--output <new file>]
plan-project <project> --project-config <relative-json> [--format text|json]
explain-resolution <project-report.json> [zero-based-row] [--format text|json] [--output <new file>]
compare <before.json> <after.json> [--format text|json] [--output <new file>]
worksheet <inventory.json> [--format text|json] [--output <new file>]
explain <local.json> <zero-based-row> [--format text|json] [--output <new file>]
Explicit project configuration is never auto-discovered. Project reports are opt-in.
Default restricted output; text counts are unverified file signals, not operations.
No scanned code is executed; no runtime evidence or score credit collected.
Exit 0 complete, 1 invalid or unusable, 2 valid partial/unavailable.
`;
const EXCLUDED=new Set([".git",".svn",".hg","node_modules",".next",".nuxt","dist","build","coverage",".venv","venv","__pycache__","vendor","target",
  ".idea",".env",".npmrc",".pypirc",".netrc",".aws",".ssh",".pytest_cache",".ruff_cache"]);
const RESERVED=new Set(["evaluation","holdout","holdouts","reserved","reservation","reservations","reservation-metadata","private-review","private-reviews","review-drafts","human-labels","evaluation-freeze",".private"]);
const reservedName=(n:string)=>RESERVED.has(n.toLowerCase())||/^(?:holdout|reserved|reservation|evaluation-freeze|private-review|human-labels)(?:[-_.]|$)/i.test(n);
const reservedPath=(p:string)=>p.split(sep).some(reservedName);
const SCANNER_ROOT=realpathSync(fileURLToPath(new URL("../",import.meta.url)));
const OTHER=/\.(?:java|go|cs|php|rb|rs|c|h|cc|cpp|hpp|kt|kts|swift|scala|sh|ps1|sql|vue|svelte)$/i;
const ROOT_LIMIT=4096,DEPTH=24;
const limits={python:{files:128,fileBytes:512*1024,bytes:1_500_000},"javascript-typescript":{files:64,fileBytes:180_000,bytes:800_000}};
type Source={path:string;source:string;input:number};
type Lane={language:PqLanguage;discovered:number;files:Source[];bytes:number;omitted:boolean;textSignalFiles:number};
const fail=():never=>{throw new Error("invalid or unusable PQ inventory operation");};
const cmp=(a:string,b:string)=>a<b?-1:a>b?1:0;
const hash=(s:string)=>createHash("sha256").update(s).digest("hex");
const same=(a:string,b:string)=>process.platform==="win32"?a.toLowerCase()===b.toLowerCase():a===b;
function within(parent:string,child:string):boolean{
  const r=relative(process.platform==="win32"?parent.toLowerCase():parent,process.platform==="win32"?child.toLowerCase():child);
  return !r||(!isAbsolute(r)&&r!==".."&&!r.startsWith(".."+sep));
}
function checkedPath(arg:string):string{
  if(!arg||arg==="-"||arg.includes("\0")||arg.split(/[\\/]/).includes("..")||
     /^[a-z]+:\/\//i.test(arg)||process.platform!=="win32"&&(/^[a-z]:/i.test(arg)||arg.includes("\\")))return fail();
  if(process.platform==="win32"&&(/^[a-z]:(?![\\/])/i.test(arg)||/^[\\/]{2}/.test(arg)||arg.slice(2).includes(":")||
    arg.split(/[\\/]/).some(p=>p!=="."&&(/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[.]|$)/i.test(p)))))return fail();
  return resolve(arg);
}
function noSymlinkPath(path:string,dir:boolean):string{
  const root=parse(path).root;let cursor=root;
  const parts=path.slice(root.length).split(sep).filter(Boolean);
  for(const [i,p] of parts.entries()){
    cursor=join(cursor,p);const st=lstatSync(cursor);
    if(st.isSymbolicLink()||(i<parts.length-1||dir?!st.isDirectory():!st.isFile()))return fail();
  }
  if(!same(realpathSync(path),path))return fail();
  return path;
}
function sourceRead(file:string,max:number):Buffer{
  const fd=openSync(file,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
  try{
    const st=fstatSync(fd);
    if(!st.isFile()||!Number.isSafeInteger(st.size)||st.size<0||st.size>max)return fail();
    const bytes=Buffer.alloc(st.size+1);let offset=0;
    while(offset<bytes.length){const n=readSync(fd,bytes,offset,bytes.length-offset,offset);if(!n)break;offset+=n;}
    if(offset!==st.size)return fail();
    const after=fstatSync(fd);
    if(after.size!==st.size||after.mtimeMs!==st.mtimeMs||after.ctimeMs!==st.ctimeMs)return fail();
    return bytes.subarray(0,offset);
  }finally{closeSync(fd);}
}
function readInventory(arg:string){
  const candidate=checkedPath(arg);if(reservedPath(candidate))return fail();
  const path=noSymlinkPath(candidate,false);
  return {path,value:parsePqAnyInventory(sourceRead(path,PQ_REPORT_LIMIT))};
}
function safeWrite(arg:string,content:string,forbidden:string[]){
  const p=checkedPath(arg);
  noSymlinkPath(dirname(p),true);
  if(forbidden.some(root=>within(root,p))||reservedPath(p))return fail();
  // Write complete bytes privately, then publish by exclusive hard link.
  // Existing destinations cannot be replaced. The directory stays outside source.
  const parent=dirname(p),initial=lstatSync(parent);
  const stage=mkdtempSync(join(parent,".qs-pq-output-")),initialStage=lstatSync(stage);
  const temp=join(stage,"payload");
  try{
    writeFileSync(temp,content,{flag:"wx",mode:0o600});
    noSymlinkPath(parent,true);noSymlinkPath(stage,true);
    const current=lstatSync(parent),currentStage=lstatSync(stage);
    if(current.ino!==initial.ino||current.dev!==initial.dev||currentStage.ino!==initialStage.ino||currentStage.dev!==initialStage.dev)return fail();
    linkSync(temp,p);
  }finally{
    // Only clean up our own stage while identity remains intact.
    try{
      const currentStage=lstatSync(stage);
      if(!currentStage.isSymbolicLink()&&currentStage.ino===initialStage.ino&&currentStage.dev===initialStage.dev){
        try{unlinkSync(temp);}catch{/* not created */}
        rmdirSync(stage);
      }
    }catch{/* leave uncertain ownership alone */}
  }
}
function language(file:string):PqLanguage|undefined{
  return /\.py$/i.test(file)?"python":/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file)?"javascript-typescript":undefined;
}
function excludedPath(path:string,exclusions:string[]):boolean{
  return path.split("/").some(p=>EXCLUDED.has(p)||reservedName(p)||p.startsWith(".env.")||exclusions.includes(p))||
    exclusions.some(e=>path===e||path.startsWith(e+"/"));
}
type SelectedProject={config:PqProjectConfig;missing:{python:number;node:number}};
function loadProject(root:string,file:string,exclusions:string[]):SelectedProject{
  if(!safeProjectPath(file)||!file.toLowerCase().endsWith(".json")||excludedPath(file,exclusions))return fail();
  const path=join(root,...file.split("/"));
  if(!within(root,path))return fail();
  noSymlinkPath(path,false);
  const config=readPqProjectConfigBytes(sourceRead(path,32*1024));
  const missing={python:0,node:0};
  for(const key of ["python","node"] as const)for(const r of key==="python"?config.pythonRoots:config.node.roots){
    if(r===".")continue;
    if(excludedPath(r,exclusions))return fail();
    const actual=join(root,...r.split("/"));
    if(!within(root,actual))return fail();
    try{noSymlinkPath(actual,true);
      if(relative(realpathSync(root),realpathSync(actual)).split(sep).join("/")!==r)return fail();}
    catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT")missing[key]++;else return fail();}
  }
  return {config,missing};
}
function collect(root:string,exclusions:string[],project=false){
  const lanes=PQ_LANGUAGES.map(language=>({language,discovered:0,files:[],bytes:0,omitted:false,textSignalFiles:0}) as Lane);
  let entries=0,walkLimited=false,unsupportedSourceFiles=0,projectOpaque=false;
  function visit(dir:string,depth:number){
    if(depth>DEPTH){walkLimited=true;return;}
    const list:{name:string;directory:boolean;symlink:boolean}[]=[];
    try{
      noSymlinkPath(dir,true);
      const h=opendirSync(dir);
      try{for(;;){const d=h.readSync();if(!d)break;if(++entries>ROOT_LIMIT){walkLimited=true;return;}list.push({name:d.name,directory:d.isDirectory(),symlink:d.isSymbolicLink()});}}
      finally{h.closeSync();}
    }catch{walkLimited=true;return;}
    for(const entry of list.sort((a,b)=>cmp(a.name,b.name))){
      const n=entry.name;
      if(entries>ROOT_LIMIT){walkLimited=true;return;}
      const file=join(dir,n),r=relative(root,file).split(sep).join("/");
      if(EXCLUDED.has(n)||reservedName(n)||n.startsWith(".env."))continue;
      const l=language(r),lane=lanes.find(lx=>lx.language===l);
      if(exclusions.some(e=>e===n||e===r||r.startsWith(e+"/"))){
        if(project){if(entry.directory||entry.symlink)projectOpaque=true;else if(lane){lane.discovered++;lane.omitted=true;}}
        continue;
      }
      if(project&&!safeProjectPath(r,true)){
        if(entry.directory||entry.symlink)projectOpaque=true;
        else if(lane){lane.discovered++;lane.omitted=true;}
        continue;
      }
      let knownSource=false;
      try{
        const st=lstatSync(file);
        if(st.isSymbolicLink()){walkLimited=true;if(lane){lane.discovered++;lane.omitted=true;}continue;}
        if(st.isDirectory()){visit(file,depth+1);continue;}
        if(!lane){if(st.isFile()&&OTHER.test(r))unsupportedSourceFiles++;continue;}
        lane.discovered++;knownSource=true;
        const limit=limits[lane.language];
        if(!st.isFile()||!safePhysicalTlsPath(r)||project&&!safeProjectPath(r)||lane.files.length>=limit.files||st.size>limit.fileBytes||lane.bytes+st.size>limit.bytes){
          lane.omitted=true;continue;
        }
        noSymlinkPath(file,false);
        const b=sourceRead(file,Math.min(limit.fileBytes,limit.bytes-lane.bytes));
        if(b.includes(0))return fail();
        const source=new TextDecoder("utf-8",{fatal:true}).decode(b);
        lane.files.push({path:r,source,input:lane.files.length+1});lane.bytes+=b.length;
        // One weak signal per file; do not map text to an API or copy its value.
        if(detectPqcSignals(source).length>0)lane.textSignalFiles++;
      }catch{if(lane){lane.omitted=true;if(!knownSource){lane.discovered++;walkLimited=true;}}else walkLimited=true;}
    }
  }
  visit(root,0);
  if(project){
    const spellings=new Map<string,Set<string>>();
    function prefixes(file:string):string[]{return file.split("/").map((_,i,parts)=>parts.slice(0,i+1).join("/"));}
    for(const lane of lanes)for(const file of lane.files)for(const prefix of prefixes(file.path)){
      const key=prefix.toLowerCase(),forms=spellings.get(key)??new Set<string>();forms.add(prefix);spellings.set(key,forms);
    }
    const conflict=new Set([...spellings].filter(([,forms])=>forms.size>1).map(([key])=>key));
    const collisions=new Set(lanes.flatMap(lane=>lane.files.filter(file=>prefixes(file.path).some(p=>conflict.has(p.toLowerCase())))));
    for(const lane of lanes){
      if(lane.files.some(file=>collisions.has(file)))lane.omitted=true;
      lane.files=lane.files.filter(file=>!collisions.has(file)).map((file,i)=>({...file,input:i+1}));
      if(collisions.size)lane.textSignalFiles=lane.files.filter(file=>detectPqcSignals(file.source).length>0).length;
    }
  }
  return {lanes,walkLimited,unsupportedSourceFiles,projectOpaque};
}
function workerFailure(reason:"missing-parser"|"worker-failed"|"timeout",status:"unavailable"|"failed"="failed"):PqWorkerResult{
  // Transport-only reasons are reported by the receipt; never invent a fact.
  return {status,facts:[],reasons:[reason==="timeout"||reason==="worker-failed"?"unsupported-form":reason]};
}
function pythonWorker(files:Source[],exe:string|undefined,projectRoots?:string[]):{result:PqWorkerResult;transportReason?:"missing-parser"|"worker-failed"|"timeout"}{
  if(!exe)return {result:workerFailure("missing-parser","unavailable"),transportReason:"missing-parser"};
  const worker=fileURLToPath(new URL("../src/lib/python-pq-inventory.py",import.meta.url));
  const payload=JSON.stringify(projectRoots?{files,projectRoots}:{files});if(Buffer.byteLength(payload)>2*1024*1024)return {result:{status:"unsupported",facts:[],reasons:["limit"]}};
  const proc=spawnSync(exe,["-I","-S","-B",worker],{input:Buffer.from(payload),cwd:dirname(worker),timeout:10000,maxBuffer:PQ_REPORT_LIMIT,
    env:{...process.env,PYTHONPATH:"",PYTHONHOME:""}});
  if(proc.error||proc.status!==0||!proc.stdout)return {result:workerFailure("worker-failed"),transportReason:(proc.error as NodeJS.ErrnoException|undefined)?.code==="ETIMEDOUT"?"timeout":"worker-failed"};
  try{const result=readPqWorkerResult(parsePqJson(proc.stdout));if(!result)return fail();return {result};}
  catch{return {result:workerFailure("worker-failed"),transportReason:"worker-failed"};}
}
async function scan(root:string,exclusions:string[],local:boolean,exe:string|undefined,selected?:SelectedProject):Promise<PqAnyInventory>{
  const {lanes,walkLimited,unsupportedSourceFiles,projectOpaque}=collect(root,exclusions,!!selected);
  const projectCoverage:PqProjectCoverage={python:{graphIncomplete:false,missingPhysicalRoots:selected?.missing.python??0,withheldResolved:0},
    node:{graphIncomplete:false,missingPhysicalRoots:selected?.missing.node??0,withheldResolved:0}};
  const receipts:PqReceipt[]=[],workerResults:{language:PqLanguage;result:PqWorkerResult}[]=[];
  for(const lane of lanes){
    let result:PqWorkerResult={status:"unsupported",facts:[],reasons:["limit"]};
    let transportReason:"missing-parser"|"worker-failed"|"timeout"|undefined;
    if(lane.files.length){
      if(lane.language==="python"){({result,transportReason}=pythonWorker(lane.files,exe,selected?.config.pythonRoots));}
      else try{
        const {analyzeNodePq}=await import("../src/lib/pq-node");
        const parsed=readPqWorkerResult(await analyzeNodePq(lane.files,selected?.config.node,!!selected&&(walkLimited||projectOpaque||lane.omitted||projectCoverage.node.missingPhysicalRoots>0)));if(!parsed)return fail();result=parsed;
      }catch{result=workerFailure("worker-failed");transportReason="worker-failed";}
      const byInput=new Set(lane.files.map(f=>f.input));
      if(result.facts.some(f=>!byInput.has(f.input))){result=workerFailure("worker-failed");transportReason="worker-failed";}
    }
    const graph=projectCoverage[lane.language==="python"?"python":"node"];
    if(selected){
      graph.graphIncomplete=walkLimited||projectOpaque||lane.omitted||graph.missingPhysicalRoots>0||result.reasons.includes("limit")&&lane.files.length>0;
      if(graph.graphIncomplete){
        graph.withheldResolved=result.facts.filter(f=>f.state==="resolved").length;
        // Incomplete admitted graph cannot prove absence of a competing origin.
        // Preserve reference/configuration/unknown rows; affected-lane definite operations withheld.
        result={...result,facts:result.facts.filter(f=>f.state!=="resolved")};
      }
    }
    const reasons=new Set<PqReceipt["reasons"][number]>();
    for(const r of result.reasons)reasons.add(PQ_COVERAGE_REASONS.includes(r as PqReceipt["reasons"][number])?r as PqReceipt["reasons"][number]:"worker-failed");
    if(transportReason)reasons.add(transportReason);
    if(lane.omitted||selected&&graph.graphIncomplete)reasons.add("omitted-input");if(walkLimited)reasons.add("limit");
    let status:PqReceipt["status"]=result.status;
    if(!lane.discovered&&!walkLimited){status="not-applicable";reasons.clear();}
    else if(status==="bounded"&&(lane.omitted||walkLimited||reasons.size>0))status="partial";
    if(status==="partial"&&reasons.size===0)reasons.add("unsupported-form");
    if(!["bounded","partial","not-applicable"].includes(status)&&reasons.size===0)reasons.add("worker-failed");
    if(status==="bounded")reasons.clear();
    const observed=status==="bounded"||status==="partial"?result.facts.length:null;
    receipts.push({language:lane.language,status,discovered:lane.discovered,admitted:lane.files.length,textSignalFiles:lane.textSignalFiles,observed,reasons:[...reasons].sort(cmp)});
    if(observed!==null)workerResults.push({language:lane.language,result});
  }
  const configToken=selected?hash(JSON.stringify(selected.config)):null;
  const inventory=makePqInventory(receipts,workerResults,walkLimited,local?{rootId:hash(root),selectionId:hash(JSON.stringify(selected?
    [exclusions,exe??null,configToken]:[exclusions,exe??null]))}:null,unsupportedSourceFiles);
  if(!selected)return inventory;
  const summary=projectConfigSummary(selected.config,lanes.flatMap(l=>l.files.map(f=>f.path)),walkLimited||projectCoverage.python.graphIncomplete||projectCoverage.node.graphIncomplete);
  return makePqProjectInventory(inventory,summary,projectCoverage,local?configToken:null);
}
function renderText(r:unknown):string{
  if(typeof r==="object"&&r!==null&&"kind" in r&&r.kind==="quantumsafe-pq-project-inventory"){
    const x=r as Extract<PqAnyInventory,{kind:"quantumsafe-pq-project-inventory"}>;
    return ["Explicit project resolution (static only)",...(["python","node"] as const).map(k=>`${k}: selected roots ${x.project[k].selectedRoots}; roots with admitted units ${x.project[k].rootsWithAdmitted}; missing physical roots ${x.coverage[k].missingPhysicalRoots}; withheld resolved ${x.coverage[k].withheldResolved}; graph incomplete ${x.coverage[k].graphIncomplete}`),
      `Aliases ${x.project.aliases}; package entries ${x.project.packages}`,renderText(x.inventory)].join("\n");
  }
  if(typeof r==="object"&&r!==null&&"kind" in r&&r.kind==="quantumsafe-pq-inventory"){
    const q=r as PqInventory;
    return ["PQ source inventory (static only)",...q.receipts.map(s=>`${s.language}: ${s.status}, files ${s.admitted}/${s.discovered}, observed ${s.observed??"unavailable"}, weak-text files ${s.textSignalFiles}`),
      `Unsupported source files: ${q.unsupportedSourceFiles}`,q.walkLimited?"Traversal incomplete":"Traversal bounded",
      `Observed records ${q.totals.records}; documented resolved calls ${q.totals.resolved}; experimental records ${q.totals.experimental}`,
      ...q.rows.slice(0,100).map((row,i)=>`[${i}] x${row.count} ${row.language} ${row.provider} ${row.family} ${row.parameter} ${row.operation} ${row.state}`),
      ...(q.rows.length>100?["More rows available in JSON."]:[]),"Runtime evidence not collected; no score credit.\n"].join("\n");
  }
  return JSON.stringify(r,null,2)+"\n";
}
async function main(){
  const {values,positionals,tokens}=parseArgs({allowPositionals:true,tokens:true,options:{
    help:{type:"boolean",short:"h"},"project-config":{type:"string"},local:{type:"boolean"},"python-syntax":{type:"string"},exclude:{type:"string",multiple:true},
    output:{type:"string"},format:{type:"string",default:"text"},"no-color":{type:"boolean"}}});
  const optionNames=tokens.filter(t=>t.kind==="option").map(t=>t.name);
  if(optionNames.some((name,i)=>name!=="exclude"&&optionNames.indexOf(name)!==i))return fail();
  if(values.help){if(positionals.length||optionNames.length!==1)return fail();process.stdout.write(HELP);return;}
  if(!["text","json"].includes(values.format!))return fail();
  const [cmd,...args]=positionals;let result:unknown,code=0,forbidden:string[]=[];
  if((cmd==="scan"||cmd==="plan-project")&&args.length===1){
    const root=checkedPath(args[0]);if(reservedPath(root)||same(root,parse(root).root)||within(root,SCANNER_ROOT))return fail();
    noSymlinkPath(root,true);
    if(values.output&&within(root,checkedPath(values.output)))return fail();
    let exe:string|undefined;
    if(values["python-syntax"]){
      if(!isAbsolute(values["python-syntax"]))return fail();
      const lexical=checkedPath(values["python-syntax"]);if(within(root,lexical))return fail();
      exe=realpathSync(lexical);
      if(!lstatSync(exe).isFile()||within(root,exe))return fail();
    }
    const exclusions=(values.exclude??[]).map(e=>e.replace(/\\/g,"/").replace(/^\.\//,"").replace(/\/$/,""));
    if(exclusions.some(e=>!e||e.startsWith("/")||/^[a-z]:/i.test(e)||e.split("/").some(x=>!x||x===".."||x===".")))return fail();
    const normalizedExclusions=[...new Set(exclusions)].sort(cmp);
    const selected=values["project-config"]!==undefined?loadProject(root,values["project-config"],normalizedExclusions):undefined;
    if(cmd==="plan-project"){
      if(!selected||values.local||values["python-syntax"])return fail();
      result={kind:"quantumsafe-pq-project-plan",version:"1.0",selected:{pythonRoots:selected.config.pythonRoots.length,nodeRoots:selected.config.node.roots.length,
        aliases:Object.keys(selected.config.node.aliases).length,packages:Object.keys(selected.config.node.packages).length},missingPhysicalRoots:selected.missing,
        sourceAnalysis:"not-run",runtimeEvidence:"not-collected",scoreCredit:0};
      code=selected.missing.python||selected.missing.node?2:0;forbidden=[root];
    }else{
      const q=await scan(root,normalizedExclusions,!!values.local,exe,selected);
      result=q;code=partialPqAnyInventory(q)?2:0;forbidden=[root];
    }
  }else{
    if(values.local||values["python-syntax"]||values.exclude||values["project-config"])return fail();
    if(cmd==="compare"&&args.length===2){
      const a=readInventory(args[0]),b=readInventory(args[1]);
      result=comparePqAnyInventories(a.value,b.value);code=partialPqAnyInventory(a.value)||partialPqAnyInventory(b.value)?2:0;forbidden=[a.path,b.path];
    }else if(cmd==="worksheet"&&args.length===1){
      const a=readInventory(args[0]);result=worksheetPqAnyInventory(a.value);code=partialPqAnyInventory(a.value)?2:0;forbidden=[a.path];
    }else if(cmd==="explain"&&args.length===2&&/^\d{1,5}$/.test(args[1])){
      const a=readInventory(args[0]);result=explainPqRow(basePqInventory(a.value),Number(args[1]));code=partialPqAnyInventory(a.value)?2:0;forbidden=[a.path];
    }else if(cmd==="explain-resolution"&&(args.length===1||args.length===2&&/^\d{1,5}$/.test(args[1]))){
      const a=readInventory(args[0]);result=explainPqResolution(a.value,args.length===2?Number(args[1]):undefined);code=partialPqAnyInventory(a.value)?2:0;forbidden=[a.path];
    }else return fail();
  }
  const output=values.format==="json"?JSON.stringify(result)+"\n":renderText(result);
  if(Buffer.byteLength(output)>PQ_REPORT_LIMIT)return fail();
  if(values.output)safeWrite(values.output,output,forbidden);
  process.stdout.write(output);process.exitCode=code;
}
main().catch(()=>{process.stderr.write("Invalid or unusable PQ inventory operation.\n");process.exitCode=1;});
