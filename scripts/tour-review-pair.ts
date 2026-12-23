/** Explicit synthetic tour; no source or folder paths emitted. */
import {parseArgs} from "node:util";
import {mkdirSync,realpathSync,lstatSync} from "node:fs";
import {dirname,isAbsolute,join,resolve,relative,sep} from "node:path";
import {fileURLToPath} from "node:url";
import {doctor} from "./explain-doctor";
import {parsePairArgs,runPair} from "./review-pair";
import {explainFolder} from "./explain-review-pair";
async function main(args:string[]){
 if(args.length===1&&args[0]==="--help"){console.log("Usage: tour-review-pair --python ABSOLUTE_EXECUTABLE --out NEW_DIRECTORY [--json]");return 0;}
 try{
  const {values,tokens}=parseArgs({args,tokens:true,options:{python:{type:"string"},out:{type:"string"},json:{type:"boolean"}}});
  const flags=tokens.filter(t=>t.kind==="option").map(t=>t.name);
  if(new Set(flags).size!==flags.length||!values.python||!isAbsolute(values.python)||!values.out){console.log(JSON.stringify({format:"quantumsafe-tour",version:1,status:"invalid-arguments",exit:3}));return 3;}
  const d=await doctor(values.python,dirname(resolve(values.out)),true);
  if(d.status!=="ready"){console.log(JSON.stringify({format:"quantumsafe-tour",version:1,status:"prerequisites-unavailable",exit:4}));return 4;}
  const out=resolve(values.out),parent=dirname(out),root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
  const canonical=realpathSync(parent),same=process.platform==="win32"?canonical.toLowerCase()===parent.toLowerCase():canonical===parent;
  const rel=relative(root,out);if(!same||lstatSync(parent).isSymbolicLink()||rel===""||(!isAbsolute(rel)&&rel!==".."&&!rel.startsWith(".."+sep)))throw Error("unsafe tour destination");
  mkdirSync(out,{mode:0o700}); // exclusive fresh tour root
  const rows:{id:string;exit:number;unequalRows?:number;unequalSettings?:number;limitedFamilies?:number;restricted?:boolean}[]=[];
  let code=0;const ctrl=new AbortController();const stop=()=>ctrl.abort();process.once("SIGINT",stop);process.once("SIGTERM",stop);
  try{for(const id of ["detailed","restricted","reverse","partial","unchanged"]){
   const folder=join(out,id);
   const opts=parsePairArgs(["--demo","--python",values.python,"--out",folder,"--json",...(id==="restricted"?[]:["--detailed"]),...(["reverse","partial","unchanged"].includes(id)?["--"+id]:[])]);
   const r=await runPair(opts,{},ctrl.signal);
   if(r.exit!==0&&r.exit!==2){rows.push({id,exit:r.exit});code=r.exit===130?130:5;break;}
   const e=(await explainFolder(folder)).explanation;
   rows.push({id,exit:r.exit,unequalRows:e.unequalRows,unequalSettings:e.unequalSettings,limitedFamilies:e.limitedFamilies,restricted:e.restricted});
  }}finally{process.removeListener("SIGINT",stop);process.removeListener("SIGTERM",stop);}
  const result={format:"quantumsafe-tour",version:1,status:code?"incomplete":"complete",exit:code,rows};
  if(values.json)console.log(JSON.stringify(result));else {console.log("Synthetic tour: "+result.status);for(const row of rows)console.log(row.id+": exit "+row.exit+"; unequal rows "+(row.unequalRows??"unavailable")+"; distinct settings "+(row.unequalSettings??"unavailable"));}
  return code;
 }catch{console.log(JSON.stringify({format:"quantumsafe-tour",version:1,status:"tour-refused",exit:5}));return 5;}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))void main(process.argv.slice(2)).then(x=>process.exitCode=x);
