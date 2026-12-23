/** Explicit local explanation, never executes imported HTML. */
import {createHash} from "node:crypto";
import {constants,openSync,closeSync,readSync,fstatSync,lstatSync} from "node:fs";
import {join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {verifyArtifacts} from "./review-pair-contract";
import {MAX_DESK_BYTES,readDeskBytes,projectValidatedDesk} from "../src/lib/review-desk";
import {explainDesk,explainGroups,readExplanation} from "../src/lib/explanation";
const fail=():never=>{throw Error("invalid comparison");};
export function readBounded(path:string,max=MAX_DESK_BYTES):Buffer {
 const st=lstatSync(path);
 if(!st.isFile()||st.isSymbolicLink()||st.size<1||st.size>max||st.nlink!==1)return fail();
 const fd=openSync(path,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
 try{
  const s=fstatSync(fd);
  if(!s.isFile()||s.size!==st.size||s.dev!==st.dev||s.ino!==st.ino||s.nlink!==1)return fail();
  const b=Buffer.alloc(s.size);let offset=0;
  while(offset<b.length){const n=readSync(fd,b,offset,b.length-offset,offset);if(!n)return fail();offset+=n;}
  if(readSync(fd,Buffer.alloc(1),0,1,offset)!==0)return fail();
  return b;
 }finally{closeSync(fd);}
}
export async function explainFolder(dir:string,closedOnly=false){
 const manifest=await verifyArtifacts(dir,closedOnly?"closed-only":"installed");
 const bytes=readBounded(join(dir,"comparison.json"));
 const expected=manifest.files.find(f=>f.name==="comparison.json");
 if(!expected||expected.bytes!==bytes.length||expected.sha256!==createHash("sha256").update(bytes).digest("hex"))return fail();
 const parsed=readDeskBytes(bytes);
 if(!parsed.ok)return fail();
 const model=projectValidatedDesk(parsed.report),explanation=explainDesk(model);
 if(!readExplanation(explanation))return fail();
 return {model,explanation};
}
type Evidence=Awaited<ReturnType<typeof explainFolder>>;
const questionIds=["project-identity","parser-coverage","configuration","runtime"] as const;
export function worksheet(e:Evidence){
 return {format:"quantumsafe-decision-worksheet",version:1,restricted:e.explanation.restricted,
  evidence:"static-only",questions:questionIds.map(id=>({id,state:"pending-human-review"}))};
}
const questionText=["Confirm which snapshots represent the same project and sites.","Compare parser availability and coverage before inferring change.","Inspect the actual configuration and its caller locally.","Verify actual runtime evidence separately; no automatic approval."];
export function render(e:Evidence,detailed:boolean){
 const x=e.explanation;
 const lines=[
  "QuantumSafe explanation (static observations; no migration or approval)",
  "Inventory observations: "+x.inventoryBefore+" -> "+x.inventoryAfter,
  x.restricted?"Unequal visible rows: unavailable (detail suppressed).":"Unequal visible rows: "+x.unequalRows+"; distinct visible settings: "+x.unequalSettings,
  "Comparable changed families: "+x.changedFamilies+"; limited families: "+x.limitedFamilies,
  x.restricted?"Paired transition rows: unavailable (detail suppressed).":"Paired transition rows: "+x.pairedTransitionRows,
  x.restricted?"Restricted: detail suppressed.":x.mode==="aggregate"?"Aggregate only: no justified site continuity.":"Only explicit validated paired transitions identify site correspondence.",
  "Limited direction and unequal counts are separate; inspect coverage and configuration."
 ];
 if(!x.restricted&&x.inventoryBefore===x.inventoryAfter&&x.unequalRows>0)lines.push("Equal inventory totals; unequal visible policy counts remain.");
 if(x.reasons.some(r=>r==="partial-before"||r==="partial-after"||r==="coverage-lost")||x.families.some(f=>f.beforeCoverage==="partial"||f.afterCoverage==="partial"))lines.push("Incomplete coverage: observed populations may omit eligible inputs.");
 if(detailed&&!x.restricted){
  const groups=explainGroups(e.model);let rows=0;
  for(const g of groups){
   if(rows>=120)break;
   lines.push(g.family+" / "+g.provider+" / "+g.operation+" / "+g.context+" / "+g.setting);
   for(const r of g.unequalRows){
    if(rows++>=120)break;
    lines.push("  "+r.value+": "+r.before+" -> "+r.after+"; "+(r.delta===null?"direction unavailable":"comparable delta "+r.delta));
   }
   for(const t of g.pairedTransitions){
    if(rows++>=120)break;
    lines.push("  explicit transition: "+t.beforeValue+" -> "+t.afterValue+" (count "+t.count+")");
   }
  }
  if(x.unequalRows+x.pairedTransitionRows>120)lines.push("Output capped at 120 rows; use trusted viewer for all evidence.");
 }
 return lines.join("\n")+"\n";
}
export async function main(argv:string[]){
 const json=argv.includes("--json"),detailed=argv.includes("--detailed"),sheet=argv.includes("--worksheet"),closed=argv.includes("--closed-only");
 if(argv.length===1&&argv[0]==="--help"){console.log("Usage: explain-review-pair FOLDER [--json | --detailed | --worksheet [--json]] [--closed-only]");return 0;}
 const positional=argv.filter(a=>!a.startsWith("-")),flags=argv.filter(a=>a.startsWith("-"));
 if(positional.length!==1||flags.some(a=>!["--json","--detailed","--worksheet","--closed-only"].includes(a))||new Set(flags).size!==flags.length||(detailed&&(json||sheet))){console.log(JSON.stringify({version:1,status:"invalid-arguments",exit:3}));return 3;}
 try{
  const e=await explainFolder(positional[0],closed);
  if(sheet){const w=worksheet(e);console.log(json?JSON.stringify(w):"# Local decision worksheet (illustrative; pending human review)\n"+questionText.map(q=>"- [ ] "+q).join("\n"));}
  else if(json)console.log(JSON.stringify(e.explanation));
  else process.stdout.write((closed?"Reduced closed-reader verification; not installed Ajv.\n":"Verified current trusted viewer and comparison.\n")+render(e,detailed));
  return 0;
 }catch{console.log(JSON.stringify({version:1,status:"verification-failed",exit:5}));return 5;}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))void main(process.argv.slice(2)).then(x=>process.exitCode=x);
