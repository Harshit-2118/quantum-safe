/** Explicit project-resolution receipt. Existing PQ inventory readers remain unchanged. */
import {type ProjectConfigSummary,readPqProjectSummary} from "./pq-project-config";
import {type PqInventory,type PqLanguage,readPqInventory,parsePqJson,restrictPqInventory,
  comparePqInventories,explainPqRow,pqWorksheet} from "./pq-inventory-report";
const VERSION="1.0" as const;
const fail=():never=>{throw new Error("invalid PQ project inventory");};
const exact=(value:unknown,fields:string[]):value is Record<string,unknown>=>!!value&&typeof value==="object"&&!Array.isArray(value)&&
  Object.getPrototypeOf(value)===Object.prototype&&Object.keys(value).length===fields.length&&fields.every(f=>Object.hasOwn(value,f));
const bounded=(x:unknown,max:number):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>=0&&x<=max;
type LaneGraph={graphIncomplete:boolean;missingPhysicalRoots:number;withheldResolved:number};
export type PqProjectCoverage={python:LaneGraph;node:LaneGraph};
export type PqProjectInventory={
  kind:"quantumsafe-pq-project-inventory";version:"1.0";providerModel:"offline-project-1";
  inventory:PqInventory;project:ProjectConfigSummary;coverage:PqProjectCoverage;configToken:string|null;
};
const laneKey=(language:PqLanguage)=>language==="python"?"python":"node";
export function makePqProjectInventory(inventory:PqInventory,project:ProjectConfigSummary,coverage:PqProjectCoverage,configToken:string|null):PqProjectInventory{
  return readPqProjectInventory({kind:"quantumsafe-pq-project-inventory",version:VERSION,providerModel:"offline-project-1",inventory,project,coverage,configToken});
}
function lane(value:unknown):value is LaneGraph{
  return exact(value,["graphIncomplete","missingPhysicalRoots","withheldResolved"])&&typeof value.graphIncomplete==="boolean"&&
    bounded(value.missingPhysicalRoots,128)&&bounded(value.withheldResolved,4096)&&
    (value.graphIncomplete||value.missingPhysicalRoots===0&&value.withheldResolved===0);
}
export function readPqProjectInventory(value:unknown):PqProjectInventory{
  if(!exact(value,["kind","version","providerModel","inventory","project","coverage","configToken"])||
    value.kind!=="quantumsafe-pq-project-inventory"||value.version!==VERSION||value.providerModel!=="offline-project-1"||
    !exact(value.coverage,["python","node"])||!lane(value.coverage.python)||!lane(value.coverage.node))return fail();
  const inventory=readPqInventory(value.inventory),project=readPqProjectSummary(value.project);
  const coverage=value.coverage as unknown as PqProjectCoverage;
  if(inventory.disclosure==="restricted"?value.configToken!==null:
    typeof value.configToken!=="string"||!/^[0-9a-f]{64}$/.test(value.configToken))return fail();
  if(project.sourceUnits!==inventory.receipts.reduce((n,r)=>n+r.admitted,0)||
    project.incomplete!==(inventory.walkLimited||coverage.python.graphIncomplete||coverage.node.graphIncomplete))return fail();
  for(const receipt of inventory.receipts){
    const key=laneKey(receipt.language),g=coverage[key],roots=project[key];
    if((receipt.observed??0)+g.withheldResolved>(receipt.language==="python"?4096:2048)||g.missingPhysicalRoots>roots.rootsWithoutAdmitted||g.missingPhysicalRoots>roots.selectedRoots||
      g.withheldResolved>0&&receipt.status!=="partial"||
      g.graphIncomplete&&inventory.rows.some(r=>r.language===receipt.language&&r.state==="resolved")||
      g.graphIncomplete&&receipt.status==="bounded"||
      (receipt.discovered>receipt.admitted||receipt.reasons.includes("omitted-input")||receipt.reasons.includes("limit"))&&!g.graphIncomplete||
      inventory.walkLimited&&!g.graphIncomplete)return fail();
  }
  return value as unknown as PqProjectInventory;
}
export type PqAnyInventory=PqInventory|PqProjectInventory;
export function readPqAnyInventory(raw:unknown):PqAnyInventory{
  if(raw&&typeof raw==="object"&&"kind" in raw&&raw.kind==="quantumsafe-pq-project-inventory")return readPqProjectInventory(raw);
  return readPqInventory(raw);
}
export function parsePqAnyInventory(raw:Uint8Array):PqAnyInventory{return readPqAnyInventory(parsePqJson(raw));}
export function basePqInventory(raw:unknown):PqInventory{
  const r=readPqAnyInventory(raw);return r.kind==="quantumsafe-pq-project-inventory"?r.inventory:r;
}
export function restrictPqAnyInventory(raw:unknown):PqAnyInventory{
  const r=readPqAnyInventory(raw);
  return r.kind==="quantumsafe-pq-project-inventory"?makePqProjectInventory(restrictPqInventory(r.inventory),r.project,r.coverage,null):restrictPqInventory(r);
}
export function partialPqAnyInventory(raw:unknown):boolean{
  const r=readPqAnyInventory(raw),b=r.kind==="quantumsafe-pq-project-inventory"?r.inventory:r;
  return b.walkLimited||b.unsupportedSourceFiles>0||b.receipts.some(x=>!["bounded","not-applicable"].includes(x.status))||
    r.kind==="quantumsafe-pq-project-inventory"&&r.project.incomplete;
}
/** Separate comparison envelope. Direction of remediation is never inferred from population deltas. */
export function comparePqAnyInventories(before:unknown,after:unknown){
  const a=readPqAnyInventory(before),b=readPqAnyInventory(after),base={...comparePqInventories(basePqInventory(a),basePqInventory(b)),kind:"quantumsafe-pq-comparison" as const};
  if(a.kind==="quantumsafe-pq-inventory"&&b.kind==="quantumsafe-pq-inventory")return base;
  const p=a.kind==="quantumsafe-pq-project-inventory"?a:null,q=b.kind==="quantumsafe-pq-project-inventory"?b:null;
  const configComparison=!p||!q?"not-selected":!p.configToken||!q.configToken?"unknown":p.configToken===q.configToken?"same":"different";
  const incomplete=partialPqAnyInventory(a)||partialPqAnyInventory(b);
  const coverageChanged=base.coverageChanged||JSON.stringify(p?.project??null)!==JSON.stringify(q?.project??null)||
    JSON.stringify(p?.coverage??null)!==JSON.stringify(q?.coverage??null);
  const comparable=configComparison==="same"&&base.scope==="same-local-selection"&&!incomplete&&!coverageChanged;
  return {kind:"quantumsafe-pq-project-comparison" as const,version:VERSION,configComparison,
    comparable,coverageChanged,incomplete,siteContinuity:"not-established",remediationDirection:"unavailable",
    beforeProject:p?.project??null,afterProject:q?.project??null,beforeGraph:p?.coverage??null,afterGraph:q?.coverage??null,populations:base};
}
export function explainPqResolution(raw:unknown,row?:number){
  const r=readPqProjectInventory(raw),inventory=r.inventory;
  const next=inventory.receipts.map(receipt=>{
    const g=r.coverage[laneKey(receipt.language)];
    return {language:receipt.language,status:receipt.status,
      reason:g.missingPhysicalRoots?"explicit-root-missing":g.graphIncomplete?"incomplete-source-index":
        receipt.status==="unavailable"?"parser-unavailable":receipt.reasons.includes("ambiguous-binding")?"ambiguous-candidate-or-binding":
        receipt.reasons.includes("limit")?"graph-or-parser-limit":receipt.status==="partial"?"unsupported-or-unknown-form":"bounded-or-not-applicable",
      next:g.graphIncomplete?"review-selected-roots-and-admission":receipt.status==="unavailable"?"verify-trusted-parser-availability":
        receipt.status==="partial"?"review-resolution-limitations":"verify-runtime-independently"};
  });
  return {kind:"quantumsafe-pq-resolution-explanation",version:VERSION,project:r.project,coverage:r.coverage,receipts:inventory.receipts,
    next,unresolvedCategories:inventory.rows.filter(x=>["operation-unknown","ambiguous","unsupported"].includes(x.state)),
    runtimeEvidence:"not-collected",scoreCredit:0,...(row===undefined?{}:{localRow:explainPqRow(inventory,row)})};
}
export function worksheetPqAnyInventory(raw:unknown){
  const r=readPqAnyInventory(raw),worksheet=pqWorksheet(basePqInventory(r));
  return r.kind==="quantumsafe-pq-project-inventory"?{...worksheet,project:r.project,graph:r.coverage}:worksheet;
}
