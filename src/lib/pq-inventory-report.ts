/** Opt-in static PQ API inventory. This is not runtime evidence, approval, or readiness scoring. */
import { isPqFact, type PqFact, type PqWorkerResult } from "./pq-inventory-types";

export const PQ_REPORT_VERSION = "1.0" as const;
export const PQ_REPORT_LIMIT = 4 * 1024 * 1024;
export const PQ_FACT_LIMIT = 8192;
export const PQ_LANGUAGES = ["python", "javascript-typescript"] as const;
export type PqLanguage = typeof PQ_LANGUAGES[number];
const COVERAGE = ["bounded","partial","failed","unsupported","unavailable","not-applicable"] as const;
type CoverageStatus = typeof COVERAGE[number];
export const PQ_COVERAGE_REASONS = ["unsupported-form","limit","ambiguous-binding","unknown-algorithm","unsupported-provider",
  "missing-parser","experimental-provider","unverified-text","read-failed","omitted-input","worker-failed","timeout"] as const;
type CoverageReason = typeof PQ_COVERAGE_REASONS[number];
export type PqReceipt = {
  language:PqLanguage; status:CoverageStatus; discovered:number; admitted:number; textSignalFiles:number;
  observed:number|null; reasons:CoverageReason[];
};
type FactDimension = Omit<PqFact,"input"|"line"|"column">;
export type PqInventoryRow = FactDimension & { language:PqLanguage; count:number };
export type PqLocalLocation = {row:number;input:number;line:number;column:number};
type Scope = {rootId:string;selectionId:string};
export type PqInventory = {
  kind:"quantumsafe-pq-inventory"; version:"1.0"; disclosure:"local"|"restricted";
  runtimeEvidence:"not-collected"; scoreCredit:0; walkLimited:boolean; unsupportedSourceFiles:number;
  scope:Scope|null; receipts:PqReceipt[]; rows:PqInventoryRow[]; locations:PqLocalLocation[]|null;
  totals:{records:number;resolved:number;experimental:number;textSignalFiles:number};
};
const cmp=(a:string,b:string)=>a<b?-1:a>b?1:0;
const invalid=():never=>{throw new Error("invalid PQ inventory");};
const record=(x:unknown):x is Record<string,unknown>=>!!x&&typeof x==="object"&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
function keys(x:unknown, expected:readonly string[]):x is Record<string,unknown>{
  return record(x)&&Object.keys(x).length===expected.length&&expected.every(k=>Object.hasOwn(x,k));
}
const count=(x:unknown,max=PQ_FACT_LIMIT):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>=0&&x<=max;
const pos=(x:unknown,max=4_000_000):x is number=>count(x,max)&&x>0;
const enumValue=<T extends string>(v:unknown, values:readonly T[]):v is T=>typeof v==="string"&&values.includes(v as T);
const ROW_FIELDS=["language","provider","provenance","family","parameter","operation","state","reason","count"];
const DIM_FIELDS=["provider","provenance","family","parameter","operation","state","reason"] as const;
function rowKey(row:Omit<PqInventoryRow,"count">):string {
  return JSON.stringify([row.language,...DIM_FIELDS.map(k=>row[k])]);
}
function dim(f:PqFact):FactDimension {
  return {provider:f.provider,provenance:f.provenance,family:f.family,parameter:f.parameter,operation:f.operation,state:f.state,reason:f.reason};
}
function rowValid(v:unknown):v is PqInventoryRow {
  if(!keys(v,ROW_FIELDS)||!enumValue(v.language,PQ_LANGUAGES)||!pos(v.count,PQ_FACT_LIMIT))return false;
  if((v.language==="python"&&v.provider==="node-crypto")||(v.language==="javascript-typescript"&&v.provider==="python-cryptography"))return false;
  const candidate:Record<string,unknown>={input:1,line:1,column:1};
  for(const k of DIM_FIELDS)candidate[k]=v[k];
  return isPqFact(candidate);
}
function receiptValid(v:unknown):v is PqReceipt {
  if(!keys(v,["language","status","discovered","admitted","textSignalFiles","observed","reasons"])||
      !enumValue(v.language,PQ_LANGUAGES)||!enumValue(v.status,COVERAGE)||!count(v.discovered,4096)||
      !count(v.admitted,v.language==="python"?128:64)||v.admitted>v.discovered||!count(v.textSignalFiles,v.admitted)||
      !(v.observed===null||count(v.observed,v.language==="python"?4096:2048))||!Array.isArray(v.reasons)||v.reasons.length>PQ_COVERAGE_REASONS.length||
      !v.reasons.every(r=>enumValue(r,PQ_COVERAGE_REASONS))||v.reasons.some((r,i,reasons)=>i>0&&cmp(reasons[i-1],r)>=0))return false;
  if(v.status==="not-applicable")return v.discovered===0&&v.admitted===0&&v.observed===null&&v.reasons.length===0;
  if(v.status==="bounded")return v.discovered===v.admitted&&v.admitted>0&&v.observed!==null&&v.reasons.length===0;
  if(v.status==="partial")return v.reasons.length>0&&v.admitted>0&&v.observed!==null;
  return v.observed===null&&v.reasons.length>0;
}
function totalsFor(rows:readonly PqInventoryRow[],receipts:readonly PqReceipt[]):PqInventory["totals"]{
  return {records:rows.reduce((s,r)=>s+r.count,0),
    resolved:rows.reduce((s,r)=>s+(r.state==="resolved"&&r.provenance==="documented"?r.count:0),0),
    experimental:rows.reduce((s,r)=>s+(r.provenance==="experimental"?r.count:0),0),
    textSignalFiles:receipts.reduce((s,r)=>s+r.textSignalFiles,0)};
}
const hash=(x:unknown):x is string=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
export function readPqInventory(value:unknown):PqInventory{
  if(!keys(value,["kind","version","disclosure","runtimeEvidence","scoreCredit","walkLimited","scope","receipts","rows","locations","totals","unsupportedSourceFiles"])||
    value.kind!=="quantumsafe-pq-inventory"||value.version!==PQ_REPORT_VERSION||
    (value.disclosure!=="restricted"&&value.disclosure!=="local")||value.runtimeEvidence!=="not-collected"||
    value.scoreCredit!==0||typeof value.walkLimited!=="boolean"||!count(value.unsupportedSourceFiles,4096)||!Array.isArray(value.receipts)||value.receipts.length!==2||
    !value.receipts.every(receiptValid)||!Array.isArray(value.rows)||value.rows.length>PQ_FACT_LIMIT||
    !value.rows.every(rowValid)||!keys(value.totals,["records","resolved","experimental","textSignalFiles"]))return invalid();
  const receipts=value.receipts as PqReceipt[],rows=value.rows as PqInventoryRow[];
  if(receipts.some((r,i)=>r.language!==PQ_LANGUAGES[i])||rows.some((row,i)=>i>0&&cmp(rowKey(rows[i-1]),rowKey(row))>=0))return invalid();
  if(value.walkLimited&&receipts.some(r=>r.status==="bounded"||r.status==="not-applicable"))return invalid();
  const totals=totalsFor(rows,receipts);
  if(!count(totals.records)||Object.entries(totals).some(([k,v])=>(value.totals as Record<string,unknown>)[k]!==v))return invalid();
  for(const r of receipts){
    const n=rows.filter(x=>x.language===r.language).reduce((s,x)=>s+x.count,0);
    if(n!==(r.observed??0))return invalid();
  }
  if(value.disclosure==="restricted"){
    if(value.scope!==null||value.locations!==null)return invalid();
  }else{
    if(!keys(value.scope,["rootId","selectionId"])||!hash(value.scope.rootId)||!hash(value.scope.selectionId)||
      !Array.isArray(value.locations)||value.locations.length!==totals.records)return invalid();
    const seen=new Set<string>(),multiplicity=rows.map(()=>0);
    let prev:[number,number,number,number]|null=null;
    for(const loc of value.locations){
      if(!keys(loc,["row","input","line","column"])||!count(loc.row,rows.length-1)||!pos(loc.input,128)||!pos(loc.line,1_000_000)||!pos(loc.column,1_000_000))return invalid();
      const language=rows[loc.row].language;
      if(loc.input>receipts.find(r=>r.language===language)!.admitted)return invalid();
      const tuple:[number,number,number,number]=[loc.row,loc.input,loc.line,loc.column];
      const key=tuple.join(":");
      if(seen.has(key)||prev&&compareTuple(prev,tuple)>=0)return invalid();
      seen.add(key);prev=tuple;multiplicity[loc.row]++;
    }
    if(multiplicity.some((n,i)=>n!==rows[i].count))return invalid();
  }
  return value as unknown as PqInventory;
}
function compareTuple(a:readonly number[],b:readonly number[]):number {
  for(let i=0;i<a.length;i++)if(a[i]!==b[i])return a[i]-b[i];
  return 0;
}
/** Strict bounded JSON preflight including duplicate-key rejection. */
export function parsePqJson(raw:Uint8Array):unknown{
  if(!raw.length||raw.length>PQ_REPORT_LIMIT)return invalid();
  const src=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(raw);
  const str=/"(?:[^"\\\x00-\x1f]|\\(?:[^u]|u[0-9a-fA-F]{4}))*"/y;
  const scalar=/(?:true|false|null|-?(?:0|[1-9][0-9]*))/y;
  let at=0,tokens=0;
  function space(){while(src[at]===" "||src[at]==="\t"||src[at]==="\r"||src[at]==="\n")at++;}
  function string(){str.lastIndex=at;const m=str.exec(src);if(!m)return invalid();at+=m[0].length;return JSON.parse(m[0]);}
  function value(depth:number):void{
    if(++tokens>300000||depth>32)return invalid();
    space();
    if(src[at]==="{"){
      at++;space();const seen=new Set<string>();
      if(src[at]!=="}")while(true){
        if(++tokens>300000)return invalid();
        const key=string();if(seen.has(key))return invalid();seen.add(key);
        space();if(src[at++]!==":")return invalid();value(depth+1);space();
        if(src[at]!==",")break;at++;space();
      }
      if(src[at++]!=="}")return invalid();
    }else if(src[at]==="["){
      at++;space();if(src[at]!=="]")while(true){value(depth+1);space();if(src[at]!==",")break;at++;}
      if(src[at++]!=="]")return invalid();
    }else if(src[at]==='"'){string();}
    else{scalar.lastIndex=at;const m=scalar.exec(src);if(!m||/^[\d-]/.test(m[0])&&!Number.isSafeInteger(Number(m[0])))return invalid();at+=m[0].length;}
  }
  value(0);space();if(at!==src.length)return invalid();
  return JSON.parse(src);
}
export function parsePqInventory(raw:Uint8Array):PqInventory{return readPqInventory(parsePqJson(raw));}
/** Group exact dimensions. Only duplicate observations at identical ordinal/sites collapse.
 * Distinct calls across files, lines or columns retain multiplicity. Text-signal file
 * counts are separate dimensions, never candidates for operational promotion.
 */
export function makePqInventory(receipts:PqReceipt[],workerResults:{language:PqLanguage;result:PqWorkerResult}[],
  walkLimited:boolean,scope:Scope|null=null,unsupportedSourceFiles=0):PqInventory{
  const byRow=new Map<string,{row:PqInventoryRow;locations:Omit<PqLocalLocation,"row">[];seen:Set<string>}>();
  for(const {language,result} of workerResults)for(const fact of result.facts){
    if(!isPqFact(fact))return invalid();
    const row={language,...dim(fact),count:0},key=rowKey(row);
    let entry=byRow.get(key);if(!entry){entry={row,locations:[],seen:new Set()};byRow.set(key,entry);}
    const loc={input:fact.input,line:fact.line,column:fact.column},lk=JSON.stringify([loc.input,loc.line,loc.column]);
    if(!entry.seen.has(lk)){entry.seen.add(lk);entry.locations.push(loc);entry.row.count++;}
  }
  const ordered=[...byRow.entries()].sort(([a],[b])=>cmp(a,b)).map(([,v])=>v);
  const rows=ordered.map(v=>v.row);
  const locations=scope?ordered.flatMap((v,row)=>v.locations.sort((a,b)=>compareTuple([a.input,a.line,a.column],[b.input,b.line,b.column]))
    .map(loc=>({row,...loc}))):null;
  const finalReceipts=receipts.map(r=>({...r,reasons:[...new Set(r.reasons)].sort(cmp),observed:r.observed===null?null:
    rows.filter(x=>x.language===r.language).reduce((s,x)=>s+x.count,0)})).sort((a,b)=>PQ_LANGUAGES.indexOf(a.language)-PQ_LANGUAGES.indexOf(b.language));
  return readPqInventory({kind:"quantumsafe-pq-inventory",version:PQ_REPORT_VERSION,disclosure:scope?"local":"restricted",
    runtimeEvidence:"not-collected",scoreCredit:0,walkLimited,unsupportedSourceFiles,scope,receipts:finalReceipts,rows,locations,totals:totalsFor(rows,finalReceipts)});
}
export function restrictPqInventory(report:unknown):PqInventory {
  const r=readPqInventory(report);
  return readPqInventory({...r,disclosure:"restricted",scope:null,locations:null});
}
export function pqQuestion(row:PqInventoryRow):string{
  if(row.provenance==="experimental")return "confirm-provider-documentation";
  if(row.state==="text")return "locate-bound-api";
  if(row.state==="import")return "locate-static-invocation";
  if(row.state==="configured")return "verify-effective-selection";
  if(row.state==="resolved")return "verify-runtime-and-deployment";
  if(row.state==="operation-unknown")return "resolve-algorithm-provenance";
  return "review-binding-and-parser-limits";
}
export function pqWorksheet(report:unknown){
  const r=restrictPqInventory(report);
  return {kind:"quantumsafe-pq-worksheet",version:PQ_REPORT_VERSION,runtimeEvidence:r.runtimeEvidence,scoreCredit:0,
    coverage:r.receipts,unsupportedSourceFiles:r.unsupportedSourceFiles,walkLimited:r.walkLimited,items:r.rows.map(row=>({...row,question:pqQuestion(row),decision:"pending"}))};
}
export function explainPqRow(report:unknown,index:number){
  const r=readPqInventory(report);
  if(r.disclosure!=="local"||!count(index,r.rows.length-1))return invalid();
  const row=r.rows[index],trace=row.state==="resolved"?["static-call","provider-mapping"]:
    row.state==="configured"?["static-configuration"]:row.state==="import"?["symbol-reference"]:
    row.state==="text"?["unverified-text"]:["limited-evidence"];
  return {kind:"quantumsafe-pq-explanation",version:PQ_REPORT_VERSION,row,question:pqQuestion(row),trace,
    sourceCategory:"unknown",runtimeEvidence:r.runtimeEvidence,locations:r.locations!.filter(l=>l.row===index)};
}
/** Deliberately comparison-only population deltas. No site continuity or approval propagation. */
export function comparePqInventories(before:unknown,after:unknown){
  const a=readPqInventory(before),b=readPqInventory(after);
  const sameLocalScope=!!a.scope&&!!b.scope&&a.scope.rootId===b.scope.rootId&&a.scope.selectionId===b.scope.selectionId;
  const coverageChanged=a.walkLimited!==b.walkLimited||a.unsupportedSourceFiles!==b.unsupportedSourceFiles||a.receipts.some((r,i)=>{
    const s=b.receipts[i];
    return r.status!==s.status||r.discovered!==s.discovered||r.admitted!==s.admitted||JSON.stringify(r.reasons)!==JSON.stringify(s.reasons);
  });
  const incomplete=a.walkLimited||b.walkLimited||a.unsupportedSourceFiles>0||b.unsupportedSourceFiles>0||[...a.receipts,...b.receipts].some(r=>!["bounded","not-applicable"].includes(r.status));
  const m=new Map<string,{row:Omit<PqInventoryRow,"count">;before:number;after:number}>();
  for(const [label,report] of [["before",a],["after",b]] as const)for(const {count,...row} of report.rows){
    const k=rowKey(row),v=m.get(k)??{row,before:0,after:0};v[label]=count;m.set(k,v);
  }
  return {kind:"quantumsafe-pq-comparison",version:PQ_REPORT_VERSION,runtimeEvidence:"not-collected",scoreCredit:0,
    scope:sameLocalScope?"same-local-selection":"unmatched-or-restricted",coverageChanged,incomplete,siteContinuity:"not-established",
    beforeCoverage:a.receipts,afterCoverage:b.receipts,beforeUnsupportedSourceFiles:a.unsupportedSourceFiles,afterUnsupportedSourceFiles:b.unsupportedSourceFiles,
    populations:[...m.entries()].sort(([x],[y])=>cmp(x,y)).map(([,v])=>({...v,delta:v.after-v.before}))};
}
