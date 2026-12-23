/** Bounded browser-only ingress. Never evaluate, execute or fetch imported data. */
import { readPolicyDiff } from "./policy-diff-contract";
import { comparisonReasons, modes } from "./comparison-types";
import { policyFamilies, policyStatuses, policyCoverages, POLICY_RESULT_LIMIT, POLICY_DISTINCT_LIMIT,
  type PolicyFamily, type PolicyStatus, type PolicySection, type PolicyDiff } from "./policy-diff-types";

export const MAX_DESK_BYTES = 8 * 1024 * 1024;
export const DESK_LIMITS = { depth:12, string:1024, properties:16, array:POLICY_RESULT_LIMIT, values:350000 } as const;
export type DeskModel = {
  before:number; after:number; mode:"sites"|"aggregate"; restricted:boolean; reasons:string[];
  sections:PolicySection[]; comparableFamilies:number; changedFamilies:number; limitedFamilies:number;
};
export type DeskParse = {ok:true;model:DeskModel}|{ok:false;reason:"empty"|"too-large"|"invalid"|"unsupported"};
const invalid = ():never => { throw new Error("Invalid JSON"); };
/** JSON grammar pass, with duplicate decoded names checked per object and no unchecked recursion. */
function preflight(text:string):void {
  let i=0, values=0;
  const ws=()=>{while(text[i]===" "||text[i]==="\n"||text[i]==="\t"||text[i]==="\r") i++;};
  function string():string {
    const start=i++;
    if(text[start] !== '"') return invalid();
    while (i<text.length) {
      if(i-start>DESK_LIMITS.string*6+1) return invalid();
      const c=text[i++];
      if(c==='"') {
        const value:unknown=JSON.parse(text.slice(start,i));
        if(typeof value!=="string"||value.length>DESK_LIMITS.string||/[\u0000-\u001f\u007f-\u009f]/u.test(value)||
           /[\ud800-\udfff]/u.test(value)) return invalid();
        return value;
      }
      if(c==='\\') { if(i>=text.length) return invalid(); i++; }
    }
    return invalid();
  }
  const number=/\-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
  function value(depth:number):void {
    if(depth>DESK_LIMITS.depth||++values>DESK_LIMITS.values) return invalid();
    ws();
    const c=text[i];
    if(c==='"') {string();return;}
    if(c==="{"||c==="[") {
      const obj=c==="{", end=obj?"}":"]", keys=new Set<string>();
      let count=0;
      i++; ws(); if(text[i]===end){i++;return;}
      for(;;) {
        if(++count>(obj?DESK_LIMITS.properties:DESK_LIMITS.array))return invalid();
        if(obj) {
          const key=string();
          if(keys.has(key))return invalid();
          keys.add(key);ws(); if(text[i++]!==":")return invalid();
        }
        value(depth+1);ws();
        if(text[i]===end){i++;return;}
        if(text[i++]!==",")return invalid();
        ws();
      }
    }
    for(const token of ["true","false","null"]) if(text.startsWith(token,i)){i+=token.length;return;}
    number.lastIndex=i;const match=number.exec(text);
    if(!match||match[0].length>DESK_LIMITS.string||!Number.isSafeInteger(Number(match[0])))return invalid();
    // A binary Number can round a fractional JSON token to an integer (or
    // underflow to zero). All policy wire numbers are mathematical integers.
    const parts=/^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(match[0]);
    if(!parts)return invalid();
    const fraction=parts[2]??"",digits=(parts[1]+fraction).replace(/^0+/,"");
    if(digits){
      const exponent=Number(parts[3]??"0"), trailing=digits.length-digits.replace(/0+$/,"").length;
      if(!Number.isFinite(exponent)||exponent-fraction.length+trailing<0||Number(match[0])===0)return invalid();
    }
    i=number.lastIndex;
  }
  value(0);ws();if(i!==text.length)return invalid();
}
type DeskRead = {ok:true;report:PolicyDiff}|Extract<DeskParse,{ok:false}>;
export function readDeskBytes(bytes:Uint8Array):DeskRead {
  if(bytes.byteLength===0)return {ok:false,reason:"empty"};
  if(bytes.byteLength>MAX_DESK_BYTES)return {ok:false,reason:"too-large"};
  try {
    // Keeping a BOM makes it invalid JSON rather than silently changing bytes.
    const text=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);
    preflight(text);
    const raw:unknown=JSON.parse(text);
    if(raw===null||typeof raw!=="object"||Array.isArray(raw))return {ok:false,reason:"invalid"};
    const envelope=raw as Record<string,unknown>;
    if(typeof envelope.schemaVersion==="string"&&typeof envelope.format==="string"&&
      (envelope.schemaVersion!=="2.0"||envelope.format!=="quantumsafe-policy-diff"))return {ok:false,reason:"unsupported"};
    const parsed=readPolicyDiff(raw);
    if(!parsed)return {ok:false,reason:"invalid"};
    return {ok:true,report:parsed};
  } catch { return {ok:false,reason:"invalid"}; }
}
/** Project only the result of the shared strict reader; never call with an unchecked input. */
export function projectValidatedDesk(parsed:PolicyDiff):DeskModel {
    // Only scanner controlled tokens and validated counts survive projection.
  const sections=parsed.sections.map(({family,status,beforeCoverage,afterCoverage,rows,siteChanges})=>({
      family,status,beforeCoverage,afterCoverage,
      rows:rows.map(({provider,operation,context,setting,value,before,after,delta})=>({provider,operation,context,setting,value,before,after,delta})),
      siteChanges:siteChanges.map(({provider,operation,context,setting,beforeValue,afterValue,count})=>({provider,operation,context,setting,beforeValue,afterValue,count}))
    }));
  const changedFamilies=sections.filter(s=>s.status==="observed-distribution-changed").length;
  const comparableFamilies=changedFamilies+sections.filter(s=>s.status==="comparable-distribution-unchanged").length;
  return {before:parsed.inventory.before.observations,after:parsed.inventory.after.observations,
      mode:parsed.inventory.mode,restricted:parsed.inventory.reasons.includes("restricted-input"),reasons:[...parsed.inventory.reasons],
      sections,changedFamilies,comparableFamilies,limitedFamilies:sections.length-comparableFamilies};
}
/** One-shot public UI ingress, with no raw report retained in application state. */
export function parseReviewDesk(bytes:Uint8Array):DeskParse {
  const read=readDeskBytes(bytes);
  return read.ok?{ok:true,model:projectValidatedDesk(read.report)}:read;
}

/** Missing-side structural zeros cannot establish unequal observed populations. */
export const unequalObserved=(s:PolicySection,r:PolicySection["rows"][number]):boolean=>
  s.beforeCoverage!=="unavailable"&&s.afterCoverage!=="unavailable"&&r.before!==r.after;

export function filterDesk(model:DeskModel,filter:{family?:PolicyFamily;status?:PolicyStatus;changesOnly?:boolean;unequalOnly?:boolean}):PolicySection[] {
  return model.sections.filter(s=>(!filter.family||filter.family===s.family)&&(!filter.status||filter.status===s.status))
    .map(s=>({...s,rows:filter.changesOnly||filter.unequalOnly?s.rows.filter(r=>(!filter.changesOnly||r.delta!==0)&&(!filter.unequalOnly||unequalObserved(s,r))):s.rows}))
    .filter(s=>filter.unequalOnly?!!(s.rows.length||s.siteChanges.length):!filter.changesOnly||s.rows.length||s.siteChanges.length||s.status==="coverage-changed"||s.status==="insufficient-evidence");
}
type DeskSummary = {format:"quantumsafe-review-summary";schemaVersion:"1.0";before:number;after:number;
  mode:DeskModel["mode"];restricted:boolean;reasons:string[];
  sections:{family:PolicyFamily;status:PolicyStatus;beforeCoverage:PolicySection["beforeCoverage"];afterCoverage:PolicySection["afterCoverage"];distributionRows:number;siteTransitionRows:number}[]};
const exact=(v:unknown,keys:string[]):v is Record<string,unknown>=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
  Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const count=(n:unknown):n is number=>typeof n==="number"&&Number.isSafeInteger(n)&&n>=0;
const has=<T>(domain:readonly T[],value:unknown):value is T=>domain.includes(value as T);
/** Independent closed summary wire reader, not a re-importable policy comparison. */
export function readDeskSummary(raw:unknown):DeskSummary|undefined {
  if(!exact(raw,["format","schemaVersion","before","after","mode","restricted","reasons","sections"])||
    raw.format!=="quantumsafe-review-summary"||raw.schemaVersion!=="1.0"||!count(raw.before)||!count(raw.after)||
    !has(modes,raw.mode)||typeof raw.restricted!=="boolean"||!Array.isArray(raw.reasons)||!Array.isArray(raw.sections)||
    raw.sections.length!==policyFamilies.length)return;
  const reasons=raw.reasons;
  if(reasons.length>comparisonReasons.length||JSON.stringify(comparisonReasons.filter(r=>reasons.includes(r)))!==JSON.stringify(reasons)||
    raw.restricted!==reasons.includes("restricted-input")||(raw.mode==="aggregate")!==comparisonReasons.slice(0,11).some(r=>reasons.includes(r)))return;
  let budget=0;
  for(const [i,section] of raw.sections.entries()){
    if(!exact(section,["family","status","beforeCoverage","afterCoverage","distributionRows","siteTransitionRows"])||
      section.family!==policyFamilies[i]||!has(policyStatuses,section.status)||!has(policyCoverages,section.beforeCoverage)||
      !has(policyCoverages,section.afterCoverage)||!count(section.distributionRows)||!count(section.siteTransitionRows)||
      section.distributionRows>POLICY_DISTINCT_LIMIT||section.siteTransitionRows>POLICY_DISTINCT_LIMIT||
      (budget+=section.distributionRows+section.siteTransitionRows)>POLICY_RESULT_LIMIT)return;
    const comparable=section.status==="observed-distribution-changed"||section.status==="comparable-distribution-unchanged";
    if((comparable&&reasons.some(r=>r==="different-project"||r==="different-rules-or-tool"||r==="different-evidence-profile"))||
      (comparable&&i>=2&&reasons.some(r=>r==="partial-before"||r==="partial-after"||r==="different-scan-configuration"||
        r==="unknown-evidence-profile"||r==="unmatched-source-scope"))||
      (section.beforeCoverage===section.afterCoverage&&section.beforeCoverage!=="complete"&&section.status==="coverage-changed")||
      (section.beforeCoverage==="unavailable"&&section.afterCoverage==="unavailable"&&section.distributionRows!==0)||
      (section.siteTransitionRows>0&&reasons.some(r=>r==="ambiguous-sites"||r==="unmatched-source-scope"))||
      (comparable&&(section.beforeCoverage!=="complete"||section.afterCoverage!=="complete"))||
      (section.beforeCoverage!==section.afterCoverage&&section.status!=="coverage-changed")||
      (section.siteTransitionRows>0&&(!comparable||raw.mode!=="sites"||i<2||section.distributionRows<2))||
      (section.status==="observed-distribution-changed"&&!section.distributionRows)||
      (raw.restricted&&(section.status!=="insufficient-evidence"||section.beforeCoverage!=="unavailable"||
       section.afterCoverage!=="unavailable"||section.distributionRows||section.siteTransitionRows)))return;
  }
  return raw as unknown as DeskSummary;
}
export function exportDesk(model:DeskModel):string {
  const summary={format:"quantumsafe-review-summary",schemaVersion:"1.0",before:model.before,after:model.after,
    mode:model.mode,restricted:model.restricted,reasons:[...model.reasons],sections:model.sections.map(s=>({family:s.family,
      status:s.status,beforeCoverage:s.beforeCoverage,afterCoverage:s.afterCoverage,distributionRows:s.rows.length,siteTransitionRows:s.siteChanges.length}))};
  if(!readDeskSummary(summary))throw new Error("Invalid review summary");
  return JSON.stringify(summary,null,2)+"\n";
}
