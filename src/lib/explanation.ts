/** Pure projection of a validated comparison. Counts are observations, never migrations. */
import { readDeskSummary, unequalObserved, type DeskModel } from "./review-desk";
import { comparisonReasons, modes } from "./comparison-types";
import { policyFamilies, policyStatuses, policyCoverages, POLICY_DISTINCT_LIMIT, POLICY_RESULT_LIMIT,
  type PolicyFamily, type PolicySection, type PolicyRow, type SiteChange } from "./policy-diff-types";

export type ExplanationCounts = { distributionRows:number; unequalRows:number; unequalSettings:number;
  pairedTransitionRows:number; pairedSettings:number; unknownRows:number; omittedRows:number;
  unavailableRows:number; unmeasurableRows:number };
export type ExplanationFamily = ExplanationCounts & Pick<PolicySection,"family"|"status"|"beforeCoverage"|"afterCoverage">;
export type Explanation = ExplanationCounts & {format:"quantumsafe-explanation";schemaVersion:"1.0";
  inventoryBefore:number;inventoryAfter:number;mode:DeskModel["mode"];restricted:boolean;reasons:string[];
  comparableFamilies:number;changedFamilies:number;limitedFamilies:number;families:ExplanationFamily[]};
export type ExplanationGroup = Pick<PolicyRow,"provider"|"operation"|"context"|"setting"> & {
  family:PolicyFamily;unequalRows:PolicyRow[];pairedTransitions:SiteChange[];
};
const fields = ["distributionRows","unequalRows","unequalSettings","pairedTransitionRows","pairedSettings","unknownRows","omittedRows","unavailableRows","unmeasurableRows"] as const;
const zero=():ExplanationCounts=>({distributionRows:0,unequalRows:0,unequalSettings:0,pairedTransitionRows:0,pairedSettings:0,unknownRows:0,omittedRows:0,unavailableRows:0,unmeasurableRows:0});
const noSide=(s:PolicySection)=>s.beforeCoverage==="unavailable"||s.afterCoverage==="unavailable";
function descriptor(family:PolicyFamily,r:Pick<PolicyRow,"provider"|"operation"|"context"|"setting">):string{
  return JSON.stringify([family,r.provider,r.operation,r.context,r.setting]);
}
function grouped(s:PolicySection):ExplanationGroup[]{
  const map=new Map<string,ExplanationGroup>();
  function obtain(r:Pick<PolicyRow,"provider"|"operation"|"context"|"setting">){
    const key=descriptor(s.family,r);
    let g=map.get(key);
    if(!g){g={family:s.family,provider:r.provider,operation:r.operation,context:r.context,setting:r.setting,unequalRows:[],pairedTransitions:[]};map.set(key,g);}
    return g;
  }
  for(const r of s.rows)if(unequalObserved(s,r))obtain(r).unequalRows.push({...r});
  for(const r of s.siteChanges)obtain(r).pairedTransitions.push({...r});
  return [...map.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,g])=>g);
}
/** Opt-in local detailed evidence only; never part of count-only explanation or summary export. */
export function explainGroups(model:DeskModel):ExplanationGroup[]{return model.restricted?[]:model.sections.flatMap(grouped);}
function family(s:PolicySection):ExplanationFamily{
  const out={family:s.family,status:s.status,beforeCoverage:s.beforeCoverage,afterCoverage:s.afterCoverage,...zero()};
  out.distributionRows=s.rows.length;out.pairedTransitionRows=s.siteChanges.length;
  const unequal=new Set<string>(),paired=new Set<string>();
  for(const row of s.rows){
    if(unequalObserved(s,row)){out.unequalRows++;unequal.add(descriptor(s.family,row));}
    if(row.value==="unknown")out.unknownRows++;
    if(row.value==="omitted")out.omittedRows++;
    if(row.delta===null)out.unmeasurableRows++;
    if(noSide(s))out.unavailableRows++;
  }
  for(const row of s.siteChanges)paired.add(descriptor(s.family,row));
  out.unequalSettings=unequal.size;out.pairedSettings=paired.size;return out;
}
/** Only accept DeskModel returned by the validated reader/projection. */
export function explainDesk(model:DeskModel):Explanation{
  const families=model.sections.map(family), totals=zero();
  for(const f of families)for(const k of fields)totals[k]+=f[k];
  const comparableFamilies=families.filter(f=>comparable(f.status)).length;
  return {format:"quantumsafe-explanation",schemaVersion:"1.0",inventoryBefore:model.before,inventoryAfter:model.after,
    mode:model.mode,restricted:model.restricted,reasons:[...model.reasons],comparableFamilies,
    changedFamilies:families.filter(f=>f.status==="observed-distribution-changed").length,
    limitedFamilies:families.length-comparableFamilies,...totals,families};
}
const exact=(raw:unknown,keys:readonly string[]):raw is Record<string,unknown>=>raw!==null&&typeof raw==="object"&&!Array.isArray(raw)&&Object.keys(raw).length===keys.length&&keys.every(k=>Object.hasOwn(raw,k));
const count=(n:unknown,max=Number.MAX_SAFE_INTEGER):n is number=>typeof n==="number"&&Number.isSafeInteger(n)&&n>=0&&n<=max;
const has=<T>(v:readonly T[],x:unknown):x is T=>v.includes(x as T);
const comparable=(s:unknown)=>s==="observed-distribution-changed"||s==="comparable-distribution-unchanged";
const header=["format","schemaVersion","inventoryBefore","inventoryAfter","mode","restricted","reasons","comparableFamilies","changedFamilies","limitedFamilies","families",...fields];
const familyKeys=["family","status","beforeCoverage","afterCoverage",...fields];
function countsValid(v:Record<string,unknown>):v is Record<string,unknown>&ExplanationCounts{
  if(!fields.every(k=>count(v[k],POLICY_RESULT_LIMIT)))return false;
  const f=v as Record<string,unknown>&ExplanationCounts;
  return f.unequalRows<=f.distributionRows && f.unequalSettings<=f.unequalRows &&
    (f.unequalSettings===0)===(f.unequalRows===0) &&
    f.pairedSettings<=f.pairedTransitionRows && (f.pairedSettings===0)===(f.pairedTransitionRows===0) &&
    f.unknownRows+f.omittedRows<=f.distributionRows && f.unavailableRows<=f.unmeasurableRows &&
    f.unmeasurableRows<=f.distributionRows && f.unavailableRows+f.unequalRows<=f.distributionRows;
}
/** Closed count-only wire validation. Checks consistency, not authenticity of the source evidence. */
export function readExplanation(raw:unknown):Explanation|undefined{
  if(!exact(raw,header)||raw.format!=="quantumsafe-explanation"||raw.schemaVersion!=="1.0"||
     !count(raw.inventoryBefore)||!count(raw.inventoryAfter)||!has(modes,raw.mode)||typeof raw.restricted!=="boolean"||
     !Array.isArray(raw.reasons)||raw.reasons.length>comparisonReasons.length||!raw.reasons.every(r=>has(comparisonReasons,r))||
     !Array.isArray(raw.families)||raw.families.length!==policyFamilies.length||!countsValid(raw)||
     !count(raw.comparableFamilies,policyFamilies.length)||!count(raw.changedFamilies,policyFamilies.length)||
     !count(raw.limitedFamilies,policyFamilies.length))return;
  const sums=zero();let changed=0,comparableCount=0;
  const sections:Pick<ExplanationFamily,"family"|"status"|"beforeCoverage"|"afterCoverage"|"distributionRows"|"pairedTransitionRows">[]=[];
  for(const [i,f] of raw.families.entries()){
    if(!exact(f,familyKeys)||f.family!==policyFamilies[i]||!has(policyStatuses,f.status)||!has(policyCoverages,f.beforeCoverage)||!has(policyCoverages,f.afterCoverage)||!countsValid(f)||
       f.distributionRows>POLICY_DISTINCT_LIMIT||f.pairedTransitionRows>POLICY_DISTINCT_LIMIT)return;
    const comp=comparable(f.status),absent=f.beforeCoverage==="unavailable"||f.afterCoverage==="unavailable";
    if(f.unavailableRows!==(absent?f.distributionRows:0)||f.unmeasurableRows!==(comp?0:f.distributionRows)||
       (comp&&(f.status==="observed-distribution-changed")!==(f.unequalRows>0))||
       f.pairedSettings*2>f.distributionRows||f.unequalSettings>f.distributionRows)return;
    sections.push({family:policyFamilies[i],status:f.status,beforeCoverage:f.beforeCoverage,afterCoverage:f.afterCoverage,distributionRows:f.distributionRows,pairedTransitionRows:f.pairedTransitionRows});
    if(comp)comparableCount++;if(f.status==="observed-distribution-changed")changed++;
    for(const k of fields)sums[k]+=f[k];
  }
  if(fields.some(k=>raw[k]!==sums[k])||raw.changedFamilies!==changed||raw.comparableFamilies!==comparableCount||raw.limitedFamilies!==policyFamilies.length-comparableCount)return;
  const existing={format:"quantumsafe-review-summary",schemaVersion:"1.0",before:raw.inventoryBefore,after:raw.inventoryAfter,
    mode:raw.mode,restricted:raw.restricted,reasons:raw.reasons,sections:sections.map(({pairedTransitionRows,...s})=>({...s,siteTransitionRows:pairedTransitionRows}))};
  if(!readDeskSummary(existing))return;
  return raw as unknown as Explanation;
}
const int={type:"integer",minimum:0,maximum:POLICY_RESULT_LIMIT};
const closed=(properties:Record<string,unknown>)=>({type:"object",additionalProperties:false,required:Object.keys(properties),properties});
const counters=Object.fromEntries(fields.map(k=>[k,int]));
export const explanationSchema={
  $schema:"http://json-schema.org/draft-07/schema#",$id:"https://quantumsafe.invalid/schemas/explanation-1.0.schema.json",
  ...closed({format:{const:"quantumsafe-explanation"},schemaVersion:{const:"1.0"},
    inventoryBefore:{...int,maximum:Number.MAX_SAFE_INTEGER},inventoryAfter:{...int,maximum:Number.MAX_SAFE_INTEGER},
    mode:{enum:modes},restricted:{type:"boolean"},reasons:{type:"array",items:{enum:comparisonReasons},maxItems:comparisonReasons.length,uniqueItems:true},
    comparableFamilies:{...int,maximum:policyFamilies.length},changedFamilies:{...int,maximum:policyFamilies.length},limitedFamilies:{...int,maximum:policyFamilies.length},
    ...counters,families:{type:"array",minItems:policyFamilies.length,maxItems:policyFamilies.length,additionalItems:false,
      items:policyFamilies.map(f=>closed({family:{const:f},status:{enum:policyStatuses},beforeCoverage:{enum:policyCoverages},afterCoverage:{enum:policyCoverages},...counters}))}})
};
