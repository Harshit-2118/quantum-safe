import { comparisonSchema, readComparison } from "./comparison-contract";
import { tlsPolicyFactSchemas, validTlsPolicyFact } from "./policy-diff-tls";
import { providerPolicyFactSchemas, validProviderPolicyFact } from "./provider-policy-contract";
import { factKey, siteKey, policyFamilies, policyCoverages, policyStatuses, POLICY_COUNT_LIMIT, POLICY_DISTINCT_LIMIT,
  POLICY_RESULT_LIMIT, type PolicyFamily, type PolicyFact, type SiteChange, type PolicyDiff, type PolicySection } from "./policy-diff-types";

const record = (v:unknown):v is Record<string,unknown> => typeof v==="object" && v!==null && !Array.isArray(v);
const has = <T>(values:readonly T[],v:unknown):v is T => values.includes(v as T);
const exact = (v:unknown,keys:readonly string[]):v is Record<string,unknown> =>
  record(v) && Object.keys(v).length===keys.length && keys.every(k=>Object.hasOwn(v,k));
const factKeys=["provider","operation","context","setting","value"] as const;
const rowKeys=[...factKeys,"before","after","delta"] as const;
const siteKeys=["provider","operation","context","setting","beforeValue","afterValue","count"] as const;
const sectionKeys=["family","status","beforeCoverage","afterCoverage","rows","siteChanges"] as const;
const isTls=(family:PolicyFamily)=>family==="python-tls" || family==="node-tls";
const valid=(family:PolicyFamily,fact:unknown)=>isTls(family)?validTlsPolicyFact(family,fact):validProviderPolicyFact(family,fact);
const count=(value:unknown):value is number=>typeof value==="number"&&Number.isSafeInteger(value)&&value>=0&&value<=POLICY_COUNT_LIMIT;
const comparableStatus=(value:unknown)=>value==="observed-distribution-changed"||value==="comparable-distribution-unchanged";

/** Closed reader validates recognized facts, available sides, ordering, arithmetic, and provenance limits. */
export function readPolicyDiff(raw:unknown):PolicyDiff|undefined {
  if (!exact(raw,["schemaVersion","format","inventory","sections"]) || raw.schemaVersion!=="2.0" ||
      raw.format!=="quantumsafe-policy-diff" || !Array.isArray(raw.sections) || raw.sections.length!==policyFamilies.length) return;
  const inventory=readComparison(raw.inventory);
  if (!inventory) return;
  const restricted=inventory.reasons.includes("restricted-input");
  let budget=0;
  for (const [i,section] of raw.sections.entries()) {
    const family=policyFamilies[i];
    if (!exact(section, sectionKeys) || section.family!==family || !has(policyCoverages,section.beforeCoverage) ||
        !has(policyCoverages,section.afterCoverage) || !has(policyStatuses,section.status) ||
        !Array.isArray(section.rows) || section.rows.length>POLICY_DISTINCT_LIMIT ||
        !Array.isArray(section.siteChanges) || section.siteChanges.length>POLICY_DISTINCT_LIMIT || (budget+=section.rows.length+section.siteChanges.length)>POLICY_RESULT_LIMIT) return;
    if (restricted && (section.status!=="insufficient-evidence" || section.beforeCoverage!=="unavailable" ||
        section.afterCoverage!=="unavailable" || section.rows.length || section.siteChanges.length)) return;
    const comparable=comparableStatus(section.status);
    if (comparable && (section.beforeCoverage!=="complete" || section.afterCoverage!=="complete" ||
        inventory.reasons.some(reason=>reason==="different-project"||reason==="different-rules-or-tool"||reason==="different-evidence-profile"))) return;
    if (section.beforeCoverage!==section.afterCoverage && section.status!=="coverage-changed") return;
    if (section.beforeCoverage===section.afterCoverage && section.beforeCoverage!=="complete" && section.status==="coverage-changed") return;
    if (comparable && !isTls(family) && (inventory.before.incomplete || inventory.after.incomplete ||
        inventory.before.filesScanned!==inventory.after.filesScanned || inventory.reasons.includes("different-scan-configuration") ||
        inventory.reasons.includes("unknown-evidence-profile") || inventory.reasons.includes("unmatched-source-scope"))) return;
    if (section.siteChanges.length && (!comparable || isTls(family) || inventory.mode!=="sites" || !(inventory.counts.changedEvidence + inventory.counts.persisted) ||
        inventory.reasons.includes("ambiguous-sites") || inventory.reasons.includes("unmatched-source-scope"))) return;
    let previous="", difference=false;
    const totals=new Map<string,{before:number;after:number}>();
    for (const entry of section.rows) {
      if (!exact(entry,rowKeys)) return;
      const {before,after,delta,...fact}=entry;
      if (!valid(family,fact) || !count(before) || !count(after) || (!before && !after) ||
          (section.beforeCoverage==="unavailable" && before!==0) || (section.afterCoverage==="unavailable" && after!==0) ||
          delta!==(comparable ? after-before : null)) return;
      const key=factKey(fact as PolicyFact);
      if (key<=previous) return;
      previous=key;
      totals.set(key,{before,after});
      difference ||= delta!==null && delta!==0;
    }
    if ((section.status==="observed-distribution-changed")!==difference) return;
    previous="";
    const transitionsBySetting=new Map<string,number>();
    const pairedSites=inventory.counts.changedEvidence+inventory.counts.persisted;
    for (const entry of section.siteChanges) {
      if (!exact(entry,siteKeys)) return;
      const {beforeValue,afterValue,count:multiplicity,...descriptor}=entry;
      const first={...descriptor,value:beforeValue}, second={...descriptor,value:afterValue};
      if (!count(multiplicity) || multiplicity===0 || beforeValue===afterValue ||
          !valid(family,first) || !valid(family,second)) return;
      const old=totals.get(factKey(first as PolicyFact)), next=totals.get(factKey(second as PolicyFact));
      if (!old || !next || old.before<multiplicity || next.after<multiplicity) return;
      old.before-=multiplicity;next.after-=multiplicity;
      // A matched inventory site contributes at most one transition for a
      // particular descriptor (across all old/new values).
      const descriptorKey=JSON.stringify([descriptor.provider,descriptor.operation,descriptor.context,descriptor.setting]);
      const n=(transitionsBySetting.get(descriptorKey)??0)+multiplicity;
      if(n>pairedSites)return;
      transitionsBySetting.set(descriptorKey,n);
      const key=siteKey(entry as SiteChange);
      if (key<=previous) return;
      previous=key;
    }
  }
  return {...raw,inventory,sections:raw.sections as PolicySection[]} as PolicyDiff;
}

type Schema=Record<string,unknown>;
const int={type:"integer",minimum:0,maximum:POLICY_COUNT_LIMIT};
const positive={...int,minimum:1};
const delta={anyOf:[{...int,minimum:-POLICY_COUNT_LIMIT},{type:"null"}]};
const closed=(properties:Schema)=>({type:"object",required:Object.keys(properties),additionalProperties:false,properties});
const fragments={...tlsPolicyFactSchemas,...providerPolicyFactSchemas};
function swapValue(schema:unknown,key:string):unknown {
  if (Array.isArray(schema)) return schema.map(item=>swapValue(item,key));
  if (!record(schema)) return schema;
  // This transforms only our bundled schema definitions; never traverse input data.
  return Object.fromEntries(Object.entries(schema).map(([field,value])=>[
    field==="value"?key:field, field==="required" && Array.isArray(value) ? value.map(entry=>entry==="value"?key:entry) : swapValue(value,key),
  ]));
}
function rowSchema(family:PolicyFamily){
  const base=fragments[family] as Schema;
  return {...base,...closed({...base.properties as Schema,before:int,after:int,delta})};
}
function siteSchema(family:PolicyFamily){
  const base=fragments[family] as Schema;
  const before=swapValue(base,"beforeValue") as Schema, after=swapValue(base,"afterValue") as Schema;
  const {type:_1,properties:first,required:_2,additionalProperties:_3,...beforeRules}=before;
  const {type:_4,properties:second,required:_5,additionalProperties:_6,...afterRules}=after;
  return {...closed({...first as Schema,...second as Schema,count:positive}),
    allOf:[beforeRules,afterRules]};
}
const {$id:_id,$schema:_schema,...embeddedV1}=comparisonSchema;
export const policyDiffSchema={
  $schema:"http://json-schema.org/draft-07/schema#",$id:"https://quantumsafe.invalid/schemas/policy-diff-2.0.schema.json",
  ...closed({schemaVersion:{const:"2.0"},format:{const:"quantumsafe-policy-diff"},inventory:embeddedV1,
    sections:{type:"array",minItems:policyFamilies.length,maxItems:policyFamilies.length,additionalItems:false,
      items:policyFamilies.map(family=>closed({family:{const:family},status:{enum:policyStatuses},
        beforeCoverage:{enum:policyCoverages},afterCoverage:{enum:policyCoverages},
        rows:{type:"array",maxItems:POLICY_DISTINCT_LIMIT,items:rowSchema(family)},
        siteChanges:isTls(family)?{type:"array",maxItems:0}:{type:"array",maxItems:POLICY_DISTINCT_LIMIT,items:siteSchema(family)}}))}}),
};
