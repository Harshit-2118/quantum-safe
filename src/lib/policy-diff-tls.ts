import {
  readTlsSourceObservation,readTlsSourceReport,readTlsSourceRestricted,
  TLS_SOURCE_CONSUMERS,TLS_SOURCE_ROLES,TLS_SOURCE_SETTINGS,TLS_SOURCE_CONFIDENCE,
  type TlsSourceSite,
} from "./source-tls-report";

export const TLS_POLICY_FAMILIES=["python-tls","node-tls"] as const;
type Family=typeof TLS_POLICY_FAMILIES[number];
const sites=["direct-or-uncalled","lexical-with-invocations","same-file-invocation","cross-file-invocation"] as const;
export const TLS_POLICY_CONTEXTS=sites.flatMap(site=>TLS_SOURCE_CONFIDENCE.map(confidence=>`${site}:${confidence}` as const));
type Fact={provider:string;operation:string;context:string;setting:string;value:string;count:number};
type Projection={family:Family;coverage:"complete"|"partial"|"unavailable";facts:Fact[]};
const keys=["provider","operation","context","setting","value"] as const;
const language=(family:Family)=>family==="python-tls"?"python":"node";
const textCompare=(a:string,b:string)=>a<b?-1:a>b?1:0;

/** Projection input is sourceTls only, not the enclosing inventory. */
export function projectTlsPolicy(source:unknown):Projection[]{
  const output:Projection[]=TLS_POLICY_FAMILIES.map(family=>({family,coverage:"unavailable",facts:[]}));
  if(source===undefined)return output;
  const report=readTlsSourceReport(source);
  if(!report){
    if(readTlsSourceRestricted(source))return output;
    throw new Error("Invalid static TLS evidence.");
  }
  for(const lane of output){
    const scope=report.coverage[language(lane.family)].mode;
    lane.coverage=scope==="bounded"?"complete":scope==="partial"?"partial":"unavailable";
  }
  const invokedProviders=new Set(report.observations.filter(r=>r.invocation).map(providerIdentity));
  const buckets:Record<Family,Map<string,Fact>>={"python-tls":new Map(),"node-tls":new Map()};
  for(const row of report.observations){
    const family:Family=row.consumer.startsWith("python.")?"python-tls":"node-tls";
    const site=row.invocation?(row.invocation.input===undefined?"same-file-invocation":"cross-file-invocation"):
      invokedProviders.has(providerIdentity(row))?"lexical-with-invocations":"direct-or-uncalled";
    const context=`${site}:${row.confidence}`;
    for(const {name:setting,value} of row.settings){
      const provider=row.consumer,operation=row.role;
      const id=JSON.stringify([provider,operation,context,setting,value]);
      const previous=buckets[family].get(id);
      if(previous)previous.count++;
      else buckets[family].set(id,{provider,operation,context,setting,value,count:1});
    }
  }
  for(const lane of output)
    lane.facts=[...buckets[lane.family].entries()].sort(([a],[b])=>textCompare(a,b)).map(([,row])=>row);
  return output;
}
function providerIdentity(row:TlsSourceSite):string{
  // Only within this one snapshot. This identity never crosses projection.
  return JSON.stringify([row.input,row.line,row.column,row.consumer]);
}

/** Ingress guard for an individual closed fact before envelope-specific counts. */
export function validTlsPolicyFact(family:string,raw:unknown):boolean{
  if(family!=="python-tls"&&family!=="node-tls"||!raw||typeof raw!=="object"||Array.isArray(raw))return false;
  const fact=raw as Record<string,unknown>;
  if(Object.keys(fact).length!==keys.length||keys.some(k=>!Object.hasOwn(fact,k))||
    typeof fact.provider!=="string"||!fact.provider.startsWith(language(family)+".")||
    !(TLS_POLICY_CONTEXTS as readonly unknown[]).includes(fact.context))return false;
  const confidence=(fact.context as string).endsWith(":high")?"high":"conditional";
  return !!readTlsSourceObservation({line:1,column:1,confidence,consumer:fact.provider,role:fact.operation,
    settings:[{name:fact.setting,value:fact.value}]});
}

const settingSchemas=Object.entries(TLS_SOURCE_SETTINGS).map(([name,values])=>({
  properties:{setting:{const:name},value:{enum:[...values]}},
}));
/** JSON Schema fragments for base fact objects; envelope fields are separate. */
export const tlsPolicyFactSchemas=Object.fromEntries(TLS_POLICY_FAMILIES.map(family=>[family,{
  type:"object",required:[...keys],additionalProperties:false,properties:{
    provider:{enum:TLS_SOURCE_CONSUMERS.filter(x=>x.startsWith(language(family)+"."))},
    operation:{enum:[...TLS_SOURCE_ROLES]},context:{enum:[...TLS_POLICY_CONTEXTS]},setting:{type:"string"},value:{type:"string"},
  },
  anyOf:settingSchemas,
}])) as Record<Family,object>;
