/** Closed, static-only evidence vocabulary. It contains no user text or key material.
 * A documented declaration is evidence about a callable, not runtime availability,
 * a verified implementation, deployment, standard conformance or protection. */
export const pqProviders=["node-crypto","python-cryptography","experimental","unknown"] as const;
export const pqProvenances=["documented","experimental","none"] as const;
export const pqFamilies=["ML-KEM","ML-DSA","SLH-DSA","hybrid","legacy","generic","unknown"] as const;
export const pqParameters=["unknown","ML-KEM-512","ML-KEM-768","ML-KEM-1024","ML-DSA-44","ML-DSA-65","ML-DSA-87",
 "SLH-DSA-SHA2-128s","SLH-DSA-SHA2-128f","SLH-DSA-SHA2-192s","SLH-DSA-SHA2-192f","SLH-DSA-SHA2-256s","SLH-DSA-SHA2-256f",
 "SLH-DSA-SHAKE-128s","SLH-DSA-SHAKE-128f","SLH-DSA-SHAKE-192s","SLH-DSA-SHAKE-192f","SLH-DSA-SHAKE-256s","SLH-DSA-SHAKE-256f"] as const;
export const pqOperations=["reference","configuration","key-generation","key-import","key-export","encapsulation","decapsulation","sign","verify","unknown"] as const;
export const pqStates=["text","import","configured","resolved","operation-unknown","ambiguous","unsupported"] as const;
export const pqReasons=["none","experimental-provider","unsupported-provider","unknown-algorithm","ambiguous-binding","unsupported-form","limit","unverified-text","missing-parser"] as const;
export const pqStatuses=["bounded","partial","failed","unsupported","unavailable"] as const;
export type PqFact={
 input:number;line:number;column:number;
 provider:typeof pqProviders[number];provenance:typeof pqProvenances[number];
 family:typeof pqFamilies[number];parameter:string;operation:typeof pqOperations[number];
 state:typeof pqStates[number];reason:typeof pqReasons[number];
};
export type PqWorkerResult={status:typeof pqStatuses[number];facts:PqFact[];reasons:string[]};
export type PqSource={path:string;source:string;input:number};
export const PQ_MAX_FILES=128;
export const PQ_MAX_SOURCE_BYTES=2*1024*1024;
export const PQ_MAX_FACTS=4096;
const pos=(v:unknown,max:number):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>0&&v<=max;
const exact=(v:unknown,keys:readonly string[]):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const has=<T>(d:readonly T[],v:unknown):v is T=>d.includes(v as T);
export function isPqFact(v:unknown):v is PqFact {
 if(!exact(v,["input","line","column","provider","provenance","family","parameter","operation","state","reason"])||
  !pos(v.input,PQ_MAX_FILES)||!pos(v.line,1_000_000)||!pos(v.column,1_000_000)||
  !has(pqProviders,v.provider)||!has(pqProvenances,v.provenance)||!has(pqFamilies,v.family)||!has(pqParameters,v.parameter)||
  !has(pqOperations,v.operation)||!has(pqStates,v.state)||!has(pqReasons,v.reason))return false;
 if(v.parameter!=="unknown"&&!v.parameter.startsWith(v.family+"-"))return false;
 if(v.provenance==="documented"&&v.provider!=="node-crypto"&&v.provider!=="python-cryptography")return false;
 // Exact provider declaration support. Unknown parameters may be retained as
 // unresolved evidence, but a documented spelling cannot name an undeclared set.
 if(v.provider==="python-cryptography"&&v.provenance==="documented"&&v.parameter!=="unknown"&&
   !["ML-KEM-768","ML-KEM-1024","ML-DSA-44","ML-DSA-65","ML-DSA-87"].includes(v.parameter))return false;
 if(v.provider==="python-cryptography"&&v.provenance==="documented"&&v.family==="SLH-DSA")return false;
 if(v.provenance==="experimental"&&v.provider!=="experimental")return false;
 if(v.provider==="experimental"&&v.provenance!=="experimental")return false;
 if(v.provenance==="none"&&v.state==="resolved")return false;
 if(v.state==="resolved"){
  if(v.reason!==(v.provenance==="experimental"?"experimental-provider":"none")||
     ["reference","configuration","unknown"].includes(v.operation)||!["ML-KEM","ML-DSA","SLH-DSA"].includes(v.family)||v.parameter==="unknown")return false;
  if(v.family==="ML-KEM"&&["sign","verify"].includes(v.operation))return false;
  if(v.provider==="node-crypto"&&["sign","verify"].includes(v.operation)&&v.family!=="ML-DSA")return false;
  if(v.family!=="ML-KEM"&&["encapsulation","decapsulation"].includes(v.operation))return false;
 }
 if(v.state==="text"&&(v.provenance!=="none"||v.operation!=="reference"||v.reason!=="unverified-text"))return false;
 if(v.state==="import"&&v.operation!=="reference")return false;
 if(v.state==="configured"&&v.operation!=="configuration")return false;
 return true;
}
export const pqFactKey=(v:PqFact)=>JSON.stringify([v.input,v.line,v.column,v.provider,v.provenance,v.family,v.parameter,v.operation,v.state,v.reason]);
/** Exact closed worker envelope; duplicate occurrences cannot inflate metrics. */
export function readPqWorkerResult(raw:unknown):PqWorkerResult|undefined {
 if(!exact(raw,["status","facts","reasons"])||!has(pqStatuses,raw.status)||!Array.isArray(raw.facts)||raw.facts.length>PQ_MAX_FACTS||
  !Array.isArray(raw.reasons)||raw.reasons.length>pqReasons.length||!raw.reasons.every(r=>has(pqReasons,r)&&r!=="none")||
  new Set(raw.reasons).size!==raw.reasons.length||!raw.facts.every(isPqFact))return;
 if((raw.status==="unavailable"||raw.status==="failed"||raw.status==="unsupported")&&raw.facts.length)return;
 if(["partial","unavailable","failed","unsupported"].includes(raw.status)&&!raw.reasons.length)return;
 if(new Set(raw.facts.map(pqFactKey)).size!==raw.facts.length)return;
 return raw as PqWorkerResult;
}
