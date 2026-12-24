import {detailFamilyOk} from "./advanced-classical";
/** Typed consumer for opt-in advanced source inventory, never runtime evidence. */
export type AdvancedLanguage="python"|"javascript"|"typescript"|"java"|"go"|"config"|"other";
export type AdvancedEvidence="bound-call"|"conditional-call"|"declaration"|"configured"|"mention"|"unknown";
export type Site={ordinal:number;line:number;column:number}|null;
type Base={id:string};
export type AdvancedComponent=
 | Base&{kind:"algorithm";family:string;parameter:string|null}
 | Base&{kind:"provider";provider:string}
 | Base&{kind:"library";library:string;version:null}
 | Base&{kind:"operation";operation:string;family:string;parameter:string|null;provider:string;evidence:AdvancedEvidence;reason:string|null;context:string;policy:{consumer:string;setting:string;value:string}|null;detail:{kind:string;[key:string]:unknown}|null;protocolDetail:{kind:string;[key:string]:unknown}|null;position:Site;language:AdvancedLanguage}
 | Base&{kind:"key";position:Site;role:"public"|"private"|"symmetric"|"unknown";origin:string}
 | Base&{kind:"certificate";position:Site;role:string;publicKeyFamily:string;signatureFamily:string;usage:string[]}
 | Base&{kind:"protocol";name:string;endpointRole:string}
 | Base&{kind:"service";ordinal:number|null}
 | Base&{kind:"configuration";source:string;position:Site}
 | Base&{kind:"source";language:AdvancedLanguage;position:Site};
export type AdvancedInventory={version:1;kind:"quantumsafe-advanced-inventory";disclosure:"local"|"restricted";sourceIdentity:string|null;status:"complete"|"partial";coverage:Array<{ordinal:number;language:AdvancedLanguage;status:"parsed"|"partial"|"unavailable"|"unsupported"|"rejected";reason:string|null}>;components:AdvancedComponent[];relationships:Array<{from:string;type:string;to:string}>;deploymentEvidence:"not-collected";humanReview:"pending";score:null};
export type NativeCbom={version:1;kind:"quantumsafe-native-cbom";inventory:AdvancedInventory;interop:{cycloneDX:"not-claimed";unmapped:string[]}};
/** Ajv provides the closed shape. Graph invariants are intentionally extra. */
type ShapeValidator=(value:unknown)=>boolean;
export function readAdvancedInventory(value:unknown,shape:ShapeValidator):AdvancedInventory {
 if(!shape(value))throw Error("invalid advanced inventory schema");
 const x=value as AdvancedInventory, by=new Map<string,AdvancedComponent>(),counts=new Map<string,number>();
 const expected=x.coverage.length>0&&x.coverage.every(c=>c.status==="parsed")?"complete":"partial";
 if(x.status!==expected||x.coverage.some((c,i)=>c.ordinal!==i+1||(c.status==="parsed")!==(c.reason===null)))throw Error("coverage contradiction");
 const unique=new Set<string>();
 // Canonicalize nested objects as well as top-level attrs: JSON property
 // order cannot make an otherwise identical local source site distinct.
 function key(o:unknown):string {
  if(Array.isArray(o))return "["+o.map(key).join(",")+"]";
  if(o!==null&&typeof o==="object")return "{"+Object.entries(o).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>JSON.stringify(k)+":"+key(v)).join(",")+"}";
  return JSON.stringify(o);
 }
 const legal:Record<string,[string[],string[]]>={
 "implements":[["provider"],["algorithm"]],"invokes":[["source"],["operation"]],"records":[["source"],["operation"]],"uses-algorithm":[["operation"],["algorithm"]],"references-algorithm":[["operation"],["algorithm"]],"uses-provider":[["operation"],["provider"]],"references-provider":[["operation"],["provider"]],"uses-library":[["operation"],["library"]],"references-library":[["operation"],["library"]],"creates":[["operation"],["key","certificate"]],"produces-handle":[["operation"],["key"]],"references-key":[["operation"],["key"]],"references-certificate":[["operation"],["certificate"]],"consumes":[["operation"],["key","certificate"]],"wraps":[["operation"],["key"]],"configured-by":[["operation","protocol","key"],["configuration"]],"uses-protocol":[["service","operation"],["protocol"]],"certificate-for":[["certificate"],["protocol","service"]],"supersedes":[["key","certificate","configuration"],["key","certificate","configuration"]],"subject-key":[["certificate"],["key"]],"issued-by":[["certificate"],["certificate"]]};
 const local=x.disclosure==="local";if(!local&&x.sourceIdentity!==null)throw Error("source identity disclosure");
 for(let i=0;i<x.components.length;i++){
  const r=x.components[i],{id,...rest}=r;
  if(id!==`c${String(i+1).padStart(5,"0")}`||by.has(id))throw Error("component identity");
  if("position"in r){if(local?!r.position:r.position!==null)throw Error("position disclosure");if(r.position){const c=x.coverage[r.position.ordinal-1];if(!c||!["parsed","partial"].includes(c.status)||"language"in r&&r.language!==c.language)throw Error("position coverage");}}
  if(r.kind==="service"&&(local?(r.ordinal===null||!x.coverage[r.ordinal-1]||!["parsed","partial"].includes(x.coverage[r.ordinal-1].status)):r.ordinal!==null))throw Error("service disclosure");
  if(r.kind==="operation"&&((r.detail!==null&&(!detailFamilyOk(r.family,r.operation,r.detail)||!["bound-call","conditional-call","configured","unknown"].includes(r.evidence)))||(r.policy!==null&&(r.family!=="TLS"||!["configured","conditional-call","unknown"].includes(r.evidence)))||r.evidence==="unknown"&&r.reason===null||["bound-call","conditional-call"].includes(r.evidence)&&(r.provider==="unknown"||r.family==="unknown"||["reference","unknown","configuration","dependency"].includes(r.operation))))throw Error("evidence contradiction");
  if(r.kind==="operation"&&r.detail?.kind==="key-lifecycle-request"&&r.provider!=="python-boto3-kms")throw Error("lifecycle provider contradiction");
  if((r.kind==="source"||r.kind==="operation")&&!x.coverage.some(c=>c.language===r.language&&["parsed","partial"].includes(c.status)))throw Error("unsupported source coverage");
  if((r.kind==="algorithm"||r.kind==="operation")&&r.parameter!==null&&!((["ML-KEM","ML-DSA","SLH-DSA","AES","RSA"].includes(r.family)&&r.parameter.startsWith(r.family+"-"))||r.family==="TLS"&&["TLS1.2","TLS1.3","X25519MLKEM768"].includes(r.parameter)))throw Error("family parameter mismatch");
  if(r.kind==="operation"&&r.protocolDetail!==null){
   const d=r.protocolDetail,k=d.kind;let ok=false;
   if(k==="policy-declaration"&&Array.isArray(d.configuredGroups)&&Array.isArray(d.disabledGroups)){
    const a=d.configuredGroups,b=d.disabledGroups,known=(v:unknown[])=>v.filter(x=>x!=="unknown");
    const distinct=[a,b].every(v=>new Set(known(v)).size===known(v).length);
    const conflict=a.some(v=>v!=="unknown"&&b.includes(v))||d.minVersion==="TLS1.3"&&d.maxVersion==="TLS1.2"||a.includes("X25519MLKEM768")&&d.maxVersion==="TLS1.2";
    const incomplete=conflict||d.groupMode==="explicit"&&!a.length&&!b.length||a.includes("unknown")||b.includes("unknown")||d.groupMode==="unknown"||d.override!=="none"||d.scope==="unknown"||d.role==="unknown"||d.minVersion==="unknown"||d.maxVersion==="unknown";
    const parameters=[d.minVersion,d.maxVersion,a.includes("X25519MLKEM768")?"X25519MLKEM768":null].filter(v=>["TLS1.2","TLS1.3","X25519MLKEM768"].includes(String(v)));
    ok=distinct&&(d.groupMode==="explicit"||!a.length&&!b.length)&&d.state===(conflict?"conflicting":incomplete?"partial":"declared")&&r.family==="TLS"&&r.operation==="configuration"&&(parameters.length?parameters.includes(r.parameter):r.parameter===null)&&(r.evidence==="configured")===(d.state==="declared");
   }else if(k==="hop-declaration"){
    const transport=d.transport,family=transport==="TLS"?"TLS":transport==="HTTP"?"HTTP (no TLS)":"unknown";
    const incomplete=d.from==="unknown"||d.to==="unknown"||transport==="unknown"||transport==="redirect";
    ok=r.family===family&&r.parameter===null&&r.operation==="configuration"&&d.state===(incomplete?"partial":"declared")&&(r.evidence==="configured")===(d.state==="declared");
   }else if(k==="certificate-declaration"&&Array.isArray(d.usage)&&Array.isArray(d.extendedUsage)&&d.validation&&typeof d.validation==="object"){
    const ordered=(v:unknown[])=>v.every((x,i)=>typeof x==="string"&&(i===0||String(v[i-1])<x));
    const incomplete=d.role==="unknown"||d.publicKeyFamily==="unknown"||d.signatureFamily==="unknown"||d.usage.includes("unknown")||d.extendedUsage.includes("unknown")||d.validity==="unknown"||Object.values(d.validation).includes("unknown")||d.issuerIndex===null&&d.chainIndex!==null&&!["root","request"].includes(String(d.role));
    ok=ordered(d.usage)&&ordered(d.extendedUsage)&&(d.issuerIndex===null||d.issuerIndex!==d.chainIndex||d.role==="root")&&r.family==="certificate"&&r.parameter===null&&r.operation===(d.role==="request"?"certificate-request":"configuration")&&(r.evidence==="configured")===!incomplete;
   }
   if(r.provider!=="source-analyzer"||!["configured","unknown"].includes(r.evidence)||!ok)throw Error("protocol detail mismatch");
  }
  const token=key(rest);if((local||["algorithm","provider","library","protocol"].includes(r.kind))&&unique.has(token))throw Error("duplicate component");unique.add(token);by.set(id,r);
 }
 const supported=new Set(x.components.filter((r):r is Extract<AdvancedComponent,{kind:"operation"}>=>r.kind==="operation"&&["bound-call","conditional-call"].includes(r.evidence)&&r.family!=="unknown"&&r.provider!=="unknown").map(r=>JSON.stringify([r.provider,r.family,r.parameter])));
 const seen=new Set<string>(),lineage=new Map<string,string[]>(),adjacent=new Map<string,string[]>(),indeg=new Map([...by.keys()].map(k=>[k,0]));
 let prior="";
 const inc=(id:string,rel:string)=>{const k=id+"\0"+rel;counts.set(k,(counts.get(k)??0)+1);};
 for(const e of x.relationships){
  const a=by.get(e.from),b=by.get(e.to),k=[e.from,e.type,e.to].join("\0"),rule=legal[e.type];
  if(!a||!b||a.id===b.id||!rule||!rule[0].includes(a.kind)||!rule[1].includes(b.kind)||seen.has(k)||k<prior)throw Error("relationship integrity");
  seen.add(k);prior=k;
  const left=adjacent.get(a.id)??[],right=adjacent.get(b.id)??[];left.push(b.id);right.push(a.id);adjacent.set(a.id,left);adjacent.set(b.id,right);
  if(["invokes","records"].includes(e.type)){if(a.kind!=="source"||b.kind!=="operation"||a.language!==b.language||local&&(!a.position||!b.position||a.position.ordinal!==b.position.ordinal||a.position.line!==b.position.line||a.position.column!==b.position.column)||(e.type==="invokes")!==["bound-call","conditional-call"].includes(b.evidence))throw Error("source mismatch");inc(b.id,"source");}
  if(["uses-algorithm","references-algorithm"].includes(e.type)){if(a.kind!=="operation"||b.kind!=="algorithm"||a.family!==b.family||a.parameter!==b.parameter||(e.type==="uses-algorithm")!==["bound-call","conditional-call"].includes(a.evidence))throw Error("algorithm mismatch");inc(a.id,"algorithm");}
  if(["uses-provider","references-provider"].includes(e.type)){if(a.kind!=="operation"||b.kind!=="provider"||a.provider!==b.provider||(e.type==="uses-provider")!==["bound-call","conditional-call"].includes(a.evidence))throw Error("provider mismatch");inc(a.id,"provider");}
  if(["uses-library","references-library"].includes(e.type)){
   if(a.kind!=="operation"||b.kind!=="library"||(e.type==="uses-library")!==["bound-call","conditional-call"].includes(a.evidence)||e.type==="uses-library"&&b.library!==a.provider)throw Error("edge evidence or library authority contradiction");
   inc(a.id,"library");
  }
  if(e.type==="configured-by"&&a.kind==="operation"){
   if(b.kind!=="configuration"||local&&key(a.position)!==key(b.position))throw Error("configuration site mismatch");
   inc(a.id,"configuration");
  }
  if(["creates","produces-handle","consumes","wraps"].includes(e.type)){
   if(a.kind!=="operation"||!["bound-call","conditional-call"].includes(a.evidence))throw Error("key evidence contradiction");
   const keyUses=["encryption","decryption","encrypt","decrypt","sign","verify","signing","verification","encapsulation","decapsulation","key-agreement","key-agreement-phase","mac","mac-signing","mac-verification","key-export","certificate-sign","certificate-request","rotate","activate","deactivate","revoke","archive","restore","delete-request","destroy","rotation-policy","rotation-policy-disable","cancel-delete-request","key-write","unwrap","initialize","password-hashing","password-verification","validate"];
   const allowed=e.type==="creates"?(b.kind==="key"?["key-generation","symmetric-key-generation","mac-key-generation","create"]:b.kind==="certificate"?["certificate-sign"]:[]):e.type==="produces-handle"?(b.kind==="key"?["key-import","public-key-import","private-key-import","public-key","key-derivation","key-handle"]:[]):e.type==="wraps"?(b.kind==="key"?["wrap"]:[]):b.kind==="key"?keyUses:b.kind==="certificate"?["certificate-parse","certificate-load","certificate-request","validate","verification","verify","certificate-sign"]:[];
   if(!allowed.includes(a.operation))throw Error("key/certificate role contradiction");
   if(["creates","produces-handle"].includes(e.type)){if(local&&(!a.position||!("position"in b)||!b.position||a.position.ordinal!==b.position.ordinal||a.position.line!==b.position.line||a.position.column!==b.position.column))throw Error("output handle site mismatch");if(e.type==="creates"&&b.kind==="key"&&!["generated","provider-managed"].includes(b.origin))throw Error("key creation origin contradiction");}
  }
  if(e.type==="implements"&&(a.kind!=="provider"||b.kind!=="algorithm"||!supported.has(JSON.stringify([a.provider,b.family,b.parameter]))))throw Error("unsupported implementation link");
  if(e.type==="supersedes"&&a.kind!==b.kind)throw Error("lineage kind mismatch");
  if(["supersedes","issued-by"].includes(e.type)){const links=lineage.get(a.id)??[];links.push(b.id);lineage.set(a.id,links);indeg.set(b.id,(indeg.get(b.id)??0)+1);}
 }
 const queue=[...indeg].filter(([,n])=>n===0).map(([id])=>id);let n=0;while(n<queue.length){for(const v of lineage.get(queue[n++])??[]){const d=(indeg.get(v)??1)-1;indeg.set(v,d);if(!d)queue.push(v);}}
 if(queue.length!==by.size)throw Error("lineage cycle");
 for(const r of x.components)if(r.kind==="operation"){
  if(["source","algorithm","provider"].some(rel=>counts.get(r.id+"\0"+rel)!==1))throw Error("operation edge closure");
  if(["library","configuration"].some(rel=>(counts.get(r.id+"\0"+rel)??0)>1))throw Error("operation supplemental edge cardinality");
 }
 // A service-only node is allowed; other evidence must reach an operation.
 const reached=new Set(x.components.filter(r=>r.kind==="operation").map(r=>r.id)),linked=[...reached];
 for(let i=0;i<linked.length;i++)for(const v of adjacent.get(linked[i])??[])if(!reached.has(v)){reached.add(v);linked.push(v);}
 if(x.components.some(r=>r.kind!=="service"&&!reached.has(r.id)))throw Error("orphan evidence component");
 return x;
}
export function readNativeCbom(value:unknown,cbomShape:ShapeValidator,inventoryShape:ShapeValidator):NativeCbom{
 if(!cbomShape(value))throw Error("invalid native CBOM schema");const x=value as NativeCbom;readAdvancedInventory(x.inventory,inventoryShape);return x;
}
