/** Closed source-only producer contract for typed Node/WebCrypto HMAC rules.
 * The proof is static, not execution, successful verification, or key material.
 * Consumers derive only fixed family/role metadata; never export source traces. */
type Family="HMAC-SHA256"|"HMAC-SHA384"|"HMAC-SHA512";
type MacRole="mac"|"mac-key-generation"|"mac-signing"|"mac-verification";
type KeyEvidence="unknown"|"configured"|"static-provenance";
type MacSource={family:Family;role:MacRole;keyEvidence:KeyEvidence};
const record=(v:unknown):v is Record<string,unknown>=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
export const isCanonicalHmacFamily=(v:unknown):v is Family=>v==="HMAC-SHA256"||v==="HMAC-SHA384"||v==="HMAC-SHA512";
export function readCanonicalJavascriptHmac(input:unknown):MacSource|undefined{
  if(!record(input)||!record(input.rule)||!record(input.dataFlow)||!record(input.sourceContext))return;
  const d=input.dataFlow,f=input.rule.name;
  if(!isCanonicalHmacFamily(f)||d.algorithm!==f||input.assessment!=="inventory-only"||
     input.sourceContext.kind!=="resolved-call"||d.algorithmStatus!=="known-family"||
     typeof d.conditional!=="boolean"||d.keySizeStatus!=="unverified"||d.keySizeBits!==undefined||
     !Array.isArray(d.evidence)||!d.evidence.length||d.evidence.length>40||
     !d.evidence.every(v=>record(v)&&typeof v.kind==="string"&&typeof v.line==="number"&&Number.isSafeInteger(v.line)&&v.line>0))return;
  const steps=d.evidence as Record<string,unknown>[];
  const has=(kind:string)=>steps.some(v=>v.kind===kind);
  if(!has("call")||has("webcrypto-digest-algorithm"))return;
  if(d.resolvedCallee==="node:crypto.createHmac"&&d.operation===undefined&&
    typeof d.method==="string"&&["bounded-javascript-static-bindings","bounded-javascript-interprocedural-flow","bounded-javascript-cross-module-flow"].includes(d.method))
    return {family:f,role:"mac",keyEvidence:"unknown"};
  if(f==="HMAC-SHA384"||d.method!=="bounded-javascript-static-bindings"||!has("webcrypto-hmac-algorithm"))return;
  if(d.resolvedCallee==="webcrypto.subtle.generateKey"&&d.operation==="symmetric-key-generation")
    return {family:f,role:"mac-key-generation",keyEvidence:"configured"};
  if(!has("webcrypto-hmac-key-provenance"))return;
  if(d.resolvedCallee==="webcrypto.subtle.sign"&&d.operation==="signing")
    return {family:f,role:"mac-signing",keyEvidence:"static-provenance"};
  if(d.resolvedCallee==="webcrypto.subtle.verify"&&d.operation==="verification")
    return {family:f,role:"mac-verification",keyEvidence:"static-provenance"};
}
