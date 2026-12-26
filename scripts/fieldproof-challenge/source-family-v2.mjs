// Versioned post-exposure source-family projection. Does not change public
// finding rule, scores, advice or operation enums. Receives trusted scanner
// rows, not arbitrary source input, and exports only the closed family label.
import { readCanonicalJavascriptHmac, isCanonicalHmacFamily } from "../../src/lib/hmac-source-evidence.ts";
const roles=Object.freeze({
 "webcrypto.subtle.generateKey":"symmetric-key-generation",
 "webcrypto.subtle.sign":"signing",
 "webcrypto.subtle.verify":"verification",
});
const hashes=Object.freeze({"SHA-256":"HMAC-SHA256","SHA-512":"HMAC-SHA512","HMAC-SHA256":"HMAC-SHA256","HMAC-SHA512":"HMAC-SHA512"});
export function projectSourceFamily(f){
 const legacy=f?.rule?.name??"unknown",d=f?.dataFlow;
 // A canonical typed label, unlike lexical SHA, requires a matching
 // producer contract. Preserve the old SHA projection and its exact guard;
 // reject forged canonical rows rather than falling back to the label alone.
 const canonical=isCanonicalHmacFamily(legacy);
 if(canonical && !["hmac.new","hmac.digest"].includes(d?.resolvedCallee))return readCanonicalJavascriptHmac(f)?.family??"unknown";
 const fallback=canonical?"unknown":legacy;
 if(!d||f.sourceContext?.kind!=="resolved-call"||!Object.hasOwn(hashes,legacy)||
    d.algorithm!==legacy||!Array.isArray(d.evidence)||!d.evidence.length||
    !d.evidence.every(e=>e&&typeof e.kind==="string"&&Number.isSafeInteger(e.line)&&e.line>0))return fallback;
 const has=k=>d.evidence.some(e=>e.kind===k);
 if(canonical&&["hmac.new","hmac.digest"].includes(d.resolvedCallee)&&has("call"))return legacy;
 if(d.method!=="bounded-javascript-static-bindings"||d.algorithmStatus!=="known-family"||
    !Object.hasOwn(roles,d.resolvedCallee)||roles[d.resolvedCallee]!==d.operation)return fallback;
 if(!has("call")||!has("webcrypto-hmac-algorithm")||
    (d.resolvedCallee!=="webcrypto.subtle.generateKey"&&!has("webcrypto-hmac-key-provenance")))return fallback;
 return hashes[legacy];
}
