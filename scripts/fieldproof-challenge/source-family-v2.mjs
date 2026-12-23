// Versioned post-exposure source-family projection. Does not change public
// finding rule, scores, advice or operation enums. Receives trusted scanner
// rows, not arbitrary source input, and exports only the closed family label.
const roles=Object.freeze({
 "webcrypto.subtle.generateKey":"symmetric-key-generation",
 "webcrypto.subtle.sign":"signing",
 "webcrypto.subtle.verify":"verification",
});
const hashes=Object.freeze({"SHA-256":"HMAC-SHA256","SHA-512":"HMAC-SHA512"});
export function projectSourceFamily(f){
 const legacy=f?.rule?.name??"unknown",d=f?.dataFlow;
 if(!d||f.sourceContext?.kind!=="resolved-call"||d.method!=="bounded-javascript-static-bindings"||
   !Object.hasOwn(hashes,legacy)||d.algorithm!==legacy||d.algorithmStatus!=="known-family"||
   !Object.hasOwn(roles,d.resolvedCallee)||roles[d.resolvedCallee]!==d.operation||
   !Array.isArray(d.evidence)||!d.evidence.every(e=>e&&typeof e.kind==="string"&&Number.isSafeInteger(e.line)&&e.line>0))return legacy;
 const has=k=>d.evidence.some(e=>e.kind===k);
 if(!has("call")||!has("webcrypto-hmac-algorithm")||
    (d.resolvedCallee!=="webcrypto.subtle.generateKey"&&!has("webcrypto-hmac-key-provenance")))return legacy;
 return hashes[legacy];
}
