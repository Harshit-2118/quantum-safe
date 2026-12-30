/** Purpose-aware source evidence guidance, never a runtime or migration approval. */
import { isCanonicalHmacFamily, readCanonicalJavascriptHmac } from "./hmac-source-evidence";
import type {Finding} from "./crypto-rules";
export type FieldAdvice={
  evidence:"bound-operation"|"parsed-candidate"|"text-only";
  recommendation:"verify-context"|"purpose-supported"|"none";
  reason:"text-only"|"reference-only"|"purpose-unresolved"|"declared-body"|"digest-purpose"|"signature-purpose"|"encryption-purpose"|"derivation-purpose"|"key-purpose"|"authentication-purpose";
  guidance:string;runtimeEvidence:"not-collected";scoreCredit:0;
};
const obj=(x:unknown):x is Record<string,unknown>=>!!x&&typeof x==="object"&&!Array.isArray(x);
const noCall=new Set(["comment","docstring","import","import-alias","reference","string","call-argument","parameter-reference"]);
const knownMethod=/^(?:bounded-python-static-flow|bounded-python-(?:project|interprocedural|cross-module)-flow|python-declared-body-inventory|bounded-javascript-(?:static|source|interprocedural|cross-module)-flow|bounded-javascript-static-bindings|bounded-node-static-flow)$/;
const result=(evidence:FieldAdvice["evidence"],recommendation:FieldAdvice["recommendation"],reason:FieldAdvice["reason"],guidance:string):FieldAdvice=>
  ({evidence,recommendation,reason,guidance,runtimeEvidence:"not-collected",scoreCredit:0});
/** Only trusted scanner evidence fields are used. File names and source text
 * are deliberately not inputs to the purpose decision. */
export function auditFieldFinding(input:unknown):FieldAdvice{
  const finding=obj(input)?input:{},context=obj(finding.sourceContext)?finding.sourceContext:null;
  const flow=obj(finding.dataFlow)?finding.dataFlow:null;
  const kind=typeof context?.kind==="string"?context.kind:"";
  const rule=obj(finding.rule)?finding.rule:null;
  const bound=!!flow&&!!rule&&typeof flow.resolvedCallee==="string"&&
    /^(?:hashlib|hmac|cryptography|Crypto|Cryptodome|nacl|bcrypt|argon2|jwt|crypto|node:crypto|webcrypto|jose|ssl)\./.test(flow.resolvedCallee)&&
    typeof flow.algorithm==="string"&&flow.algorithm===rule.name&&typeof flow.method==="string"&&
    knownMethod.test(flow.method)&&Array.isArray(flow.evidence)&&flow.evidence.length>0&&
    flow.evidence.every(v=>obj(v)&&typeof v.kind==="string"&&typeof v.line==="number"&&Number.isSafeInteger(v.line)&&v.line>0);
  if(!bound){
    if(noCall.has(kind))return result("parsed-candidate","none","reference-only","This is a source reference or configuration, not a resolved operation. No migration is prescribed; locate any actual bound use separately.");
    if(kind)return result("parsed-candidate","verify-context","purpose-unresolved","Which documented provider and operation, if any, does this source occurrence represent? Confirm its binding and purpose before proposing a change.");
    return result("text-only","verify-context","text-only","Is this text a comment, example, configuration or actual API call? Parser and provider evidence are needed before assigning migration advice.");
  }
  if(flow!.method==="python-declared-body-inventory")return result("bound-operation","verify-context","declared-body","A documented API call is present in a declared body. Verify whether the body is invoked, who consumes the result, and whether it is a test; no change is prescribed.");
  const role=flow!.operation,callee=flow!.resolvedCallee as string,algorithmStatus=flow!.algorithmStatus;
  // Legacy WebCrypto HMAC rows use the digest rule name and the existing
  // operation enum. Only exact native algorithm and key-provenance evidence
  // can distinguish authentication from digital signatures. Never translate
  // a same-named method or unresolved key into signature migration advice.
  if(isCanonicalHmacFamily(flow!.algorithm)&&!/^hmac\.(?:new|digest)$/.test(callee)){
    const mac=readCanonicalJavascriptHmac(input);
    if(!mac)return result("parsed-candidate","verify-context","purpose-unresolved","The MAC family label conflicts with or lacks the closed source evidence. Verify provider, selector, key provenance and operation before assigning purpose.");
    return result("bound-operation","purpose-supported","authentication-purpose",mac.role==="mac"?
      "The bound Node HMAC initializer establishes a MAC role, not a standalone digest or digital signature. Verify the selected digest, key provenance, consuming protocol and any comparison; execution and authentication success are unverified.":
      "Review the HMAC key origin, digest selection, authentication purpose and consuming protocol. A static key generation, MAC or verification call is not digital-signature migration evidence or runtime protection.");
  }
  const webHash=flow!.algorithm==="SHA-256"||flow!.algorithm==="SHA-512";
  const hasTrace=(kind:string)=>(flow!.evidence as unknown[]).some(v=>obj(v)&&v.kind===kind);
  if(webHash&&/^webcrypto\.subtle\.(?:generateKey|sign|verify)$/.test(callee)){
    const exactRole=(callee==="webcrypto.subtle.generateKey"&&role==="symmetric-key-generation")||
      (callee==="webcrypto.subtle.sign"&&role==="signing")||(callee==="webcrypto.subtle.verify"&&role==="verification");
    const proven=exactRole&&algorithmStatus==="known-family"&&hasTrace("webcrypto-hmac-algorithm")&&
      (callee==="webcrypto.subtle.generateKey"||hasTrace("webcrypto-hmac-key-provenance"));
    return proven?result("bound-operation","purpose-supported","authentication-purpose","Review the HMAC key origin, digest selection, authentication purpose and consuming protocol. A static key generation, MAC or verification call is not digital-signature migration evidence or runtime protection."):
      result("bound-operation","verify-context","purpose-unresolved","The WebCrypto digest rule and callable name do not establish a MAC, digital signature or encryption role. Verify the key provenance and selected algorithm before proposing a change.");
  }
  if(webHash&&callee==="webcrypto.subtle.digest"&&hasTrace("webcrypto-digest-algorithm")&&algorithmStatus!=="unresolved-key-type")
    return result("bound-operation","verify-context","digest-purpose","Confirm the digest purpose and format compatibility, and whether the result is used for authentication, identifiers or a test. No replacement is prescribed without consumer evidence.");
  if(callee==="hashlib.file_digest")
    return result("bound-operation","purpose-supported","digest-purpose","The bound stream digest API selects a digest for file or file-like input. Verify the caller's stream and output consumer; integrity comparison and execution are not established.");
  if(callee==="hmac.digest"&&hasTrace("consumer-mac-comparison"))
    return result("bound-operation","purpose-supported","authentication-purpose","The source passes the MAC directly to a bound constant-time comparison API. Verify the expected tag's trust, the compared data and whether the comparison result is enforced; authentication success is unverified.");
  if((callee==="hashlib.pbkdf2_hmac"||callee==="hashlib.scrypt")&&hasTrace("consumer-aead-key"))
    return result("bound-operation","purpose-supported","derivation-purpose","The derived bytes are passed directly to a bound AEAD key constructor. Review the password or key source, salt, cost and configured key length; source configuration is not runtime protection.");
  if(callee==="node:crypto.createSign"&&role==="signature-configuration"||
     callee==="node:crypto.createVerify"&&role==="verification-configuration"){
    const verify=callee==="node:crypto.createVerify";
    const consumer=hasTrace(verify?"signature-verify-consumer":"signature-sign-consumer");
    return consumer?result("bound-operation","purpose-supported","signature-purpose",verify?
      "The bound verification initializer has a source-owned verify call on its receiver. Review the key identity, signed format and whether the verification result is enforced; execution and success are not established.":
      "The bound signing initializer has a source-owned sign call on its receiver. Review the key identity, signed format and consumers; execution and deployment are not established."):
      result("bound-operation","verify-context","signature-purpose","The bound API constructs a signature context. Locate an actual sign or verify consumer before assigning a migration; a constructor does not itself establish signature use.");
  }
  if(callee==="node:crypto.createHmac"&&flow!.algorithmStatus!=="unresolved-key-type"&&
     ["HMAC-MD5","HMAC-SHA1","HMAC-SHA256","HMAC-SHA384","HMAC-SHA512","SHA-256","SHA-512"].includes(flow!.algorithm as string)&&role===undefined)
    return result("bound-operation","purpose-supported","authentication-purpose","The bound Node HMAC initializer establishes a MAC role, not a standalone digest or digital signature. Verify the selected digest, key provenance, consuming protocol and any comparison; execution and authentication success are unverified.");
  if(role==="signing"||role==="verification"||role==="signature-configuration"||role==="verification-configuration")
    return result("bound-operation","purpose-supported","signature-purpose","Review the signature key identity, signing or verification responsibility, message format and consumers. If production use and migration requirements are independently established, evaluate a supported signature migration and compatibility tests.");
  if(role==="key-derivation"||role==="password-hashing"||role==="password-verification"||role==="salt-generation"||role==="rehash-check")
    return result("bound-operation","purpose-supported","derivation-purpose","Review whether this is password handling or other derivation, the documented provider, application inputs and consuming format. Confirm applicable policy before changing any configuration.");
  if(role==="encryption"||role==="decryption"||role==="aead-configuration"||role==="symmetric-key-generation")
    return result("bound-operation","purpose-supported","encryption-purpose","Confirm the bound encryption or decryption role, where key and initialization inputs originate, and whether the output is consumed by an authenticated protocol. Review test versus application use before proposing any change.");
  if(role==="key-generation")
    return result("bound-operation","verify-context","key-purpose","Is the generated key a fixture, signing key, or key-establishment key? Verify its consumers, applicable policy and runtime support before choosing a migration.");
  if(role==="token-encoding"||role==="token-decoding"||/^hmac\.(?:new|digest)$/.test(callee))
    return result("bound-operation","purpose-supported","authentication-purpose","Confirm the authentication or token purpose, algorithm selection and consuming components; a static call alone does not justify replacement or prove deployment protection.");
  if(/^hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|new)$/.test(callee)||/^cryptography\.hazmat\.primitives\.hashes\.[A-Za-z0-9]+$/.test(callee))
    return result("bound-operation","verify-context","digest-purpose","Is this digest a cache key, identifier, signature component, test fixture, or authenticator? Verify its purpose and format compatibility before proposing a replacement.");
  return result("bound-operation","verify-context","purpose-unresolved",algorithmStatus==="unresolved-key-type"?"The API is bound but the algorithm or key type is unresolved. Verify the selected parameter and consumers before proposing a change.":"Verify the operation's actual purpose and consumers; static inventory is not evidence of deployment protection.");
}
/** Change authored advice only; preserve findings, coordinates, assessment and score. */
export function applyFieldPurpose(finding:Finding):Finding{
  const advice=auditFieldFinding(finding);
  return {...finding,rule:{...finding.rule,recommendation:advice.guidance}};
}
