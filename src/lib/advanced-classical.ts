import { isCanonicalHmacFamily, readCanonicalJavascriptHmac } from "./hmac-source-evidence";
/** Project scanner-owned bound evidence to a closed, data-minimal classical
 * inventory detail. Never consume target code, raw matched text, key/token
 * material, identifiers, URLs, user strings, or free-text warnings. */
import {readAesEvidence} from "./aes-evidence";
export type ClassicalDetail = Record<string,unknown>&{kind:"aes"|"kdf"|"password"|"jwt"|"digest"|"symmetric"};
type Projection={family?:string;operation?:string;detail:ClassicalDetail};
const object=(v:unknown):v is Record<string,unknown>=>Boolean(v&&typeof v==="object"&&!Array.isArray(v));
const integer=(v:unknown):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>=-2147483648&&v<=2147483647;
const member=(values:readonly string[],v:unknown):v is string=>typeof v==="string"&&values.includes(v);
const KDF=["PBKDF2 API","HKDF API","scrypt API"],PASSWORD=["bcrypt API","Argon2 API"];
const DIGESTS=["MD5","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512","SHA3-224","SHA3-256","SHA3-384","SHA3-512","SHAKE128","SHAKE256","BLAKE2b","BLAKE2s"];
const MACS=["HMAC-MD5","HMAC-SHA1","HMAC-SHA224","HMAC-SHA256","HMAC-SHA384","HMAC-SHA512"];
const KDF_DIGESTS=["sha1","sha224","sha256","sha384","sha512","sha3224","sha3256","sha3384","sha3512","md5"];
const JWT_ALGS=["none","HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","ES256K","EdDSA"];
const CLAIMS=["exp","nbf","iat","aud","iss","sub","jti"];
const FLAG=["enabled","disabled","unknown","omitted"],SEL=["explicit","unknown","omitted"];
const takeNumbers=(value:Record<string,unknown>,keys:readonly string[],out:Record<string,unknown>)=>{for(const key of keys)if(integer(value[key]))out[key]=value[key];};
const copyEnum=(v:Record<string,unknown>,k:string,allowed:readonly string[],o:Record<string,unknown>)=>{if(member(allowed,v[k]))o[k]=v[k];};
function safeNames(input:unknown,allowed:readonly string[],status:unknown):{names:string[];selection:string}{
 const values=Array.isArray(input)&&input.length<=32?input:[];
 const valid=Array.isArray(input)&&input.length<=32&&values.every(v=>member(allowed,v));
 return {names:[...new Set(values.filter(v=>member(allowed,v)))].sort(),selection:member(SEL,status)&&valid&&!(status==="omitted"&&values.length)?status:"unknown"};
}
export function projectAdvancedClassical(input:unknown):Projection|null{
 if(!object(input)||!object(input.dataFlow)||!object(input.rule))return null;
 const d=input.dataFlow,c=d.resolvedCallee,f=d.algorithm,op=d.operation;
 if(typeof c!=="string"||c.length>180||typeof f!=="string"||input.rule.name!==f||!Array.isArray(d.evidence)||!d.evidence.length||d.evidence.length>40)return null;
 // Evidence is a scanner-owned trace. A lexical mention without native
 // data-flow is never promoted. The caller must also verify the anchor.
 const has=(kind:string)=>d.evidence instanceof Array&&d.evidence.some(v=>object(v)&&v.kind===kind);
 const aes=readAesEvidence(d.aes,c,f,op);
 if(aes){const {version,...detail}=aes;return {detail:{kind:"aes",...detail}};}
 if(member(KDF,f)&&op==="key-derivation"&&object(d.kdf)&&object(d.kdf.parameters)){
  const valid=f==="PBKDF2 API"?/^(?:node:crypto\.pbkdf2(?:Sync)?|hashlib\.pbkdf2_hmac|(?:Crypto|Cryptodome)\.Protocol\.KDF\.PBKDF2)$/.test(c):
    f==="scrypt API"?/^(?:node:crypto\.scrypt(?:Sync)?|hashlib\.scrypt|(?:Crypto|Cryptodome)\.Protocol\.KDF\.scrypt)$/.test(c):
    /^node:crypto\.hkdf(?:Sync)?$/.test(c);
  if(!valid)return null;
  const p=d.kdf.parameters,q:Record<string,unknown>={};const needed=f==="PBKDF2 API"?["iterations","outputBytes","saltLiteral","digest"]:f==="scrypt API"?["N","r","p","outputBytes","saltLiteral"]:["outputBytes","saltLiteral","digest"];
  const allowed=[...needed,"saltBytes"];
  takeNumbers(p,allowed.filter(k=>!["digest","saltLiteral"].includes(k)),q);
  if(allowed.includes("digest")&&member(KDF_DIGESTS,p.digest))q.digest=p.digest;
  if(typeof p.saltLiteral==="boolean")q.saltLiteral=p.saltLiteral;
  const purpose=f==="HKDF API"?"key-expansion":"password-based-derivation";
  return {detail:{kind:"kdf",family:f,purpose,passwordStorage:"unknown",parameters:q,unknownParameters:needed.filter(k=>!Object.hasOwn(q,k))}};
 }
 if(member(PASSWORD,f)&&object(d.password)&&object(d.password.parameters)){
  const expected:Record<string,string>={"salt-generation":"salt-generation","password-hashing":c.endsWith(".hash_secret_raw")?"raw-derivation":"hashing","password-verification":"verification","rehash-check":"rehash-policy"};
  const purpose=typeof op==="string"?expected[op]:undefined;
  const valid=f==="bcrypt API"?/^bcrypt\.(?:gensalt|hashpw|checkpw)$/.test(c):/^argon2\.(?:low_level\.(?:hash_secret|hash_secret_raw|verify_secret)|PasswordHasher\.(?:hash|verify|check_needs_rehash))$/.test(c);
  if(!valid||!purpose||d.password.purpose!==purpose)return null;
  const p=d.password.parameters,q:Record<string,unknown>={saltSource:member(["generated","provider-managed","literal","unknown","encoded-hash","rehash-target"],p.saltSource)?p.saltSource:"unknown"};
  takeNumbers(p,f==="bcrypt API"?["rounds","saltBytes"]:["timeCost","memoryKiB","parallelism","outputBytes","saltBytes"],q);
  if(f==="Argon2 API")copyEnum(p,"variant",["Argon2id","Argon2i","Argon2d"],q);
  return {detail:{kind:"password",family:f,purpose,passwordStorage:"unknown",parameters:q}};
 }
 if(f==="PyJWT API"&&object(d.jwt)&&((c==="jwt.encode"&&op==="token-encoding")||(/^jwt\.(?:decode|decode_complete)$/.test(c)&&op==="token-decoding"))){
  const q=d.jwt,a=safeNames(q.algorithms,JWT_ALGS,q.algorithmSelection),detail:ClassicalDetail={kind:"jwt",role:op,algorithmSelection:a.selection,algorithms:a.names};
  if(op==="token-decoding"){
   for(const name of ["verifySignature","strictAudience"])copyEnum(q,name,FLAG,detail);
   if(object(q.claimChecks)){const claims:Record<string,unknown>={};for(const key of CLAIMS)copyEnum(q.claimChecks,key,FLAG,claims);detail.claimChecks=claims;}
   const required=safeNames(q.requiredClaims,CLAIMS,q.requiredClaimsStatus);detail.requiredClaims=required.names;detail.requiredClaimsStatus=required.selection;
   if(object(q.claimArguments)){const args:Record<string,unknown>={};for(const k of ["issuer","audience","subject"])copyEnum(q.claimArguments,k,["supplied","null","unknown","omitted"],args);detail.claimArguments=args;}
  }
  return {detail};
 }
 if(f==="ChaCha20-Poly1305"&&((/^node:crypto\.(?:createCipheriv|createDecipheriv)$/.test(c)&&op==="aead-configuration")||/^cryptography\.hazmat\.primitives\.ciphers\.aead\.ChaCha20Poly1305(?:\.(?:encrypt|decrypt|generate_key))?$/.test(c))){
  const direction=c.endsWith("createCipheriv")||c.endsWith(".encrypt")?"encrypt":c.endsWith("createDecipheriv")||c.endsWith(".decrypt")?"decrypt":"unknown";
  return {detail:{kind:"symmetric",family:"ChaCha20-Poly1305",direction,parameterState:"unknown"}};
 }
 // The canonical JavaScript rule requires the same closed proof as private
 // disclosure and purpose guidance. Retain the existing Python producer.
 if(isCanonicalHmacFamily(f)&&!/^hmac\.(?:new|digest)$/.test(c)){
  const mac=readCanonicalJavascriptHmac(input);
  return mac?{family:mac.family,operation:mac.role,detail:{kind:"digest",family:mac.family,role:mac.role,purpose:"authentication-role",keyEvidence:mac.keyEvidence}}:null;
 }
 // Digest and MAC require a resolved algorithm; the policy adapters
 // above deliberately preserve explicit settings of a bound JWT API
 // even when the actual key/algorithm choice remains unresolved.
 if(d.algorithmStatus==="unresolved-key-type")return null;
 let family:string|null=null,role:string|null=null,keyEvidence="not-applicable";
 if(/^node:crypto\.(?:createHash|hash)$/.test(c)||/^hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|new|sha3_224|sha3_256|sha3_384|sha3_512|shake_128|shake_256|blake2b|blake2s)$/.test(c)||
    c==="webcrypto.subtle.digest"&&has("webcrypto-digest-algorithm")){
  if(member(DIGESTS,f)){family=f;role="digest";}
 }
 if(c==="node:crypto.createHmac"||/^hmac\.(?:new|digest)$/.test(c)){
  const map:Record<string,string>={"MD5":"HMAC-MD5","SHA-1":"HMAC-SHA1","SHA-224":"HMAC-SHA224","SHA-256":"HMAC-SHA256","SHA-384":"HMAC-SHA384","SHA-512":"HMAC-SHA512"};
  family=member(MACS,f)?f:typeof f==="string"&&Object.hasOwn(map,f)?map[f]:null;role="mac";keyEvidence="unknown";
 }
 if(/^webcrypto\.subtle\.(?:generateKey|sign|verify)$/.test(c)&&member(["SHA-256","SHA-512"],f)&&d.algorithmStatus==="known-family"&&has("webcrypto-hmac-algorithm")){
  const expected=c.endsWith(".generateKey")?"symmetric-key-generation":c.endsWith(".sign")?"signing":"verification";
  if(op===expected&&(expected==="symmetric-key-generation"||has("webcrypto-hmac-key-provenance"))){
   family=f.startsWith("HMAC-")?f:"HMAC-"+f.replace("-","");role=expected==="symmetric-key-generation"?"mac-key-generation":expected==="signing"?"mac-signing":"mac-verification";keyEvidence=expected==="symmetric-key-generation"?"configured":"static-provenance";
  }
 }
 if(family&&role){
  const supported=role==="digest"||member(["HMAC-MD5","HMAC-SHA1","HMAC-SHA256","HMAC-SHA512"],family);
  if(!supported)return null;
  // Keep canonical families only when current closed inventory vocabulary
  // already recognizes that value; otherwise the safe detail is sufficient.
  const canonical=member(["HMAC-MD5","HMAC-SHA1","HMAC-SHA256","HMAC-SHA512"],family)?family:undefined;
  return {...(canonical?{family:canonical}:{}),operation:role,detail:{kind:"digest",family,role,purpose:role==="digest"?"digest-consumer-unknown":"authentication-role",keyEvidence}};
 }
 return null;
}

/** Cross-component semantic validation after closed schema validation. */
export function detailFamilyOk(family:unknown,operation:unknown,detail:unknown):boolean{
 if(detail===null)return true;
 if(typeof family!=="string"||typeof operation!=="string"||!object(detail))return false;
 const d=detail,p=object(d.parameters)?d.parameters:{};
 const get=(o:Record<string,string>,k:unknown)=>typeof k==="string"&&Object.hasOwn(o,k)?o[k]:undefined;
 const own=(keys:string[])=>keys.some(k=>Object.hasOwn(d,k));
 const subset=(values:string[],want:string[])=>values.every(v=>want.includes(v));
 const empty=(a:unknown)=>Array.isArray(a)&&a.length===0;
 if(d.kind==="aes"){
  let wanted=get({encrypt:"encryption",decrypt:"decryption","tag-verify":"verification","key-generate":"symmetric-key-generation"},d.role)??"aead-configuration";
  if(d.role==="update"&&d.direction!=="unknown")wanted=get({encrypt:"encryption",decrypt:"decryption"},d.direction)??"invalid";
  return family===(d.mode==="GCM"?"AES-GCM":"AES API")&&operation===wanted;
 }
 if(d.kind==="kdf"){
  const need:Record<string,string[]>={"PBKDF2 API":["iterations","outputBytes","saltLiteral","digest"],"scrypt API":["N","r","p","outputBytes","saltLiteral"],"HKDF API":["outputBytes","saltLiteral","digest"]};
  const req=typeof d.family==="string"&&Object.hasOwn(need,d.family)?need[d.family]:undefined;
  const missing=req?.filter(k=>!Object.hasOwn(p,k));
  return Boolean(req&&missing&&family===d.family&&operation==="key-derivation"&&d.purpose===(family==="HKDF API"?"key-expansion":"password-based-derivation")&&subset(Object.keys(p),[...req,"saltBytes"])&&Array.isArray(d.unknownParameters)&&d.unknownParameters.length===missing.length&&missing.every(k=>d.unknownParameters instanceof Array&&d.unknownParameters.includes(k)));
 }
 if(d.kind==="password"){
  const wanted=get({"salt-generation":"salt-generation",hashing:"password-hashing","raw-derivation":"password-hashing",verification:"password-verification","rehash-policy":"rehash-check"},d.purpose);
  const fields=["saltSource","saltBytes",...(family==="bcrypt API"?["rounds"]:["timeCost","memoryKiB","parallelism","outputBytes","variant"])];
  return family===d.family&&operation===wanted&&subset(Object.keys(p),fields)&&!(family==="bcrypt API"&&["raw-derivation","rehash-policy"].includes(String(d.purpose)))&&!(family==="Argon2 API"&&d.purpose==="salt-generation");
 }
 if(d.kind==="jwt")return family==="PyJWT API"&&operation===d.role&&(d.algorithmSelection!=="omitted"||empty(d.algorithms))&&(d.role!=="token-encoding"||!own(["verifySignature","strictAudience","claimChecks","requiredClaims","requiredClaimsStatus","claimArguments"]))&&(d.requiredClaimsStatus!=="omitted"||empty(d.requiredClaims));
 if(d.kind==="digest")return family===d.family&&operation===d.role&&(d.role==="digest"?!family.startsWith("HMAC-")&&d.purpose==="digest-consumer-unknown"&&d.keyEvidence==="not-applicable":member(["HMAC-MD5","HMAC-SHA1","HMAC-SHA256","HMAC-SHA512"],family)&&d.purpose==="authentication-role"&&d.keyEvidence===get({mac:"unknown","mac-key-generation":"configured","mac-signing":"static-provenance","mac-verification":"static-provenance"},d.role));
 if(d.kind==="symmetric")return family==="ChaCha20-Poly1305"&&["aead-configuration","encryption","decryption","symmetric-key-generation"].includes(operation)&&(operation!=="encryption"||d.direction==="encrypt")&&(operation!=="decryption"||d.direction==="decrypt");
 if(d.kind==="key-lifecycle-request")return family==="KMS"&&operation===d.request&&(d.state==="literal")===Object.hasOwn(d,"days");
 if(d.kind==="jose"){
  const wanted=get({"jwt-signing":"signing","jwt-verification":"verification","jws-signing":"signing","jws-verification":"verification","jwe-encryption":"encryption","jwe-decryption":"decryption","jwk-import":"key-import","jwks-resolver":"configuration"},d.role);
  const jwe=typeof d.role==="string"&&d.role.startsWith("jwe-");
  return family==="JWT"&&operation===wanted&&(d.algorithmState!=="omitted"||empty(d.algorithms))&&(d.contentEncryptionState!=="omitted"||empty(d.contentEncryptionAlgorithms))&&(jwe||d.contentEncryptionState==="omitted"&&empty(d.contentEncryptionAlgorithms))&&(d.role==="jwt-verification"||!own(["issuerState","audienceState","clockToleranceSeconds"]))&&(d.role==="jwks-resolver"||!own(["resolver","cacheMaxAgeMs"]))&&(d.role!=="jwks-resolver"||Object.hasOwn(d,"resolver")&&d.algorithmState==="omitted");
 }
 return false;
}
