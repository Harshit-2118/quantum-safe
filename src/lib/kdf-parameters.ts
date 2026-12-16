// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
export type KdfInput={digest?:string;iterations?:number;outputBytes?:number;N?:number;r?:number;p?:number;saltLiteral?:boolean;saltBytes?:number};
export function analyzeKdf(rule:string,input:KdfInput){
  const parameters:KdfInput={};
  for(const key of ["iterations","outputBytes","N","r","p","saltBytes"] as const)if(Number.isSafeInteger(input[key]))parameters[key]=input[key];
  if(typeof input.saltLiteral==="boolean")parameters.saltLiteral=input.saltLiteral;
  const digest=input.digest?.toLowerCase().replace(/[-_]/g,"");
  if(digest&&["sha1","sha224","sha256","sha384","sha512","sha3224","sha3256","sha3384","sha3512","md5"].includes(digest))parameters.digest=digest;
  const hkdf=rule==="HKDF API";
  const needed=rule==="PBKDF2 API"?["digest","iterations","outputBytes","saltLiteral"]:hkdf?["digest","outputBytes","saltLiteral"]:["N","r","p","outputBytes","saltLiteral"];
  const warnings:{code:string;message:string}[]=[{code:"purpose-unverified",message:hkdf?"HKDF is key expansion, not a password work-factor construction. Verify input key entropy and consumers; password-storage use is unverified.":"A password-based KDF call does not establish password-storage purpose. Review consumers and parameters before choosing a policy."}];
  if(!hkdf&&parameters.saltLiteral)warnings.push({code:"literal-salt",message:"A literal salt is configured. For password storage, verify per-password uniqueness; test fixtures or other purposes may differ."});
  const pbMinimum:Record<string,number>={sha256:600000,sha512:220000,sha1:1400000};
  if(rule==="PBKDF2 API"&&parameters.digest&&Object.hasOwn(pbMinimum,parameters.digest)&&parameters.iterations!==undefined&&parameters.iterations<pbMinimum[parameters.digest])warnings.push({code:"conditional-password-work-factor",message:"If used for password storage, this literal PBKDF2 count is below the digest-specific OWASP reference checked 2026-12-16. Review purpose, benchmark and compatibility before changing it."});
  if(rule==="scrypt API"&&parameters.r===8&&parameters.N!==undefined&&parameters.p!==undefined&&parameters.N>1&&parameters.p>0){
    const profiles=[[131072,1],[65536,2],[32768,3],[16384,5],[8192,10]];
    if(!profiles.some(([n,p])=>(parameters.N as number)>=n&&(parameters.p as number)>=p))warnings.push({code:"conditional-scrypt-work-factor",message:"If used for password storage, these literal r=8 settings do not reach any checked OWASP N/p profile. Other purposes and resource constraints require review."});
  }
  if(parameters.iterations!==undefined&&parameters.iterations<=0)warnings.push({code:"nonpositive-iterations",message:"Nonpositive literal iterations require API parameter validation; execution is not established."});
  if(parameters.outputBytes!==undefined&&parameters.outputBytes<0)warnings.push({code:"negative-output-length",message:"Negative literal output length requires API parameter validation."});
  if(parameters.N!==undefined&&(parameters.N<=1||(BigInt(parameters.N)&(BigInt(parameters.N)-BigInt(1)))!==BigInt(0)))warnings.push({code:"invalid-scrypt-N",message:"The literal scrypt N is not a power of two greater than one; validate API parameters."});
  for(const key of ["r","p"] as const)if(parameters[key]!==undefined&&(parameters[key] as number)<=0)warnings.push({code:"nonpositive-scrypt-"+key,message:"Nonpositive literal scrypt "+key+" requires API validation."});
  return {analysisVersion:"kdf-constants-2",policyReference:"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",policyCheckedOn:"2026-12-16",purpose:hkdf?"key-expansion":"password-based-derivation",passwordStorage:"unknown",parameterEvidence:"bounded-constants-and-arithmetic",parameters,unknownParameters:needed.filter(key=>!(key in parameters)),warnings};
}
export type KdfAnalysis=ReturnType<typeof analyzeKdf>;
