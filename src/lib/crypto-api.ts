// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
/** API observations are source evidence, never verified runtime protection. */
export const CRYPTO_OPERATIONS = ["key-generation","symmetric-key-generation","aead-configuration",
  "signature-configuration","verification-configuration","signing","verification","key-derivation",
  "encryption","decryption","token-encoding","token-decoding","password-hashing",
  "password-verification","salt-generation","rehash-check"] as const;
export type CryptoOperation = typeof CRYPTO_OPERATIONS[number];
export const API_RULE_NAMES = ["PBKDF2 API","scrypt API","HKDF API","RSA key generation","EC key generation","AES-GCM","ChaCha20-Poly1305","Signature API","Key generation API",
  "PyNaCl Box API", "PyNaCl SecretBox API", "PyJWT API", "bcrypt API", "Argon2 API"] as const;
export const INVENTORY_API_RULES = new Set(["PBKDF2 API","scrypt API","HKDF API","AES-GCM","ChaCha20-Poly1305","Signature API","Key generation API",
  "PyNaCl Box API", "PyNaCl SecretBox API", "PyJWT API", "bcrypt API", "Argon2 API"]);
export const isInventoryRule = (name:string) => ["SHA-256","SHA-512"].includes(name)||INVENTORY_API_RULES.has(name);
export type ApiObservation = {rule:string;operation:CryptoOperation;algorithmStatus:"known-family"|"unresolved-key-type";
  keySizeStatus:"unverified"|"literal-configuration";keySizeBits?:number};
export const API_REVIEW_REASON = "Bound API evidence identifies a configuration or operation candidate. Review test/production purpose, consumers and runtime provider. It does not prove execution, a vulnerability or PQ protection.";
export function classifyNodeApi(callee:string,argument:string|undefined,keySizeBits?:number):ApiObservation|undefined {
  const kdf:Record<string,string>={pbkdf2:"PBKDF2 API",pbkdf2Sync:"PBKDF2 API",scrypt:"scrypt API",scryptSync:"scrypt API",hkdf:"HKDF API",hkdfSync:"HKDF API"};
  if(Object.hasOwn(kdf,callee))return {rule:kdf[callee],operation:"key-derivation",algorithmStatus:"known-family",keySizeStatus:"unverified"};
  const base={keySizeStatus:"unverified" as const,algorithmStatus:"known-family" as const};
  if(callee==="generateKeyPair"||callee==="generateKeyPairSync") {
    const family=argument?.toLowerCase();
    const rules:Record<string,string>={rsa:"RSA key generation","rsa-pss":"RSA key generation",ec:"EC key generation",
      dsa:"DSA",ed25519:"Ed25519",ed448:"Ed448",x25519:"X25519",x448:"X448",dh:"DH Generic (quantum)"};
    let rule=family&&Object.hasOwn(rules,family)?rules[family]:undefined;
    const size=keySizeBits!==undefined&&Number.isInteger(keySizeBits)&&keySizeBits>=512&&keySizeBits<=65536?keySizeBits:undefined;
    if(rule==="RSA key generation"&&size&&[512,1024,2048,3072,4096].includes(size)) rule="RSA-"+size;
    return {...base,rule:rule||"Key generation API",operation:"key-generation",
      algorithmStatus:rule?"known-family":"unresolved-key-type",
      ...(size&&(family==="rsa"||family==="rsa-pss")?{keySizeBits:size,keySizeStatus:"literal-configuration" as const}:{})};
  }
  if(callee==="createCipheriv"||callee==="createDecipheriv") {
    const algorithm=argument?.toLowerCase();
    const rule=algorithm&&/^aes-(128|192|256)-gcm$/.test(algorithm)?"AES-GCM":algorithm==="chacha20-poly1305"?"ChaCha20-Poly1305":undefined;
    return rule?{...base,rule,operation:"aead-configuration"}:undefined;
  }
  const roles:Record<string,CryptoOperation>={sign:"signing",verify:"verification",createSign:"signature-configuration",createVerify:"verification-configuration"};
  if(Object.hasOwn(roles,callee)) return {...base,rule:"Signature API",operation:roles[callee],algorithmStatus:"unresolved-key-type"};
}

/** Which literal is a digest parameter, not a separate hash invocation.
 * Only applies after a bound Node API has been established by the analyzer. */
export function nodeDigestParameterIndex(callee:string):number|undefined {
  if (["createSign","createVerify","sign","verify","createHmac","hkdf","hkdfSync"].includes(callee)) return 0;
  if (["pbkdf2","pbkdf2Sync"].includes(callee)) return 4;
}

/** Exact callback-based provider APIs admitted for Node util.promisify adaptation.
 * Sync methods, arbitrary functions, and already adapted callbacks are excluded. */
export function isNodeAdaptableCallback(callee:string):boolean {
  return ["generateKeyPair","scrypt","pbkdf2","hkdf"].includes(callee);
}
