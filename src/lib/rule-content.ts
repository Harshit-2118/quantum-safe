// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
// Independently authored expressions and guidance, December 4, 2026.
import { API_RULE_NAMES, INVENTORY_API_RULES } from "./crypto-api";
const escape = (text: string) => text.replace(/[.*+?^$()|[\]{}\\]/g, "\\$&");
const token = (text: string) => "(?<![A-Za-z0-9_])" + text + "(?![A-Za-z0-9_])";
const patterns: Record<string, string> = {
  MD5: "\\bmd5\\b|\\bMD5_(?:Init|Update|Final)\\b",
  "SHA-0": token("sha[-_ ]?0"), "SHA-1": token("sha[-_ ]?1") + "|SHA1withRSA",
  "SHA-224": token("sha[-_ ]?224"), "SHA-256": token("sha[-_ ]?256"), "SHA-512": token("sha[-_ ]?512"), "SHA3-224": token("sha3[-_ ]?224"),
  "RIPEMD-128": token("ripemd[-_ ]?128"), "RIPEMD-160": token("ripemd[-_ ]?160"),
  DES: "\\bdes\\b|\\bEVP_des_", "3DES": "(?<![A-Za-z0-9])(?:3des|desede|tripledes)(?![A-Za-z0-9])|des[-_]ede3", RC4: "\\b(?:rc4|arc4)\\b",
  SEED: "\\bSEED[-_]|[\"']SEED[\"']",
  "GOST 28147-89": "\\bGOST[-_ ]?28147(?:-89)?\\b",
  "ECB Mode": "[/_-]ECB\\b|\\bMODE_ECB\\b", "CBC Mode": "[/_-]CBC\\b|\\bMODE_CBC\\b",
  "CTR without Auth": "[/_-]CTR\\b|\\bMODE_CTR\\b", "GCM Static IV": "\\b(?:static_iv|fixed_iv)\\b",
  "ChaCha20 no Poly1305": "\\bchacha20\\b(?![-_]poly1305)", "OFB Mode": "[/_-]OFB\\b|\\bMODE_OFB\\b",
  "Weak PRNG": "\\bMath\\.random\\s*\\(|\\brandom\\.random\\s*\\(",
  "HMAC-MD5": "\\bhmac[-_ ]md5\\b", "HMAC-SHA1": "\\bhmac[-_ ]sha1\\b",
  "C# MD5": "\\bMD5\\.Create\\s*\\(", "C# SHA1": "\\bSHA1\\.Create\\s*\\(", "C# DES": "\\b(?:DES|TripleDES)\\.Create\\s*\\(",
  "OpenSSL EVP MD5": "\\bEVP_md5\\s*\\(",
  "RSA PKCS#1 v1.5": "\\bPKCS1Padding\\b", "RSA NoPadding": "\\bRSA/[^\\s\"']*/NoPadding\\b",
  "RSA-Bleichenbacher": "\\bRSA_PKCS1_PADDING\\b", "Schnorr Signature": "\\bschnorr\\b",
  "Rabin Cryptosystem": "\\bRabin\\b", "NTRU (pre-standard)": "\\bNTRU\\b",
  "C# RSA PKCS1": "\\bRSAEncryptionPadding\\.Pkcs1\\b", DSA: "(?<!ML-)(?<!SLH-)\\bDSA\\b", ECDSA: "\\bECDSA\\b",
  SSLv2: "(?<!-)\\bSSLv2\\b", SSLv3: "(?<!-)\\bSSLv3\\b",
  "TLS 1.0": "(?<!-)\\bTLSv1(?!\\.\\d)|\\bTLS(?:v|[ _])1[._]0\\b",
  "TLS 1.1": "\\bTLS(?:v|[ _])1[._]1\\b", "TLS 1.2": "\\bTLS(?:v|[ _])1[._]2\\b",
  "TLS NULL Cipher": "\\b(?:NULL|eNULL)[-_]", "TLS EXPORT Cipher": "\\b(?:EXP|EXPORT)[-_:]",
  "TLS RC4 Cipher": "\\bRC4[-_]SHA\\b", "TLS 3DES Cipher": "\\bTLS_[A-Z0-9_]*3DES[A-Z0-9_]*\\b",
  "TLS DES Cipher": "\\bTLS_[A-Z0-9_]*_DES_[A-Z0-9_]*\\b", "TLS MD5 MAC": "\\bTLS_[A-Z0-9_]*_MD5\\b",
  "TLS ANON Cipher": "\\b(?:ADH|AECDH)[-_:]|\\bTLS_DH_anon_",
  Telnet: "\\btelnet://", "FTP (unencrypted)": "\\bftp://", WPA: "\\bWPA\\b(?![23])", "WPA2 TKIP": "\\bTKIP\\b",
  "HTTP (no TLS)": "http://[^\\s\\x22\\x27<>\\x60]+", "SMTP Plain": "\\bsmtp://", "LDAP (no TLS)": "\\bldap://",
  "JWT HS256": "(?<![A-Za-z0-9_-])HS256(?![A-Za-z0-9_-])", "JWT none algorithm": "\\balg[\"']?\\s*[:=]\\s*[\"']?none\\b",
  "Kerberos DES": "\\bdes-cbc-(?:crc|md5)\\b", "DH Small Group": "\\bDH[-_ ](?:512|768|1024)\\b",
  "ECDH Weak Curve": "\\bECDH[-_ ]P[-_ ](?:192|224)\\b", ECDH: "\\bECDH\\b|\\bECDHE\\b",
  "DH-Group1-SHA1": "\\bdiffie-hellman-group1-sha1\\b", "DH-Group14-SHA1": "\\bdiffie-hellman-group14-sha1\\b",
  "DH-Group-Exchange-SHA1": "\\bdiffie-hellman-group-exchange-sha1\\b", "TLS Static RSA Key Exchange": "\\bTLS_RSA_WITH_",
  "Anonymous DH": "\\bADH[-_:]|\\bDH_anon\\b", "DH Generic (quantum)": "\\bdiffie-hellman[-_a-z0-9]*|\\bDH[-_ ](?:512|768|1024)\\b",
  "Curve448 ECDH": "\\bcurve448\\b",
};
export function authoredPattern(name: string) {
  if((API_RULE_NAMES as readonly string[]).includes(name)) return {pattern:"(?!)",caseSensitive:true}; // Semantic-only; no text/reference credit.
  let pattern = patterns[name];
  if (name.startsWith("RSA-")) {
    const bits = name.slice(4);
    pattern = "\\bRSA[-_ ]" + bits + "\\b|\\b(?:RSA\\.(?:generate|new)|rsa\\.GenerateKey|kpg\\.initialize)\\([^\\n;]*\\b" + bits + "\\b";
  }
  if (name.startsWith("ECC P-")) pattern = token("(?:secp|prime)" + name.slice(6) + "r1") + "|" + token("ECC[-_ ]P[-_ ]" + name.slice(6));
  if (name.startsWith("ECDH P-")) pattern = token("ECDH[-_ ]P[-_ ]" + name.slice(7));
  if (name.startsWith("AES-")) pattern = token("aes[-_ ]?" + name.slice(4));
  const hashApi = name.match(/^(Node crypto |Python hashlib |Go crypto\/)(md5|sha1)$/);
  if (hashApi) {
    const algorithm = hashApi[2];
    pattern = name.startsWith("Node") ? "\\bcreateHash\\([\"']" + algorithm + "[\"']" :
      name.startsWith("Python") ? "\\bhashlib\\." + algorithm + "\\s*\\(" : "\\bcrypto/" + algorithm + "\\b";
  }
  if (name === "Node crypto DES") pattern = "\\bcreateCipheriv\\([\"']des[\"']";
  if (name === "Node crypto RC4") pattern = "\\bcreateCipheriv\\([\"']RC4[\"']";
  if (name.startsWith("PyCryptodome")) pattern = "\\b" + (name.endsWith("RC4") ? "ARC4" : name.split(" ").at(-1)) + "\\.new\\s*\\(";
  if (name.startsWith("Java Cipher")) {
    const algorithm = name.split(" ").at(-1);
    pattern = algorithm === "ECB" ? "\\bCipher\\.getInstance\\([\"'][^\"']+/ECB/" :
      "\\bCipher\\.getInstance\\([\"']" + (algorithm === "3DES" ? "DESede" : algorithm) + "(?:[/\"'])";
  }
  if (name === "Java SecureRandom weak") pattern = "\\bnew\\s+Random\\s*\\(";
  if (name === "Go crypto/des") pattern = "\\bcrypto/des\\b";
  if (name === "Go crypto/rc4") pattern = "\\bcrypto/rc4\\b";
  return { pattern: pattern ?? token(escape(name)), caseSensitive: ["IDEA", "SEED", "ARIA", "Tiger", "Weak PRNG"].includes(name) };
}
const references: Record<string, string[]> = {
  Hash: ["https://www.rfc-editor.org/rfc/rfc6151.html", "https://docs.python.org/3/library/hashlib.html"],
  Symmetric: ["https://csrc.nist.gov/pubs/sp/800/38/d/final"],
  Asymmetric: ["https://csrc.nist.gov/projects/post-quantum-cryptography"],
  Protocol: ["https://www.rfc-editor.org/rfc/rfc9325.html"],
  "Key Exchange": ["https://csrc.nist.gov/projects/post-quantum-cryptography", "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/"],
};
const providerAdvice = new Map<string, [string, string]>([
  ["PyNaCl Box API", ["https://pynacl.readthedocs.io/en/latest/public/", "Review recipient keys, peer authentication and key establishment before planning migration."]],
  ["PyNaCl SecretBox API", ["https://pynacl.readthedocs.io/en/latest/secret/", "Review secret key distribution and nonce uniqueness for each key."]],
  ["PyJWT API", ["https://pyjwt.readthedocs.io/en/stable/api.html", "Confirm the jwt package, allowed algorithms, key selection and claim checks. Decoding alone does not establish signature verification."]],
  ["bcrypt API", ["https://pypi.org/project/bcrypt/", "Review password input handling, salt generation, cost and rehash policy."]],
  ["Argon2 API", ["https://argon2-cffi.readthedocs.io/en/stable/api.html", "Review variant, salt, memory, time cost, parallelism and rehash policy."]],
]);

export function authoredAdvice(name: string, category: string) {
  const provider = providerAdvice.get(name);
  const kdf=["PBKDF2 API","scrypt API","HKDF API"].includes(name);
  const api=(API_RULE_NAMES as readonly string[]).includes(name);
  const sourceReferences = name === "SHA-512"
    ? ["https://csrc.nist.gov/pubs/fips/180-4/upd1/final", "https://docs.python.org/3/library/hashlib.html"]
    : references[category] ?? [];
  const recommendation = category === "Asymmetric" || category === "Key Exchange"
    ? "Determine whether this occurrence is a documented operation, a test, or a reference. If production signature or key-establishment use is independently established, review purpose-specific migration options and interoperability; no algorithm replacement is prescribed by a text match."
    : category === "Protocol"
      ? "Resolve the actual endpoint and negotiated settings. Review authenticated transport and test any configuration change against supported clients."
      : category === "Symmetric"
        ? "Review key size, nonce generation, authentication, and library support. Prefer a supported authenticated encryption construction when confidentiality is required."
        : "Establish whether the digest is a fingerprint, password operation, signature component, or authenticator before selecting a replacement.";
  return {
    recommendation: ["SHA-256", "SHA-512"].includes(name) ? "Preserve ordinary " + name + " fingerprints unless the application's security requirements justify a format change." : recommendation,
    explanation: name + " matched a source pattern. Determine its actual security purpose and runtime configuration before assigning a migration action.",
    fixedExample: "Inventory the occurrence and document its actual consumers. If independent evidence establishes a reason to change it, validate the justified change in staging.",
    realWorldAttack: "This pattern match alone does not establish an exploit or an incident. Review the algorithm's use with the cited technical references.",
    migrationDeadline: "Determine the applicable policy and deployment requirements. This rule supplies no universal deadline.",
    commonLocation: category + " APIs, configuration, imports, examples, and tests.",
    communityConsensus: "Technical reference scope requires review for the specific algorithm and application. " + sourceReferences.join(" "),
    businessRisk: "Impact depends on the protected data, trust boundaries, and active use of the matched construct.",
    detectionConfidence: "Pattern evidence; human review required",
    sourceReferences:provider?[provider[0]]:kdf?["https://nodejs.org/docs/latest-v24.x/api/crypto.html","https://docs.python.org/3/library/hashlib.html#key-derivation"]:api?["https://nodejs.org/docs/latest-v24.x/api/crypto.html","https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/","https://cryptography.io/en/stable/hazmat/primitives/aead/"]:sourceReferences,
    contentProvenance: { version: provider?"authored-2026-12-17":kdf?"authored-2026-12-16":api||name === "SHA-512" ? "authored-2026-12-10" : "authored-2026-12-04", license: "MIT", method: api?"Original bounded API classification and purpose-aware guidance; semantic-only rule.":"Independent patterns and original guidance; factual algorithm/API identifiers retained." },
    ...(api?{
      recommendation:INVENTORY_API_RULES.has(name)?"Inventory this API use. Determine key type/size, nonce and tag handling, test purpose and runtime support before proposing a change. This observation does not prescribe PQ replacement.":"Identify whether this generated key is a test fixture or protects production data, then establish signing/key-establishment purpose, key size and consumers before choosing and verifying a migration.",
      explanation:name+" identified through a supported bound API call, not a text keyword. Execution, valid parameters and runtime protection are unverified.",
      fixedExample:"Record the actual operation and consumers; retain unknowns until reviewed. Validate any justified change with compatibility and rollback evidence.",
      detectionConfidence:"Bound source API evidence; parameter validity, runtime use and security purpose require review"
    }:{}),
    ...(provider ? {recommendation: provider[1], communityConsensus: "Review provider semantics at " + provider[0]} : {}),
    ...(kdf?{recommendation:"Inventory this key-derivation call. Review application purpose, password entropy, salt, digest, work/memory factors, output length and runtime support. Source recognition does not prove safe parameters, execution or PQ protection.",communityConsensus:"Review the actual API and application context: https://nodejs.org/docs/latest-v24.x/api/crypto.html https://docs.python.org/3/library/hashlib.html#key-derivation"}:{})
  };
}
