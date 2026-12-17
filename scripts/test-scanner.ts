/**
 * QuantumSafe Scanner — Comprehensive Test Suite v2
 * =================================================
 * Sections:
 *   1.  Rule integrity (141 rules, unique names, valid metadata, compilable regexes)
 *   2.  Detection correctness across 9 languages
 *   3.  Configuration files (nginx / SSH / OpenSSL / Apache)
 *   4.  Protocols & cipher suites
 *   5.  False-positive regressions (clean code & English words & PQC names)
 *   6.  Edge cases (CRLF, unicode, long lines, binary, huge input)
 *   7.  Aggregation & multi-file
 *   8.  Quantum Readiness Score v2 (factors, grades, monotonicity, determinism)
 *   9.  Accuracy metrics on a labeled corpus (precision / recall / F1)
 *   10. Performance benchmark
 *
 * Run:  bun scripts/test-scanner.ts      (or: npm test  ->  tsx scripts/test-scanner.ts)
 */
import { scanText, aggregateResults } from "../src/lib/scanner";
import { DETECTION_RULES, type Finding } from "../src/lib/crypto-rules";
import {
  buildQuantumScore,
  detectPqcSignals,
  type QuantumScoreReport,
} from "../src/lib/quantum-score";

let passed = 0;
let failed = 0;
const failures: string[] = [];

function ok(label: string, condition: boolean, extra = "") {
  if (condition) {
    passed++;
    console.log(`  PASS  ${label}`);
  } else {
    failed++;
    failures.push(`[${label}] ${extra}`);
    console.log(`  FAIL  ${label}${extra ? " — " + extra : ""}`);
  }
}

interface CheckResult {
  findings: Finding[];
  detected: Set<string>;
  pass: boolean;
}

function check(
  label: string,
  text: string,
  expect: string[],
  forbid: string[] = [],
  file = "test",
  allow: string[] = []
): CheckResult {
  const findings = scanText(text, file);
  const detected = new Set(findings.map((f) => f.rule.name));
  const missing = expect.filter((e) => !detected.has(e));
  const unexpected = forbid.filter((f) => detected.has(f));
  // rules that fired but are neither expected, forbidden, nor allowed
  const strays = [...detected].filter(
    (d) => !expect.includes(d) && !forbid.includes(d) && !allow.includes(d)
  );
  const pass = missing.length === 0 && unexpected.length === 0 && strays.length === 0;
  if (pass) {
    passed++;
    console.log(`  PASS  ${label} (${detected.size} rules fired)`);
  } else {
    failed++;
    if (missing.length) failures.push(`[${label}] MISSING: ${missing.join(", ")}`);
    if (unexpected.length) failures.push(`[${label}] FALSE-POSITIVE: ${unexpected.join(", ")}`);
    if (strays.length) failures.push(`[${label}] UNEXPECTED: ${strays.join(", ")}`);
    console.log(`  FAIL  ${label}`);
    if (missing.length) console.log(`        missing: ${missing.join(", ")}`);
    if (unexpected.length) console.log(`        false-positives: ${unexpected.join(", ")}`);
    if (strays.length) console.log(`        unexpected: ${strays.join(", ")}`);
    console.log(`        detected: ${[...detected].join(", ") || "(none)"}`);
  }
  return { findings, detected, pass };
}

console.log(`\n═══ QuantumSafe Scanner Test Suite v2 — ${DETECTION_RULES.length} rules loaded ═══\n`);

// =====================================================================
// 1. RULE INTEGRITY
// =====================================================================
console.log("── 1. Rule integrity ──");

ok("Rule count is 141", DETECTION_RULES.length === 141, `got ${DETECTION_RULES.length}`);

const ruleNames = DETECTION_RULES.map((r) => r.name);
ok("All rule names unique", new Set(ruleNames).size === ruleNames.length,
  `${ruleNames.length - new Set(ruleNames).size} duplicates`);

ok("Every authored rule has reference and content provenance", DETECTION_RULES.every(rule =>
  rule.sourceReferences?.length && rule.sourceReferences.every(url => url.startsWith("https://")) &&
  rule.contentProvenance?.license === "MIT" && rule.contentProvenance.version ===
    (["PyNaCl Box API","PyNaCl SecretBox API","PyJWT API","bcrypt API","Argon2 API"].includes(rule.name) ? "authored-2026-12-17" :
      ["PBKDF2 API","scrypt API","HKDF API"].includes(rule.name)?"authored-2026-12-16":rule.name === "SHA-512" || ["RSA key generation","EC key generation","AES-GCM","ChaCha20-Poly1305","Signature API","Key generation API"].includes(rule.name) ? "authored-2026-12-10" : "authored-2026-12-04")));
ok("Rules contain no inherited community quotes or incident claims", DETECTION_RULES.every(rule =>
  !/r\/crypto|r\/netsec|StackOverflow|Flame malware|CVE-/.test(JSON.stringify(rule))));
ok("Deterministic seed variables are not cipher or random-call findings", scanText("SEED = 42\nrng = random.Random(SEED)\nVOCABULARY_SHA256 = digest", "generator.py").length === 0);

const REQUIRED_FIELDS = [
  "pattern", "category", "severity", "recommendation", "explanation",
  "fixedExample", "realWorldAttack", "migrationDeadline", "commonLocation",
  "communityConsensus", "businessRisk", "detectionConfidence",
] as const;

let brokenRules = 0;
const compileFails: string[] = [];
const enhanced = DETECTION_RULES.map((rule) => {
  const missingField = REQUIRED_FIELDS.filter(
    (k) => !(k in rule) || String((rule as unknown as Record<string, unknown>)[k] ?? "").trim().length === 0
  );
  if (missingField.length > 0) brokenRules++;
  try {
    new RegExp(rule.pattern, rule.caseSensitive ? "g" : "gi");
  } catch {
    compileFails.push(rule.name);
  }
  return missingField;
});
ok("All rules compile as regexes", compileFails.length === 0, compileFails.join(", "));
ok("All 141 rules have all 12 advisor fields populated", brokenRules === 0, `${brokenRules} rules incomplete`);

const validSeverity = DETECTION_RULES.every((r) => ["Critical", "High", "Medium"].includes(r.severity));
const validCategory = DETECTION_RULES.every((r) =>
  ["Asymmetric", "Hash", "Symmetric", "Protocol", "Key Exchange"].includes(r.category)
);
ok("All severities valid (Critical/High/Medium)", validSeverity);
ok("All categories valid (5 categories)", validCategory);

// =====================================================================
// 2. DETECTION ACROSS LANGUAGES
// =====================================================================
console.log("\n── 2. Detection across languages ──");

check("Python: weak hashes + ciphers + RSA", `
import hashlib
h = hashlib.md5(data).hexdigest()
h2 = hashlib.sha1(data).digest()
from Crypto.Cipher import DES, ARC4, Blowfish
c = DES.new(key, DES.MODE_ECB)
r = ARC4.new(key)
key = RSA.generate(1024)
`, ["MD5", "SHA-1", "DES", "RC4", "Blowfish", "RSA-1024"], [], "app.py",
   ["Python hashlib md5", "Python hashlib sha1", "PyCryptodome DES", "PyCryptodome RC4", "ECB Mode", "CBC Mode"]);

check("Python: hashlib.new + DSA + paramiko", `
import hashlib
d = hashlib.new('md4')
from Crypto.PublicKey import DSA
dsakey = DSA.generate(1024)
import paramiko
client = paramiko.SSHClient()
client.connect(host, port=22)
`, ["MD4", "DSA"], ["MD5"], "app2.py", ["SSH Without Algorithm Pinning"]);

check("Java: PKCS1 padding + DESede + SHA1withRSA + TLS1.1", `
Cipher c1 = Cipher.getInstance("RSA/ECB/PKCS1Padding");
Cipher c2 = Cipher.getInstance("DESede/ECB/PKCS5Padding");
Signature s = Signature.getInstance("SHA1withRSA");
SSLContext ctx = SSLContext.getInstance("TLSv1.1");
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(1024);
`, ["RSA PKCS#1 v1.5", "3DES", "SHA-1", "TLS 1.1", "RSA-1024"], [], "Crypto.java",
   ["ECB Mode", "DES", "CBC Mode", "Java Cipher DES", "Java Cipher 3DES", "Java Cipher ECB"]);

check("JavaScript/Node: createHash + des-ede3 + RC4", `
const crypto = require('crypto');
const bad = crypto.createHash('md5').update(pw).digest('hex');
const bad2 = crypto.createHash('sha1').update(data).digest('hex');
const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
const rc4 = crypto.createCipheriv('rc4', key, '');
`, ["MD5", "SHA-1", "3DES", "RC4"], [], "server.js",
   ["Node crypto md5", "Node crypto sha1", "DES", "CBC Mode", "Node crypto RC4", "Node crypto ciphers"]);

check("Go: crypto/md5 + crypto/des + rsa 1024", `
import (
  "crypto/md5"
  "crypto/des"
  "crypto/rsa"
)
sum := md5.Sum(data)
block, _ := des.NewCipher(key)
priv, _ := rsa.GenerateKey(rand.Reader, 1024)
`, ["MD5", "DES", "RSA-1024"], [], "main.go", ["Go crypto/md5", "Go crypto/des"]);

check("C#: MD5.Create + TripleDES + PKCS1 padding", `
MD5 md5 = MD5.Create();
TripleDES tdes = TripleDES.Create();
RSA rsa = RSA.Create();
byte[] ct = rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);
`, ["C# MD5", "C# DES", "C# RSA PKCS1"], [], "Program.cs", ["MD5", "3DES"]);

check("PHP: openssl DES-ECB + md5() + sha1() + rc4", `
<?php
$hash = md5($password);
$hash2 = sha1($data);
$enc = openssl_encrypt($data, 'DES-ECB', $key);
$rc4 = openssl_encrypt($data, 'rc4', $key);
`, ["MD5", "SHA-1", "DES", "RC4"], [], "auth.php", ["ECB Mode", "PHP openssl_encrypt"]);

check("Ruby: OpenSSL RSA 1024 + MD5 digest", `
require 'openssl'
key = OpenSSL::PKey::RSA.new(1024)
digest = Digest::MD5.hexdigest(data)
cipher = OpenSSL::Cipher.new('DES-EDE3-CBC')
`, ["RSA-1024", "MD5", "3DES"], [], "auth.rb", ["DES", "CBC Mode", "Ruby OpenSSL RSA"]);

check("Rust: md5 crate + DES", `
use md5::{Md5, Digest};
let mut hasher = Md5::new();
use des::Des;
let cipher = Des::new(key.into());
`, ["MD5", "DES"], [], "crypto.rs", ["Rust DES"]);

check("C/C++: OpenSSL EVP des-ecb + MD5_Init", `
#include <openssl/evp.h>
EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
EVP_EncryptInit_ex(ctx, EVP_des_ecb(), NULL, key, NULL);
MD5_Init(&md5ctx);
`, ["DES", "MD5"], [], "crypto.c", ["C OpenSSL DES", "ECB Mode"]);

// =====================================================================
// 3. CONFIGURATION FILES
// =====================================================================
console.log("\n── 3. Configuration files ──");

check("nginx: SSLv3 + TLS 1.0 + RC4 + EXPORT + 3DES ciphers", `
ssl_protocols SSLv3 TLSv1;
ssl_ciphers EXP-RC4-MD5:TLS_RSA_WITH_3DES_EDE_CBC_SHA:RC4-SHA;
`, ["SSLv3", "TLS 1.0", "RC4", "3DES", "TLS EXPORT Cipher"], [], "nginx.conf",
   ["MD5", "TLS RC4 Cipher", "TLS 3DES Cipher", "TLS Static RSA Key Exchange", "TLS 1.2", "Cipher Suite"]);

check("nginx: bare TLSv1 fires TLS 1.0; explicit TLSv1.2 also fires (both present)", `
ssl_protocols TLSv1 TLSv1.2;
`, ["TLS 1.0", "TLS 1.2"], ["TLS 1.1", "SSLv3"], "nginx2.conf", []);

check("nginx: modern-only config is clean", `
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305;
`, [], ["TLS 1.0", "TLS 1.1", "SSLv3", "RC4", "3DES", "TLS EXPORT Cipher"], "nginx3.conf",
   ["TLS 1.2", "Cipher Suite", "ECDSA", "ECDH", "AES-256"]);

check("sshd: ssh-rsa + group1-sha1 + group14-sha1", `
HostKeyAlgorithms ssh-rsa
KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
`, ["ssh-rsa", "DH-Group1-SHA1", "DH-Group14-SHA1"], [], "sshd_config",
   ["SHA-1", "DH Generic (quantum)"]);

check("OpenSSL.cnf: default TLS version", `
[system_default_sect]
MinProtocol = TLSv1
CipherString = DEFAULT:@SECLEVEL=1
`, ["TLS 1.0"], [], "openssl.cnf", ["Cipher Suite"]);

check("Apache: negated -SSLv3 NOT flagged; +TLSv1 flagged", `
<VirtualHost *:443>
  SSLProtocol all -SSLv3 +TLSv1
</VirtualHost>
`, ["TLS 1.0"], ["SSLv3"], "httpd.conf", []);

// =====================================================================
// 4. PROTOCOLS & CIPHER SUITES
// =====================================================================
console.log("\n── 4. Protocols & cipher suites ──");

check("Insecure protocols: Telnet + FTP + WEP + JWT none + LDAP", `
conn = telnet://admin:pass@10.0.0.1
ftp://files.example.com/pub
wifi = WEP
alg: none  # JWT
url = ldap://
`, ["Telnet", "FTP (unencrypted)", "WEP", "JWT none algorithm", "LDAP (no TLS)"], [], "protocols.conf");

check("Key sizes: DH-512 + RSA-512", `
dhparams = DH-512
keysize = RSA-512
`, ["DH Small Group", "RSA-512"], [], "keys.conf", ["DH Generic (quantum)"]);

check("Legacy symmetric: SEED/IDEA/ARIA real usage fires (case-sensitive rules intact)", `
cipher = SEED-CBC
algo = IDEA
cipher3 = ARIA-128-GCM
`, ["SEED", "IDEA", "ARIA"], [], "kisa.txt", ["CBC Mode"]);

// =====================================================================
// 5. FALSE-POSITIVE REGRESSIONS
// =====================================================================
console.log("\n── 5. False-positive regressions ──");

check("Clean: AES-256-GCM + SHA-384 + ML-KEM + ML-DSA + TLS 1.3", `
cipher = AES-256-GCM
hash = SHA-384
kex = ML-KEM-768 (Kyber)
sign = ML-DSA-65 (Dilithium)
sig2 = SLH-DSA-192
protocol = TLS 1.3
mac = HMAC-SHA-384
`, [], ["MD5", "SHA-1", "DES", "3DES", "RC4", "TLS 1.0", "TLS 1.1", "SSLv3", "RSA-1024", "DSA", "HMAC-SHA1"], "clean.py");

check("Words: 'good idea' / 'random seed' / 'opera aria' / 'tiger woods' are clean", `
we had a good idea about the project
rng = init(random seed)
the opera aria was beautiful
the tiger walked in the jungle
`, [], ["IDEA", "SEED", "ARIA", "Tiger"], "words.txt");

check("PQC names: ML-DSA / SLH-DSA / ML-KEM do not fire DSA or weak rules", `
sig = ML-DSA-65
sig2 = SLH-DSA-192
kex = ML-KEM-768
`, [], ["DSA", "HMAC-SHA1", "HMAC-MD5"], "pqc-clean.txt");

check("Precision: AES-256 does not fire AES-128/AES-192 rules", `
key = AES-256
mode = AES-256-GCM
`, [], ["AES-128", "AES-192"], "aes.java", ["AES-256"]);

check("Precision: SHA-256/384/512 fire their own rules, not SHA-1 or MD5", `
h1 = SHA-256
h2 = SHA-384
h3 = SHA-512
`, ["SHA-256", "SHA-512"], ["SHA-1", "MD5"], "hash.java", ["SHA-384"]);

check("Precision: salt/seed variables in code are not crypto rules", `
const salt = await bcrypt.genSalt(12);
const seedValue = 42;
user.update({ idea_count: 3 });
`, [], ["IDEA", "SEED"], "auth.js", []);

// =====================================================================
// 6. EDGE CASES
// =====================================================================
console.log("\n── 6. Edge cases ──");

ok("Empty input: no findings, no crash", scanText("", "empty.txt").length === 0);
ok("Whitespace-only input: no findings", scanText("   \n\t\n  ", "ws.txt").length === 0);

const crlf = "line one\r\nmd5 = hashlib.md5(x)\r\nline three\r\n";
const crlfFindings = scanText(crlf, "crlf.py");
ok("CRLF line endings: finding on correct line 2",
   crlfFindings.length >= 1 && crlfFindings[0].line === 2,
   `got line ${crlfFindings[0]?.line}, ${crlfFindings.length} findings`);

const unicode = "café 中文 emoji 🔐 md5(data) →ハッシュ\n".repeat(5);
const uniFindings = scanText(unicode, "uni.py");
ok("Unicode content handled without crash", uniFindings.length === 5, `got ${uniFindings.length}`);

const longLine = "// " + "x".repeat(3000) + " md5 inside a minified line";
const longFindings = scanText(longLine, "min.js");
ok("Oversized (>2000 char) minified lines skipped safely", longFindings.length === 0,
   `got ${longFindings.length}`);

const binaryish = "data\\x00\\x01\\x02" + String.fromCharCode(0, 1, 2, 200, 255) + "md5";
scanText(binaryish, "blob.bin");
ok("Binary-ish bytes: no crash", true);

const nested = "use MD5() in a function(md5(SHA1(x)))";
const nestedF = scanText(nested, "nested.txt");
const nestedNames = new Set(nestedF.map((f) => f.rule.name));
ok("Nested/multiple matches on one line: both MD5 occurrences + SHA-1 reported",
   nestedNames.has("MD5") && nestedNames.has("SHA-1") && nestedF.length === 3,
   `got ${nestedF.length} findings: ${[...nestedNames].join(", ")}`);

// =====================================================================
// 7. AGGREGATION & MULTI-FILE
// =====================================================================
console.log("\n── 7. Aggregation & multi-file ──");

const agg = aggregateResults(scanText("use MD5 and SHA-1 and DES here", "agg.txt"), 1);
ok("Aggregation: counts + severities + unique algorithms",
   agg.summary.totalFindings === 3 && agg.summary.critical >= 3 && agg.summary.uniqueAlgorithms.length === 3,
   `total=${agg.summary.totalFindings} crit=${agg.summary.critical} uniq=${agg.summary.uniqueAlgorithms.length}`);

const multi = aggregateResults(
  [...scanText("md5 hash", "a.py"), ...scanText("RC4 cipher", "b.js")],
  2
);
ok("Multi-file scan: files counted, findings merged",
   multi.summary.totalFilesScanned === 2 && multi.summary.totalFindings === 2,
   `files=${multi.summary.totalFilesScanned} findings=${multi.summary.totalFindings}`);

// =====================================================================
// 8. QUANTUM READINESS SCORE v2.1
// =====================================================================
console.log("\n── 8. Quantum Readiness Score v2.1 ──");

const cleanReport = buildQuantumScore([], 1);
ok("Clean codebase scores 100 / grade A / Low Detected Risk",
   cleanReport.score === 100 && cleanReport.grade === "A" && cleanReport.level === "Low Detected Risk",
   `score=${cleanReport.score} grade=${cleanReport.grade}`);

ok("All 5 factors at 100 for clean codebase",
   cleanReport.factors.length === 5 && cleanReport.factors.every((f) => f.score === 100));

const weightSum = cleanReport.factors.reduce((a, f) => a + f.weight, 0);
ok("Factor weights sum to 1.0", Math.abs(weightSum - 1) < 1e-9, `sum=${weightSum}`);

const mildFindings = scanText("mac = HMAC-SHA1 for legacy endpoint", "mild.txt");
const mildReport = buildQuantumScore(mildFindings, 1);
const severeFindings = [
  ...scanText("RSA.generate(1024)", "sev1.py"),
  ...scanText("ssl_protocols SSLv3 TLSv1;", "nginx.conf"),
  ...scanText("crypto.createHash('md5')", "sev2.js"),
  ...scanText("AES.MODE_ECB", "sev3.py"),
];
const severeReport = buildQuantumScore(severeFindings, 4);
ok("Monotonicity: clean > mild > severe",
   cleanReport.score > mildReport.score && mildReport.score > severeReport.score,
   `clean=${cleanReport.score} mild=${mildReport.score} severe=${severeReport.score}`);

ok("Severe corpus grades worse than mild corpus", severeReport.grade > mildReport.grade,
   `mild=${mildReport.grade} severe=${severeReport.grade}`);

ok("Grade bands sane (score 100=A, 0=F)",
   buildQuantumScore([], 1).grade === "A" && severeReport.grade !== "A");

const repeatFindings = scanText("md5(x)\nmd5(y)\nmd5(z)\nmd5(w)\n", "rep.py");
const onceFindings = scanText("md5(x)\n", "once.py");
const repReport = buildQuantumScore(repeatFindings, 1);
const onceReport = buildQuantumScore(onceFindings, 1);
ok("Repeated usage of same algorithm lowers score further (amplification, capped)",
   repReport.score < onceReport.score && onceReport.score - repReport.score <= 10,
   `once=${onceReport.score} rep=${repReport.score}`);

// HNDL: pure key-exchange findings must be worse than pure hash findings
const kexFindings = scanText("kex = X25519\nkex2 = ECDH P-256\n", "kex.txt");
const hashFindings = scanText("h = RIPEMD-160\n", "hash.txt");
const kexReport = buildQuantumScore(kexFindings, 1);
const hashReport = buildQuantumScore(hashFindings, 1);
ok("HNDL factor: key-exchange risk scores lower than hash-only risk",
   kexReport.factors.find((f) => f.key === "hndl")!.score <
   hashReport.factors.find((f) => f.key === "hndl")!.score);

// Urgency: deadline parsing
const urgentFindings = scanText("h = MD5(data)", "u.py");
const urgentReport = buildQuantumScore(urgentFindings, 1);
const md5Rule = urgentFindings[0].rule;
ok("Urgency factor parses earliest NIST deadline from rule metadata",
   urgentReport.factors.find((f) => f.key === "urgency")!.detail.length > 10,
   `deadline="${md5Rule.migrationDeadline}"`);

// Agility: unverified text references must never raise the score.
const noPqc = buildQuantumScore(scanText("h = MD5(data)", "a.py"), 1);
const withPqc = buildQuantumScore(scanText("h = MD5(data)", "a.py"), 1, { filesWithPqc: 1, signals: ["ML-KEM-768", "Kyber"] });
const noPqcAgility = noPqc.factors.find((f) => f.key === "agility")!.score;
const withPqcAgility = withPqc.factors.find((f) => f.key === "agility")!.score;
ok("Crypto-agility: unverified PQC references preserve the baseline (40 -> 40)",
   withPqc.score === noPqc.score && noPqcAgility === 40 && withPqcAgility === 40,
   `noPqc=${noPqcAgility} withPqc=${withPqcAgility}`);

ok("detectPqcSignals finds ML-KEM/Kyber/post-quantum terms",
   (() => {
     const sigs = detectPqcSignals("we use ML-KEM-768 with X25519MLKEM768 hybrid and post-quantum signs via ML-DSA-65");
     return sigs.length >= 3;
   })());

ok("detectPqcSignals ignores plain English",
   detectPqcSignals("the quick brown fox implements a good idea").length === 0);

// Determinism
const det1 = JSON.stringify(buildQuantumScore(severeFindings, 4));
const det2 = JSON.stringify(buildQuantumScore(severeFindings, 4));
ok("Score is deterministic (identical runs => identical reports)", det1 === det2);

// API integration: aggregateResults includes readiness
ok("aggregateResults returns readiness report",
   agg.readiness !== undefined && typeof agg.readiness.score === "number" && agg.readiness.factors.length === 5);

// Full pipeline sanity via API-shaped call
const pipeline = aggregateResults(
  [...scanText("RSA.generate(2048)", "p.py"), ...scanText("md5 hash with ML-KEM-768 planned", "q.js")],
  2,
  { filesWithPqc: 1, signals: ["ML-KEM-768"] }
);
ok("Full pipeline: report has topRisks, byCategory, hndl, effort, urgency",
   pipeline.readiness.topRisks.length > 0 &&
   pipeline.readiness.byCategory.length > 0 &&
   pipeline.readiness.hndl.level.length > 0 &&
   pipeline.readiness.effort.level.length > 0 &&
   pipeline.readiness.urgency.earliestDeadlineYear === null);

// =====================================================================
// 9. ACCURACY METRICS ON LABELED CORPUS
// =====================================================================
console.log("\n── 9. Accuracy metrics (labeled corpus) ──");

interface LabeledSample {
  label: string;
  text: string;
  expect: string[];
  allow: string[]; // rules that may legitimately co-fire (overlapping rules)
}

const corpus: LabeledSample[] = [
  { label: "py-md5", text: "hashlib.md5(data)", expect: ["MD5", "Python hashlib md5"], allow: [] },
  { label: "py-sha1", text: "hashlib.sha1(data)", expect: ["SHA-1"], allow: ["Python hashlib sha1"] },
  { label: "py-des", text: "DES.new(key, DES.MODE_ECB)", expect: ["DES", "ECB Mode"], allow: ["PyCryptodome DES"] },
  { label: "py-rc4", text: "ARC4.new(key)", expect: ["RC4", "PyCryptodome RC4"], allow: [] },
  { label: "java-pkcs1", text: 'Cipher.getInstance("RSA/ECB/PKCS1Padding")', expect: ["RSA PKCS#1 v1.5"], allow: ["ECB Mode", "Java Cipher ECB"] },
  { label: "java-3des", text: 'Cipher.getInstance("DESede/ECB/PKCS5Padding")', expect: ["3DES"], allow: ["DES", "ECB Mode", "Java Cipher DES", "Java Cipher 3DES", "Java Cipher ECB"] },
  { label: "java-tls11", text: 'SSLContext.getInstance("TLSv1.1")', expect: ["TLS 1.1"], allow: [] },
  { label: "go-md5", text: "md5.Sum(data)", expect: ["MD5"], allow: ["Go crypto/md5"] },
  { label: "go-rsa1024", text: "rsa.GenerateKey(rand.Reader, 1024)", expect: ["RSA-1024"], allow: [] },
  { label: "cs-md5", text: "MD5.Create()", expect: ["C# MD5"], allow: ["MD5"] },
  { label: "cs-3des", text: "TripleDES.Create()", expect: ["C# DES"], allow: ["3DES"] },
  { label: "nginx-sslv3", text: "ssl_protocols SSLv3;", expect: ["SSLv3"], allow: [] },
  { label: "nginx-tls10", text: "ssl_protocols TLSv1;", expect: ["TLS 1.0"], allow: [] },
  { label: "ssh-rsa", text: "HostKeyAlgorithms ssh-rsa", expect: ["ssh-rsa"], allow: [] },
  { label: "dh-group1", text: "KexAlgorithms diffie-hellman-group1-sha1", expect: ["DH-Group1-SHA1"], allow: ["SHA-1", "DH Generic (quantum)"] },
  { label: "pqc-clean", text: "kex = ML-KEM-768", expect: [], allow: [] },
  { label: "aesgcm-clean", text: "cipher = AES-256-GCM", expect: [], allow: ["AES-256"] },
  { label: "tls13-clean", text: "protocol = TLS 1.3", expect: [], allow: [] },
  { label: "words-clean", text: "a good idea with a random seed", expect: [], allow: [] },
  { label: "empty-clean", text: "", expect: [], allow: [] },
];

let tp = 0, fp = 0, fn = 0, tn = 0;
for (const sample of corpus) {
  const detected = new Set(scanText(sample.text, sample.label + ".txt").map((f) => f.rule.name));
  for (const e of sample.expect) {
    if (detected.has(e)) tp++; else fn++;
  }
  for (const d of detected) {
    if (!sample.expect.includes(d) && !sample.allow.includes(d)) fp++;
  }
  if (sample.expect.length === 0 && detected.size === 0) tn++;
}
const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
console.log(`        Corpus: ${corpus.length} samples | TP=${tp} FP=${fp} FN=${fn} TN=${tn}`);
console.log(`        Precision=${(precision * 100).toFixed(1)}%  Recall=${(recall * 100).toFixed(1)}%  F1=${(f1 * 100).toFixed(1)}%`);
ok("Precision >= 95% on labeled corpus", precision >= 0.95, `precision=${(precision * 100).toFixed(1)}%`);
ok("Recall >= 90% on labeled corpus", recall >= 0.9, `recall=${(recall * 100).toFixed(1)}%`);

// =====================================================================
// 10. PERFORMANCE BENCHMARK
// =====================================================================
console.log("\n── 10. Performance benchmark ──");

const VULN_LINES = [
  "h = hashlib.md5(data).hexdigest()",
  "key = RSA.generate(2048)",
  "cipher = AES.new(key, AES.MODE_ECB)",
  "ctx = SSLContext(ssl.PROTOCOL_TLSv1)",
  "const bad = crypto.createHash('sha1').update(x).digest('hex');",
];
const CLEAN_LINES = [
  "const total = items.reduce((a, b) => a + b.value, 0);",
  "logger.info('request completed', { ms: elapsed });",
  "if (user.isAdmin && resource.ownerId === user.id) { allow(); }",
  "data = json.loads(response.text)",
  "return { ok: true, savedAt: new Date().toISOString() };",
];
const benchLines: string[] = [];
for (let i = 0; i < 4000; i++) {
  benchLines.push((i % 2 === 0 ? VULN_LINES : CLEAN_LINES)[i % 5]);
  benchLines.push(`// padding line ${i} with some ordinary code ${Math.sqrt(i).toFixed(3)}`);
}
const benchCode = benchLines.join("\n");
const benchBytes = Buffer.byteLength(benchCode, "utf8");
const t0 = Date.now();
const benchFindings = scanText(benchCode, "bench.js");
const dt = Date.now() - t0;
const linesPerSec = Math.round(benchLines.length / (dt / 1000));
const mbPerSec = ((benchBytes / 1024 / 1024) / (dt / 1000)).toFixed(1);
console.log(`        Scanned ${benchLines.length.toLocaleString()} lines (${(benchBytes / 1024).toFixed(0)} KB) in ${dt} ms`);
console.log(`        Throughput: ${linesPerSec.toLocaleString()} lines/s | ${mbPerSec} MB/s | ${benchFindings.length} findings`);
ok("Benchmark completes under 30s", dt < 30000, `${dt} ms`);
ok("Benchmark finds the planted vulnerable lines",
   benchFindings.length >= 2400, `got ${benchFindings.length}`);

// =====================================================================
// RESULTS
// =====================================================================
console.log("\n═══ RESULTS ═══");
console.log(`Passed: ${passed}   Failed: ${failed}`);
if (failures.length) {
  console.log("\nFailures:");
  failures.forEach((f) => console.log("  - " + f));
  process.exit(1);
} else {
  console.log("All tests passed ✓");
}
