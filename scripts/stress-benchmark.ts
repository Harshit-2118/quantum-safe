/**
 * QuantumSafe Scanner — Stress & Scale Benchmark Suite
 * =====================================================
 * Goes beyond correctness (that's test-scanner.ts, 59 tests). This suite answers:
 *   A. How deep is the crypto detection on REALISTIC multi-vuln files?
 *   B. How fast / how big can it scan?  (256 KB -> 16 MB ladder, planted-vuln recall)
 *   C. Does it survive hostile shapes?  (minified, binary, dense-match, unicode)
 *   D. How does it handle a 300-file batch?  (volume + score pipeline)
 *   E. Capacity verdict with pass/fail thresholds (CI-friendly exit code)
 *
 * Run:   npm run stress          (default ladder: 256 KB / 1 MB / 4 MB)
 *        npm run stress -- --full   (adds 16 MB monster + 1000-file batch)
 */
import { scanText, aggregateResults } from "../src/lib/scanner";
import { buildQuantumScore } from "../src/lib/quantum-score";
import { DETECTION_RULES, type Finding } from "../src/lib/crypto-rules";

// ---------------------------------------------------------------- helpers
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

function now() {
  return performance.now();
}

function fmtInt(n: number) {
  return n.toLocaleString("en-US");
}

// Deterministic RNG so every run benchmarks the exact same workload
function mulberry32(seed: number) {
  return function () {
    let t = (seed += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const FULL = process.argv.includes("--full");

/** Crypto-free filler lines (verified: 0 findings expected on any of these) */
const FILLER: string[] = [
  "  int batch = orders.size() + pending.size();",
  "  for (int i = 0; i < batch; i++) { total += i * 2; }",
  '  logger.info("processed batch " + i + " of " + batch);',
  "  if (total > limit) { total = limit; }",
  "  String label = row.get(0) + \":\" + row.get(1);",
  "  List<int[]> chunks = new ArrayList<>();",
  "  result.put(label, total / Math.max(1, batch));",
  "  boolean ok2 = (i % 3 == 0) && (batch > 10);",
  "  try { Thread.sleep(1); } catch (Exception ignored) { }",
  "  cache.put(i, label.toUpperCase());",
  "  double avg = total / (double) Math.max(1, i);",
  "  return new Summary(batch, total, avg, ok2);",
];

/** One vulnerable line, kept short so it never trips the 2000-char line guard */
const PLANT = '  byte[] ct = Cipher.getInstance("DES/ECB/PKCS5Padding").doFinal(data);';

interface BigFile {
  content: string;
  plantedLines: number[];
  lineCount: number;
}

/** Generate a large Java-ish file with a planted vuln every `everyN` lines */
function generateBigFile(targetBytes: number, everyN: number, seed: number): BigFile {
  const rnd = mulberry32(seed);
  const lines: string[] = ["// Generated load-test payload", "public class LoadTest {"];
  const planted: number[] = [];
  let bytes = 60;
  let lineNo = 2;
  while (bytes < targetBytes) {
    lineNo++;
    if (lineNo % everyN === 0) {
      lines.push(PLANT);
      planted.push(lineNo);
    } else {
      lines.push(FILLER[Math.floor(rnd() * FILLER.length)]);
    }
    bytes += lines[lines.length - 1].length + 1;
  }
  lines.push("}");
  return { content: lines.join("\n"), plantedLines: planted, lineCount: lines.length };
}

interface LadderRow {
  label: string;
  ms: number;
  lines: number;
  linesPerSec: number;
  mbPerSec: number;
  planted: number;
  missed: number;
  falsePositives: number;
}

const ladderRows: LadderRow[] = [];

function runLadderStep(label: string, file: BigFile): void {
  const t0 = now();
  const findings = scanText(file.content, `${label}.java`);
  const ms = now() - t0;

  const hitLines = new Set(findings.map((f) => f.line));
  const missed = file.plantedLines.filter((l) => !hitLines.has(l)).length;
  const plantedSet = new Set(file.plantedLines);
  const falsePositives = findings.filter((f) => !plantedSet.has(f.line)).length;

  ladderRows.push({
    label,
    ms,
    lines: file.lineCount,
    planted: file.plantedLines.length,
    missed,
    falsePositives,
    linesPerSec: file.lineCount / (ms / 1000),
    mbPerSec: file.content.length / 1024 / 1024 / (ms / 1000),
  });
}

// ---------------------------------------------------------------- banner
console.log(`\n═══ QuantumSafe Scanner — Stress & Scale Suite ═══`);
console.log(`    ${DETECTION_RULES.length} rules loaded · mode: ${FULL ? "FULL (16 MB + 1000 files)" : "standard (4 MB + 300 files)"}\n`);

// =====================================================================
// A. DEPTH — realistic multi-vuln files (must-find every seeded vuln)
// =====================================================================
console.log("── A. Depth: realistic multi-vuln files ──");

const REAL_FILES: { name: string; text: string; must: string[]; allow: string[] }[] = [
  {
    name: "PaymentService.java",
    must: ["RSA PKCS#1 v1.5", "3DES", "SHA-1", "TLS 1.1", "RSA-1024"],
    allow: ["ECB Mode", "DES", "CBC Mode", "Java Cipher DES", "Java Cipher 3DES", "Java Cipher ECB", "SHA-1"],
    text: `public class PaymentService {
  private static final Logger LOG = LoggerFactory.getLogger("pay");
  public Receipt charge(Order o) {
    Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    Cipher legacy = Cipher.getInstance("DESede/ECB/PKCS5Padding");
    Signature s = Signature.getInstance("SHA1withRSA");
    SSLContext ctx = SSLContext.getInstance("TLSv1.1");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(1024);
    LOG.info("charging order {}", o.id());
    return new Receipt(o.id(), s.sign(o.bytes()));
  }
}`,
  },
  {
    name: "user_store.py",
    must: ["MD5", "SHA-1", "DES", "RC4", "RSA-1024"],
    allow: ["Python hashlib md5", "Python hashlib sha1", "PyCryptodome DES", "PyCryptodome RC4", "ECB Mode", "CBC Mode", "Blowfish"],
    text: `import hashlib
from Crypto.Cipher import DES, ARC4
from Crypto.PublicKey import RSA

def store_password(pw):
    digest = hashlib.md5(pw).hexdigest()
    legacy = hashlib.sha1(pw).digest()
    box = DES.new(k8, DES.MODE_ECB)
    stream = ARC4.new(k5)
    identity = RSA.generate(1024)
    return digest, legacy, box, stream, identity`,
  },
  {
    name: "api_gateway.js",
    must: ["MD5", "SHA-1", "3DES", "RC4"],
    allow: ["Node crypto md5", "Node crypto sha1", "Node crypto RC4", "DES", "CBC Mode"],
    text: `const crypto = require('crypto');

function fingerprint(payload) {
  const weak = crypto.createHash('md5').update(payload).digest('hex');
  const old = crypto.createHash('sha1').update(payload).digest('hex');
  const box = crypto.createCipheriv('des-ede3-cbc', k24, iv);
  const stream = crypto.createCipheriv('rc4', k5, '');
  return { weak, old, box, stream };
}

module.exports = { fingerprint };`,
  },
  {
    name: "legacy_sync.go",
    must: ["MD5", "DES", "RSA-1024"],
    allow: ["Go crypto/md5", "Go crypto/des"],
    text: `package sync

import (
  "crypto/md5"
  "crypto/des"
  "crypto/rsa"
)

func Fingerprint(b []byte) [16]byte {
  return md5.Sum(b)
}

func Encrypt(b, key []byte) ([]byte, error) {
  block, err := des.NewCipher(key)
  return block, err
}

func Identity() (*rsa.PrivateKey, error) {
  return rsa.GenerateKey(rand.Reader, 1024)
}`,
  },
  {
    name: "PaymentGateway.cs",
    must: ["C# MD5", "C# DES", "C# RSA PKCS1"],
    allow: ["MD5", "3DES"],
    text: `using System.Security.Cryptography;

public sealed class PaymentGateway {
  public byte[] Tag(byte[] data) {
    using var weak = MD5.Create();
    return weak.ComputeHash(data);
  }
  public byte[] Seal(byte[] data) {
    using var old = TripleDES.Create();
    return old.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
  }
  public byte[] Wrap(byte[] key) {
    using var rsa = RSA.Create();
    return rsa.Encrypt(key, RSAEncryptionPadding.Pkcs1);
  }
}`,
  },
  {
    name: "nginx-legacy.conf",
    must: ["SSLv3", "TLS 1.0", "RC4", "3DES", "TLS EXPORT Cipher"],
    allow: ["MD5", "TLS RC4 Cipher", "TLS 3DES Cipher", "TLS Static RSA Key Exchange"],
    text: `server {
  listen 443 ssl;
  ssl_protocols SSLv3 TLSv1;
  ssl_ciphers EXP-RC4-MD5:TLS_RSA_WITH_3DES_EDE_CBC_SHA:RC4-SHA;
  location / { root /var/www; }
}`,
  },
  {
    name: "sshd_config",
    must: ["ssh-rsa", "DH-Group1-SHA1", "DH-Group14-SHA1"],
    allow: ["SHA-1", "DH Generic (quantum)"],
    text: `Port 22
HostKeyAlgorithms ssh-rsa
KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
PasswordAuthentication no`,
  },
  {
    name: "db_encrypt.php",
    must: ["MD5", "SHA-1", "DES", "RC4"],
    allow: ["ECB Mode"],
    text: `<?php
function legacyHash($row) {
  $weak = md5($row['name']);
  $old  = sha1($row['created_at']);
  $ct   = openssl_encrypt($row['payload'], 'DES-ECB', $k8);
  $st   = openssl_encrypt($row['meta'], 'rc4', $k5);
  return [$weak, $old, $ct, $st];
}`,
  },
];

let depthOk = 0;
for (const rf of REAL_FILES) {
  const t0 = now();
  const findings = scanText(rf.text, rf.name);
  const detected = new Set(findings.map((f) => f.rule.name));
  const missing = rf.must.filter((m) => !detected.has(m));
  // FP guard: a realistic file whose ONLY finding-rules are expected or known-collateral
  const strays = [...detected].filter((d) => !rf.must.includes(d) && !rf.allow.includes(d));
  const pass = missing.length === 0 && strays.length === 0;
  if (pass) {
    depthOk++;
    passed++;
    console.log(`  PASS  ${rf.name} — all ${rf.must.length} seeded vulns found in ${Math.round(now() - t0)}ms`);
  } else {
    failed++;
    if (missing.length) failures.push(`[depth:${rf.name}] MISSED: ${missing.join(", ")}`);
    if (strays.length) failures.push(`[depth:${rf.name}] UNEXPECTED: ${strays.join(", ")}`);
    console.log(`  FAIL  ${rf.name} — missed: ${missing.join(", ") || "none"} | unexpected: ${strays.join(", ") || "none"}`);
  }
}
ok(`Depth: ${depthOk}/${REAL_FILES.length} realistic files fully detected`, depthOk === REAL_FILES.length);

// =====================================================================
// B. SIZE LADDER — throughput + planted-vuln recall at scale
// =====================================================================
console.log("\n── B. Size ladder (planted vuln every 100 lines) ──");

const LADDER: [string, number][] = [
  ["256KB", 256 * 1024],
  ["1MB", 1024 * 1024],
  ["4MB", 4 * 1024 * 1024],
];
if (FULL) LADDER.push(["16MB", 16 * 1024 * 1024]);

for (const [label, bytes] of LADDER) {
  const t0 = now();
  const file = generateBigFile(bytes, 100, 42);
  const genMs = Math.round(now() - t0);
  void genMs;
  runLadderStep(label, file);
}

for (const r of ladderRows) {
  console.log(
    `  ${r.label.padEnd(5)} ${String(fmtInt(r.lines)).padStart(8)} lines  ${String(r.ms.toFixed(0) + "ms").padStart(8)}  ` +
      `${Math.round(r.linesPerSec).toLocaleString("en-US").padStart(9)} lines/s  ` +
      `${r.mbPerSec.toFixed(1)} MB/s  recall ${(100 * (r.planted - r.missed) / r.planted).toFixed(1)}%  ` +
      `fp=${r.falsePositives}`
  );
}
const worstRecall = Math.min(...ladderRows.map((r) => (r.planted - r.missed) / r.planted));
ok("Planted-vuln recall = 100% at every size", worstRecall === 1,
  `worst recall ${(worstRecall * 100).toFixed(2)}%`);
ok("Zero false positives in generated clean filler",
  ladderRows.every((r) => r.falsePositives === 0),
  ladderRows.map((r) => `${r.label}:fp=${r.falsePositives}`).join(" "));

// =====================================================================
// C. HOSTILE SHAPES
// =====================================================================
console.log("\n── C. Hostile shapes ──");

// C1. Minified bundle: one 2 MB line — must be skipped fast, zero findings
{
  const minified = "var a=1;" + "x=1;o={p:1};".repeat(250_000); // single 2 MB line
  const t0 = now();
  const f = scanText(minified, "bundle.min.js");
  const ms = now() - t0;
  ok(`Minified 2 MB single-line bundle: skipped safely (${ms.toFixed(0)}ms, ${f.length} findings)`,
    f.length === 0 && ms < 800, `${ms.toFixed(0)}ms, findings=${f.length}`);
}

// C2. Binary blob: control bytes + newlines — no crash, no findings
{
  const rnd = mulberry32(7);
  const parts: string[] = [];
  for (let i = 0; i < 512 * 1024; i++) {
    const b = rnd() < 0.06 ? 10 : 1 + Math.floor(rnd() * 31); // mostly control bytes, some \n
    parts.push(String.fromCharCode(b));
  }
  const binary = parts.join("");
  const t0 = now();
  let f: Finding[] = [];
  try {
    f = scanText(binary, "firmware.bin");
  } catch (e) {
    ok("Binary blob: no crash", false, String(e));
  }
  const ms = now() - t0;
  ok(`Binary 512 KB blob: no crash, no phantom findings (${ms.toFixed(0)}ms)`,
    f.length === 0 && ms < 3000, `${ms.toFixed(0)}ms, findings=${f.length}`);
}

// C3. Dense-match line: 2000 chars of back-to-back vulns
{
  const one = 'Cipher.getInstance("DES/ECB/PKCS5Padding");';
  const dense = ("  " + one).repeat(Math.floor(2000 / (one.length + 2)) - 1);
  const t0 = now();
  const f = scanText(dense, "dense.java");
  const ms = now() - t0;
  ok(`Dense line (${f.length} matches on ONE line): matched all, ${ms.toFixed(1)}ms`,
    f.length >= 30 && ms < 800, `findings=${f.length}, ${ms.toFixed(1)}ms`);
}

// C4. Unicode-heavy file with planted vulns
{
  const rnd = mulberry32(99);
  const uni = ["  // ✓ 检查 🚀 el resultado → ελέγξτε", "  String s = \"日本語 ✓ स्वागत\";"];
  const lines: string[] = ["// unicode stress"];
  const planted: number[] = [];
  for (let i = 0; i < 3000; i++) {
    if (i % 100 === 50) {
      lines.push(PLANT);
      planted.push(lines.length);
    } else {
      lines.push(uni[Math.floor(rnd() * uni.length)]);
    }
  }
  const content = lines.join("\n");
  const t0 = now();
  const f = scanText(content, "unicode.java");
  const ms = now() - t0;
  const hit = new Set(f.map((x) => x.line));
  const missed = planted.filter((l) => !hit.has(l)).length;
  ok(`Unicode 3k lines: recall ${(100 * (planted.length - missed) / planted.length).toFixed(0)}%, ${ms.toFixed(0)}ms`,
    missed === 0 && ms < 3000, `missed=${missed}, ${ms.toFixed(0)}ms`);
}

// =====================================================================
// D. BATCH VOLUME — 300 files + full score pipeline
// =====================================================================
console.log("\n── D. Batch volume ──");

{
  const fileCount = FULL ? 1000 : 300;
  const rnd = mulberry32(1234);
  const vulnLines = [
    PLANT,
    '  String tag = new String(org.apache.commons.codec.digest.DigestUtils.md5(raw));',
    '  byte[] wrapped = Cipher.getInstance("RSA/ECB/PKCS1Padding").doFinal(kek);',
  ];
  const files: string[] = [];
  let expectedVulnFiles = 0;
  for (let i = 0; i < fileCount; i++) {
    const isVuln = i % 5 === 0;
    if (isVuln) expectedVulnFiles++;
    const body: string[] = [`// file ${i}`, isVuln ? "public class Vuln {" : "public class Clean {"];
    for (let j = 0; j < 58; j++) {
      body.push(isVuln && j % 20 === 0 ? vulnLines[j % vulnLines.length] : FILLER[Math.floor(rnd() * FILLER.length)]);
    }
    body.push("}");
    files.push(body.join("\n"));
  }

  const t0 = now();
  const all: Finding[] = [];
  for (let i = 0; i < files.length; i++) {
    all.push(...scanText(files[i], `src/File${i}.java`));
  }
  const scanMs = now() - t0;

  const t1 = now();
  const result = aggregateResults(all, files.length);
  const score = buildQuantumScore(all, files.length, { filesWithPqc: 0, signals: [] });
  const scoreMs = now() - t1;

  const totalLines = files.reduce((a, f) => a + f.split("\n").length, 0);
  console.log(
    `  ${files.length} files · ${fmtInt(totalLines)} lines · ${scanMs.toFixed(0)}ms scan ` +
      `(${fmtInt(Math.round(totalLines / (scanMs / 1000)))} lines/s) · ${all.length} findings · ` +
      `score ${score.score}/100 ${score.grade} in ${scoreMs.toFixed(1)}ms`
  );

  ok(`Batch: every vuln file flagged, clean files untouched`,
    result.summary.totalFilesScanned === files.length &&
      all.length >= expectedVulnFiles * 3 &&
      new Set(all.map((f) => f.file)).size === expectedVulnFiles,
    `findings=${all.length}, vuln-files-flagged=${new Set(all.map((f) => f.file)).size}/${expectedVulnFiles}`);
  ok(`Batch time ${scanMs.toFixed(0)}ms < ${FULL ? 60000 : 20000}ms`, scanMs < (FULL ? 60000 : 20000),
    `${scanMs.toFixed(0)}ms`);
  ok(`Score pipeline on ${fmtInt(all.length)} findings: ${scoreMs.toFixed(1)}ms < 100ms`, scoreMs < 100,
    `${scoreMs.toFixed(1)}ms`);
  ok("Score deterministic under load", score.grade === aggregateResults(all, files.length).readiness.grade);
}

// =====================================================================
// E. VERDICT — thresholds (generous 3x+ margin below sandbox numbers)
// =====================================================================
console.log("\n── E. Capacity verdict ──");

const big = ladderRows[ladderRows.length - 1];
ok(`Sustained throughput ≥ 5,000 lines/s on ${big.label}`, big.linesPerSec >= 5000,
  `${Math.round(big.linesPerSec)} lines/s`);

const bestLinesPerSec = Math.max(...ladderRows.map((r) => r.linesPerSec));
const est1M = Math.round(1_000_000 / bestLinesPerSec);
console.log(`\n  Capacity: peak ${fmtInt(Math.round(bestLinesPerSec))} lines/s`);
console.log(`  → a 1,000,000-line monorepo scans in ~${est1M}s`);
console.log(`  → a 10 MB single file scans in ~${(10 / Math.max(...ladderRows.map((r) => r.mbPerSec))).toFixed(1)}s`);

console.log(`\n═══ Stress suite: ${passed} passed, ${failed} failed ═══`);
if (failures.length) {
  console.log("\nFailures:");
  for (const f of failures) console.log("  • " + f);
  process.exit(1);
}
process.exit(0);
