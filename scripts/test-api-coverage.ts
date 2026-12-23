import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython,annotatePythonProject} from "../src/lib/python-source-context";
import {scanText,aggregateResults} from "../src/lib/scanner";
import {API_RULE_NAMES} from "../src/lib/crypto-api";
import {assertContract} from "../src/lib/report-contracts";

const js=(code:string)=>annotateSource(code,"api.ts",scanText(code,"api.ts"));
const prefix='import * as c from "node:crypto";\n';
const nodeCases:[string,string,string,number?][]=[
  ['c.generateKeyPairSync("rsa", {modulusLength:1024});',"RSA-1024","key-generation",1024],
  ['c.generateKeyPair("rsa", options, callback);',"RSA key generation","key-generation"],
  ['c.generateKeyPairSync("ec",options);',"EC key generation","key-generation"],
  ['c.generateKeyPairSync("ed25519",options);',"Ed25519","key-generation"],
  ['c.generateKeyPairSync("x25519",options);',"X25519","key-generation"],
  ['c.generateKeyPairSync(runtimeType,options);',"Key generation API","key-generation"],
  ['c.generateKeyPairSync("ml-kem-768",options);',"Key generation API","key-generation"],
  ['c.generateKeyPairSync("__proto__",options);',"Key generation API","key-generation"],
  ['c.createCipheriv("aes-256-gcm",key,nonce);',"AES-GCM","aead-configuration"],
  ['c.createDecipheriv("aes-128-gcm",key,nonce);',"AES-GCM","aead-configuration"],
  ['c.createCipheriv("chacha20-poly1305",key,nonce);',"ChaCha20-Poly1305","aead-configuration"],
  ['c.sign(null,data,key);',"Signature API","signing"],
  ['c.verify("sha256",data,key,signature);',"Signature API","verification"],
  ['c.createSign("RSA-SHA256");',"Signature API","signature-configuration"],
  ['c.createVerify(runtimeDigest);',"Signature API","verification-configuration"],
];
const pythonCases:[string,string,string,number?][]=[
  ['from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey as Key\nKey.generate()',"X448","key-generation"],
  ['from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537,key_size=2048)',"RSA-2048","key-generation",2048],
  ['from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nmake(65537,1024)',"RSA-1024","key-generation",1024],
  ['import cryptography.hazmat.primitives.asymmetric.rsa\ncryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(65537,size)',"RSA key generation","key-generation"],
  ['from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(curve)',"EC key generation","key-generation"],
  ['from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key\nKey.generate()',"Ed25519","key-generation"],
  ['from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Key\nKey.generate()',"X25519","key-generation"],
  ['from cryptography.hazmat.primitives.ciphers.aead import AESGCM as Cipher\nCipher(key)',"AES-GCM","aead-configuration"],
  ['from cryptography.hazmat.primitives.ciphers import aead\naead.ChaCha20Poly1305(key)',"ChaCha20-Poly1305","aead-configuration"],
  ['from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM.generate_key(bit_length=256)',"AES-GCM","symmetric-key-generation"],
  ['from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\nChaCha20Poly1305.generate_key()',"ChaCha20-Poly1305","symmetric-key-generation"],
];
async function main(){
  for(const [body,rule,operation,size] of nodeCases){
    const result=js(prefix+body);assert.equal(result.status,"parsed");
    const finding=result.findings.find(f=>f.rule.name===rule&&f.dataFlow?.operation===operation);
    assert(finding,body);assert.equal(finding.dataFlow?.keySizeBits,size,body);
    if(["AES-GCM","ChaCha20-Poly1305","Signature API","Key generation API"].includes(rule)) assert.equal(finding.assessment,"inventory-only",body);
  }
  const configured=js(prefix+'c.createCipheriv("aes-256-cbc",key,iv);');
  assert(configured.findings.some(f=>f.dataFlow?.aes?.mode==="CBC" && f.dataFlow.aes.role==="configuration" && f.assessment==="needs-review"));
  for(const body of ['c.createCipheriv(runtimeCipher,key,iv);',
    'function run(c){c.generateKeyPairSync("rsa",options)}','c.generateKeyPairSync=custom;c.generateKeyPairSync("rsa",options);']){
    assert.equal(js(prefix+body).findings.filter(f=>f.dataFlow?.operation).length,0,body);
  }
  const wrap='import {generateKeyPair as cb} from "node:crypto"; import {promisify as p} from "node:util"; const gen=p(cb);';
  const branches=js(wrap+'async function run(type){switch(type){case "a": return await gen("rsa",options);default:return gen("x448",options)}}');
  const generated=branches.findings.filter(f=>f.dataFlow?.operation==="key-generation");
  assert.equal(generated.length,2);
  assert(generated.every(f=>f.dataFlow?.conditional&&f.dataFlow.evidence.some(e=>e.kind==="node-util-promisify")));
  assert(generated.every(f=>!f.dataFlow?.callChains?.length),"Branch inventory must not infer runtime callers");
  for(const source of [
    wrap+'cb[custom]=replacement;gen("rsa",options)',
    wrap+'unknown(cb);gen("rsa",options)',
    'import {generateKeyPair as cb} from "crypto"; import {promisify as p} from "other"; const gen=p(cb);gen("rsa",options)',
    wrap+'function run(p){const local=p(cb);return local("rsa",options)}',
    wrap+'gen=custom;gen("rsa",options)',
  ]) assert(!js(source).findings.some(f=>f.dataFlow?.operation==="key-generation"),source);
  const jwt=js('import jwt from "jsonwebtoken";jwt.sign(data,key);');
  assert(!js(prefix+'c.createCipheriv("sha1",key,iv);').findings.some(f=>f.dataFlow),"Unsupported cipher names must not fall back to digest classification");
  assert(js(prefix+'c.generateKeyPairSync("rsa-unknown",{modulusLength:1024});').findings.some(f=>f.rule.name==="Key generation API"&&f.dataFlow?.keySizeStatus==="unverified"),"Unmodeled key types must not inherit RSA size semantics");
  assert(!jwt.findings.some(f=>f.rule.name==="Signature API"),"Do not treat other libraries' sign functions as Node crypto");
  const alias=js('import {generateKeyPairSync as gen} from "crypto";const type="r"+"sa";gen(type,{modulusLength:2048});');
  assert(alias.findings.some(f=>f.dataFlow?.operation==="key-generation"&&f.rule.name==="RSA-2048"));
  const unproven=js(prefix+'const bits=1024;c.generateKeyPairSync("rsa",{modulusLength:bits});');
  assert(unproven.findings.some(f=>f.rule.name==="RSA key generation"&&f.dataFlow?.keySizeStatus==="unverified"));
  const duplicate=js(prefix+'c.generateKeyPairSync("rsa",{modulusLength:1024,...options});');
  assert(duplicate.findings.some(f=>f.rule.name==="RSA key generation"&&!f.dataFlow?.keySizeBits));
  const comment=js(prefix+'c.generateKeyPairSync("rsa", /* RSA-1024 */ {modulusLength:1024});');
  assert(comment.findings.some(f=>f.rule.name==="RSA-1024"&&f.dataFlow&&f.assessment==="needs-review"),"A comment must not hide an actual key-generation candidate");
  for(const name of API_RULE_NAMES) assert.equal(scanText('// TODO '+name,"notes.js").filter(f=>f.rule.name===name).length,0,"Semantic-only rules must not match references");
  const rsa='key = RSA.generate(2048)';
  const baseline=aggregateResults(scanText(rsa,"legacy.py"),1).readiness.score;
  for(const body of ['c.createCipheriv("aes-128-gcm",key,nonce);','c.createCipheriv("aes-256-gcm",key,nonce);','c.sign(null,data,key);']){
    const safe=js(prefix+body);assert(safe.findings.every(f=>f.assessment==="inventory-only"),body);
    assert.equal(aggregateResults([...scanText(rsa,"legacy.py"),...safe.findings],2).readiness.score,baseline,"Inventory APIs give no readiness credit or penalty");
  }
  const cbc=js(prefix+'c.createCipheriv("aes-128-cbc",key,iv);');assert(cbc.findings.some(f=>f.assessment==="needs-review"));
  const python=process.env.QS_TEST_PYTHON||"python";
  for(const [source,rule,operation,size] of pythonCases){
    const result=await annotatePython(source,python,scanText(source,"api.py"),"api.py");assert.equal(result.status,"parsed",source);
    const finding=result.findings.find(f=>f.rule.name===rule&&f.dataFlow?.operation===operation);assert(finding,source);
    assert.equal(finding.dataFlow?.keySizeBits,size,source);
    if(["AES-GCM","ChaCha20-Poly1305"].includes(rule)) assert.equal(finding.assessment,"inventory-only");
  }
  for(const source of [
    'from custom import rsa\nrsa.generate_private_key(65537,2048)',
    'from cryptography.hazmat.primitives.asymmetric import rsa\nrsa=custom\nrsa.generate_private_key(65537,2048)',
    'from cryptography.hazmat.primitives.asymmetric import rsa\ndef run(rsa):\n return rsa.generate_private_key(65537,2048)',
    'from cryptography.hazmat.primitives.ciphers import aead\naead.AESGCM=custom\naead.AESGCM(key)',
  ]){const result=await annotatePython(source,python,scanText(source,"api.py"),"api.py");assert.equal(result.status,"parsed");assert(!result.findings.some(f=>f.dataFlow?.operation),source);}
  const decorated = await annotatePython(`from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
@replace_class
class C:
 @replace_method
 def run(self, key):
  AESGCM(key)
  rsa.generate_private_key(65537, 1024)
 @replace_method
 def shadow(self, AESGCM):
  AESGCM(key)
 @replace_method
 def helper(self):
  return self.run(key)
`,python,[],"decorated.py");
  const bodies=decorated.findings.filter(f=>f.dataFlow?.method==="python-declared-body-inventory");
  assert.equal(bodies.length,2);
  assert(bodies.every(f=>f.assessment==="inventory-only"&&f.dataFlow?.conditional&&!f.dataFlow.callChains?.length));
  assert(bodies.some(f=>f.rule.name==="RSA-1024"),"Classical keys in declared bodies are inventory, not verified runtime risk");
  assert(decorated.flowSummary?.classDefinitions?.some(c=>!c.supported));
  const project=await annotatePythonProject([
    {path:"cryptography/patch.py",source:"value=1",findings:[]},
    {path:"app.py",source:pythonCases[0][0],findings:scanText(pythonCases[0][0],"app.py")}
  ],python);
  assert(!project.files.flatMap(f=>f.findings).some(f=>f.dataFlow?.operation),"A local provider root must not gain third-party API identity");
  const fixture=mkdtempSync(path.join(tmpdir(),"qs-apis-"));assert(path.resolve(fixture).startsWith(path.resolve(tmpdir())+path.sep));
  try{
    writeFileSync(path.join(fixture,"app.js"),prefix+nodeCases[0][0]);writeFileSync(path.join(fixture,"app.py"),pythonCases.find(c=>c[2]==="aead-configuration")![0]);
    writeFileSync(path.join(fixture,"tokens.py"),'import jwt\njwt.decode(token, algorithms=["RS256"], options={"verify_signature":False})');
    writeFileSync(path.join(fixture,"passwords.py"),'import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt(8))');
    writeFileSync(path.join(fixture,"boxes.py"),"from nacl.secret import SecretBox\nb=SecretBox(b'private-material'*2)\nb.encrypt(m,bytes(24))\nb.encrypt(n,bytes(24))");
    const child=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",fixture,"--python-syntax",python,"--format","json"],{encoding:"utf8",timeout:30000});
    assert.equal(child.status,0,child.stderr);const report=JSON.parse(child.stdout);
    assertContract("inventory",report);
    assert(JSON.stringify(report).includes("signature-verification-disabled"));
    assert(JSON.stringify(report).includes("bcrypt-low-cost"));
    assert(JSON.stringify(report).includes("possible-nonce-reuse"));
    assert(!JSON.stringify(report).includes("private-material"));
    assert(report.inventory.some((i:any)=>i.locations.some((l:any)=>l.dataFlow?.operation==="aead-configuration")));
    const bad=structuredClone(report);const target=bad.inventory.flatMap((i:any)=>i.locations).find((l:any)=>l.dataFlow?.keySizeBits);target.dataFlow.keySizeStatus="literal-configuration";delete target.dataFlow.keySizeBits;
    assert.throws(()=>assertContract("inventory",bad),"A configured key size requires its value");
  }finally{rmSync(fixture,{recursive:true,force:true});}
  console.log(`API coverage regressions passed: ${nodeCases.length} Node and ${pythonCases.length} Python positive cases, shadowing/mutation/size unknowns, routing, scoring, schema and CLI.`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
