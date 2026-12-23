import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { annotatePython } from "../src/lib/python-source-context";
import { identifyFindings, identifyPrivateFindings, resolveFindingReview } from "../src/lib/cli-evidence";
import { discloseBrowserAesScope } from "../src/lib/aes-disclosure";
import type { Finding } from "../src/lib/crypto-rules";

const canary="private-flow-inert-canary";
const python=process.env.QS_TEST_PYTHON || (process.platform === "win32" ? "python" : "python3");
const input=`import jwt
import bcrypt
import hashlib
from nacl.secret import SecretBox
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
jwt.decode(token, "${canary}", algorithms=["HS256"], options={"verify_signature":False, "verify_exp":False})
bcrypt.hashpw(b"${canary}", bcrypt.gensalt(rounds=8))
box=SecretBox(b"${canary}"*2)
box.encrypt(payload, bytes(24))
box.encrypt(other, bytes(24))
hashlib.pbkdf2_hmac("sha256", password, b"${canary}", 1000)
rsa.generate_private_key(65537,2048)
AES.new(b"${canary}", AES.MODE_GCM)
AESGCM(session_key)
AES.new(key,AES.MODE_CBC, iv)
AES.new(key,AES.MODE_CBC, iv)
`;
let cases=0, assertions=0;
function check(run:()=>void) { assertions++;run(); }
function entry(_id:string,run:()=>void) {cases++;run();}
const denied=(value:unknown)=>assert.doesNotMatch(JSON.stringify(value) ?? "",new RegExp(canary));
async function main() {
  const probe=spawnSync(python,["-I","-S","-B","-V"],{encoding:"utf8"});
  assert.equal(probe.status,0,"Provide the scanner's Python executable using QS_TEST_PYTHON.");
  const result=await annotatePython(input,python,[],canary+".py");
  assert.equal(result.status,"parsed");
  const rows=identifyFindings(result.findings,input);
  const privateRows=identifyPrivateFindings(rows).map(({file,...row})=>({...row,file:"file-0001"}));
  const flow=(prop:keyof NonNullable<Finding["dataFlow"]>)=>privateRows.find(f=>f.dataFlow?.[prop]);
  entry("TLS-PV01",()=>{check(()=>assert(flow("jwt")?.dataFlow?.jwt?.warnings.includes("signature-verification-disabled")));
    check(()=>assert(flow("jwt")?.dataFlow?.jwt?.warnings.includes("claim-check-disabled-exp")));});
  entry("TLS-PV02",()=>check(()=>assert(flow("password")?.dataFlow?.password?.warnings.some(w=>w.code==="bcrypt-low-cost"))));
  entry("TLS-PV03",()=>check(()=>assert(privateRows.some(f=>f.dataFlow?.nacl?.warnings.includes("possible-nonce-reuse")))));
  entry("TLS-PV04",()=>check(()=>assert(flow("kdf")?.dataFlow?.kdf?.warnings.some(w=>w.code==="literal-salt"))));
  entry("TLS-PV05",()=>check(()=>assert.equal(flow("keySizeBits")?.dataFlow?.keySizeBits,2048)));
  entry("TLS-PV06",()=>{check(()=>denied(privateRows));check(()=>assert(privateRows.every(row=>!row.sourceContext && !row.dataFlow?.projectHash)));});
  entry("TLS-PV07",()=>{
    const browser=rows.map((row,i)=>discloseBrowserAesScope(row,i+1,1));
    check(()=>denied(browser));
    for (const family of ["jwt","password","nacl","kdf","keySizeBits"] as const)
      check(()=>assert.deepEqual(browser.find(row=>row?.dataFlow?.[family])?.dataFlow?.[family],flow(family)?.dataFlow?.[family]));
  });
  const jwt=rows.find(row=>row.dataFlow?.jwt)!;
  for (const [id,field,value] of [
    ["TLS-PV08","resolvedCallee",canary], ["TLS-PV09","algorithm",canary],
    ["TLS-PV10","operation","password-hashing"], ["TLS-PV11","keySizeBits",65535],
    ["TLS-PV12","jwt",{...jwt.dataFlow?.jwt,algorithms:[canary]}],
    ["TLS-PV13","jwt", {...jwt.dataFlow?.jwt, verifySignature:canary}],
  ] as const) entry(id,()=>check(()=>{
    const malformed={...jwt,dataFlow:{...jwt.dataFlow!,[field]:value}};
    assert.equal(identifyPrivateFindings([malformed])[0].dataFlow,undefined);
  }));
  entry("TLS-PV14",()=>{
    const edited={...jwt,dataFlow:{...jwt.dataFlow!,method:canary,projectHash:canary,
      jwt:{...jwt.dataFlow!.jwt!,warnings:[canary]},evidence:[{line:1,kind:canary,path:canary}]}};
    const [{dataFlow}]=identifyPrivateFindings([edited]);
    check(()=>denied(dataFlow));check(()=>assert(dataFlow?.jwt?.warnings.includes("signature-verification-disabled")));
  });
  entry("TLS-PV15",()=>{
    const row=flow("jwt")!;
    const decision=resolveFindingReview(row,{findingId:row.id,evidenceHash:row.evidenceHash,evidenceScope:"metadata-only",
      decision:"dismissed",reviewer:"fixture",reason:"fixture",reviewedAt:"2026-01-01T00:00:00Z"});
    check(()=>assert.equal(decision.status,"metadata-match"));check(()=>assert.equal(decision.decisionApplied,false));
  });
  entry("TLS-PV16",()=>{
    const gcm=privateRows.filter(row=>row.dataFlow?.aes?.mode==="GCM");
    check(()=>assert(gcm.length===2 && gcm.every(row=>row.dataFlow?.aes?.role==="configuration")));
    check(()=>assert(gcm.some(row=>row.assessment==="inventory-only")));
    check(()=>assert(gcm.some(row=>row.assessment==="needs-review" && row.dataFlow?.aes?.reasons.includes("literal-key"))));
    const cbc=privateRows.filter(row=>row.dataFlow?.aes?.mode==="CBC");
    check(()=>assert.equal(cbc.length,2));
    check(()=>assert(cbc.every(row=>row.dataFlow?.aes?.role==="configuration")));
  });
  console.log(`Private flow: ${cases} cases, ${assertions} assertions.`);
}
void main().catch(error=>{console.error(error); process.exitCode=1;});
