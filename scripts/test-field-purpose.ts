import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
(globalThis as unknown as {__dirname:string}).__dirname=fileURLToPath(new URL("../src/lib/",import.meta.url));
import {auditFieldFinding,applyFieldPurpose} from "../src/lib/field-purpose";
import {scanText,aggregateResults} from "../src/lib/scanner";
import {annotatePython} from "../src/lib/python-source-context";
const results:{id:string;status:string}[]=[];
function check(id:string,f:()=>void){try{f();results.push({id,status:"pass"});}catch{results.push({id,status:"fail"});}}
const rule={name:"RSA key generation"};
const bound=(operation:string,callee="cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",name="RSA key generation")=>({rule:{name},sourceContext:{kind:"resolved-call"},dataFlow:{operation,resolvedCallee:callee,algorithm:name,algorithmStatus:"known-family",method:"bounded-python-static-flow",evidence:[{line:1,kind:"call"}]}});
check("raw-no-operation",()=>assert.equal(auditFieldFinding({rule}).evidence,"text-only"));
check("comment-none",()=>assert.equal(auditFieldFinding({rule,sourceContext:{kind:"comment"}}).recommendation,"none"));
check("invalid-blended-provider",()=>assert.notEqual(auditFieldFinding(bound("signing","local.fake")).evidence,"bound-operation"));
check("invalid-empty-evidence",()=>assert.notEqual(auditFieldFinding({...bound("signing"),dataFlow:{...bound("signing").dataFlow,evidence:[]}}).evidence,"bound-operation"));
check("invalid-contradictory-family",()=>assert.notEqual(auditFieldFinding({...bound("signing"),rule:{name:"MD5"}}).evidence,"bound-operation"));
check("key-role-unresolved",()=>assert.equal(auditFieldFinding(bound("key-generation")).recommendation,"verify-context"));
check("signature-purpose-specific",()=>{const a=auditFieldFinding(bound("signing"));assert.equal(a.reason,"signature-purpose");assert.equal(a.recommendation,"purpose-supported");assert.equal(a.runtimeEvidence,"not-collected");assert.equal(a.scoreCredit,0);});
check("derivation-purpose-specific",()=>assert.equal(auditFieldFinding(bound("key-derivation","hashlib.pbkdf2_hmac","PBKDF2 API")).reason,"derivation-purpose"));
check("aead-purpose-specific",()=>assert.equal(auditFieldFinding(bound("decryption","cryptography.hazmat.primitives.ciphers.aead.AESGCM.decrypt","AES-GCM")).reason,"encryption-purpose"));
check("declared-body-not-deployed",()=>assert.equal(auditFieldFinding({...bound("signing"),dataFlow:{...bound("signing").dataFlow,method:"python-declared-body-inventory"}}).recommendation,"verify-context"));
check("path-hint-no-authority",()=>assert.deepEqual(auditFieldFinding({...bound("signing"),file:"production.ts"}),auditFieldFinding({...bound("signing"),file:"test.ts"})));
check("score-and-identity-preserved",()=>{const hits=scanText("# RSA-1024\nMD5","synthetic.py");const out=hits.map(applyFieldPurpose);assert.deepEqual(out.map(x=>x.id),hits.map(x=>x.id));assert.deepEqual(out.map(x=>x.assessment),hits.map(x=>x.assessment));assert.deepEqual(aggregateResults(out,1).readiness,aggregateResults(hits,1).readiness);});
async function main(){
  const py=process.argv[2]||process.env.QS_TEST_PYTHON;
  if(!py){results.push({id:"actual-python-guidance",status:"skip"},{id:"same-pass-call-anchor",status:"skip"});}else{
    const source="import hashlib\n# RSA-1024\na=hashlib.md5(data)\nb=hashlib.sha1(data)\n";
    const annotated=await annotatePython(source,py,scanText(source,"fixture.py"),"fixture.py");
    if(annotated.status!=="parsed")results.push({id:"actual-python-guidance",status:"skip"},{id:"same-pass-call-anchor",status:"skip"});
    else {
      check("actual-python-guidance",()=>{const f=annotated.findings.find(v=>v.dataFlow?.resolvedCallee==="hashlib.md5");assert(f);assert.equal(auditFieldFinding(f).reason,"digest-purpose");assert.match(f.rule.recommendation,/cache key/);});
      check("same-pass-call-anchor",()=>{const i=annotated.findings.findIndex(v=>v.dataFlow?.resolvedCallee==="hashlib.sha1");assert(i>=0);const site=annotated.boundSourceSites?.find(s=>s.ordinal===i+1);assert.deepEqual(site,{ordinal:i+1,line:4,column:3});});
    }
  }
  console.log(JSON.stringify({results}));process.exitCode=results.some(r=>r.status==="fail")?1:results.some(r=>r.status==="skip")?2:0;
}
void main();
