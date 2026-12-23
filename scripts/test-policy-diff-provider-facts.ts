// Synthetic reports and static facts only; no fixture program execution.
import assert from "node:assert/strict";
import { analyzeKdf } from "../src/lib/kdf-parameters";
import { analyzePassword } from "../src/lib/password-parameters";
import { projectProviderPolicy, projectProviderSite, providerPolicyFactSchemas, validProviderPolicyFact } from "../src/lib/report-policy-evidence";

const secret = "POLICY_DIFF_DO_NOT_PROJECT";
const row = <T extends object>(algorithm:string, resolvedCallee:string, operation:string, data:T, path="file-0001") => ({
  path,id:secret,line:4,column:2,matchedText:secret,assessmentReason:secret,sourceContext:{kind:"resolved-call",privateValue:secret},
  dataFlow:{algorithm,resolvedCallee,operation,keySizeStatus:"unverified",conditional:false,
    algorithmStatus:algorithm === "PyJWT API" ? "unresolved-key-type" : "known-family",method:"bounded-private-static-flow",
    evidence:[{kind:"call",path:secret,line:4}],...data},
});
const jwt = (flag:string, exp="omitted") => row("PyJWT API","jwt.decode","token-decoding",{jwt:{
  algorithmSelection:"explicit",algorithms:["HS256","RS256"],warnings:[secret],verifySignature:flag,
  claimChecks:{exp,nbf:"omitted",iat:"unknown",aud:"disabled",iss:"enabled",sub:"omitted",jti:"unknown"},
  claimArguments:{audience:"supplied",issuer:"null",subject:"omitted"},strictAudience:"unknown",
  requiredClaims:["exp"],requiredClaimsStatus:"explicit",
}});
const kdf = (algorithm:string, callee:string, params:Parameters<typeof analyzeKdf>[1]) =>
  row(algorithm,callee,"key-derivation",{kdf:analyzeKdf(algorithm,params)});
const bucket = (algorithm:string, ...locations:unknown[]) => ({algorithm,locations,occurrences:locations.length});
const report = (inventory:unknown[], incomplete=false, py=true) => ({
  schemaVersion:"1.13",summary:{incomplete},syntaxAnalysis:{analyzerVersion:"node",pythonAnalyzerVersion:py ? "py" : null,
    files:[{path:"file-0001",status:"parsed",flow:{limitReached:false}}]},inventory,
});
const lookup = (algorithm:string,input:unknown) => new Map(projectProviderSite(algorithm,input).map(({fact}) => [fact.setting,fact.value]));
const family = (payload:unknown,name:string) => projectProviderPolicy(payload).find(p => p.family === name)!;
const cases: [string,() => void][] = [];

cases.push(["simultaneous JWT changes are independent facts", () => {
  const facts = lookup("PyJWT API",jwt("enabled","disabled"));
  assert.equal(facts.get("verify-signature"),"enabled");
  assert.equal(facts.get("verify-exp"),"disabled");
  assert.equal(facts.get("verify-iat"),"unknown");
  assert.equal(facts.get("verify-jti"),"unknown");
  assert.equal(facts.get("verify-sub"),"omitted");
  assert.equal(facts.get("issuer-argument"),"null");
  assert.equal(facts.get("audience-argument"),"supplied");
  assert.equal(facts.get("required-claims"),"explicit");
}]);
cases.push(["no partial source/user strings or JWT algorithms in facts", () => {
  const json=JSON.stringify(projectProviderSite("PyJWT API",jwt("disabled")));
  for (const forbidden of [secret,"file-0001","HS256","RS256","matchedText","resolvedCallee","warnings"])
    assert(!json.includes(forbidden));
}]);
cases.push(["JWT encoding has no claim verification fact", () => {
  const encoded=row("PyJWT API","jwt.encode","token-encoding",{jwt:{algorithmSelection:"omitted",algorithms:[],warnings:[]}});
  assert.deepEqual([...lookup("PyJWT API",encoded)],[["algorithm-selection","omitted"]]);
  Object.assign(encoded.dataFlow.jwt,{verifySignature:"disabled"});
  assert.throws(()=>projectProviderSite("PyJWT API",encoded),/invalid closed provider evidence/);
}]);
cases.push(["omitted and unknown populations remain separate and deterministic", () => {
  const a=jwt("unknown"),b=jwt("omitted"),c=jwt("omitted");
  const before=family(report([bucket("PyJWT API",a,b,c)]),"python-jwt");
  const after=family(report([bucket("PyJWT API",c,a,b)]),"python-jwt");
  assert.deepEqual(before,after);
  assert.deepEqual(before.facts.filter(f=>f.setting==="verify-signature").map(f=>[f.value,f.count]),[["omitted",2],["unknown",1]]);
  assert.equal(before.coverage,"complete");
}]);
cases.push(["wrong types, impossible facts and prototype fields rejected", () => {
  const fact=projectProviderSite("PyJWT API",jwt("enabled")).find(r=>r.fact.setting==="verify-signature")!;
  assert(validProviderPolicyFact(fact.family,fact.fact));
  assert(!validProviderPolicyFact(fact.family,{...fact.fact,value:"approved"}));
  assert(!validProviderPolicyFact(fact.family,{...fact.fact,count:1}));
  assert(!validProviderPolicyFact(fact.family,{...fact.fact,provider:secret}));
  assert(!validProviderPolicyFact("constructor",fact.fact));
  assert(!validProviderPolicyFact(fact.family,JSON.parse('{"provider":"pyjwt","operation":"token-decoding","context":"explicit-arguments","setting":"verify-signature","value":"disabled","__proto__":{}}')));
  assert(!validProviderPolicyFact(fact.family,Object.assign(Object.create({value:"disabled"}),{...fact.fact,value:"disabled"})));
  assert((providerPolicyFactSchemas[fact.family] as {type:string}).type==="object");
}]);
cases.push(["projection rejects wrong provider and mixed payloads", () => {
  const row=jwt("enabled");
  row.dataFlow.resolvedCallee="custom.decode";
  assert.throws(()=>projectProviderSite("PyJWT API",row),/invalid closed provider evidence/);
  assert.throws(()=>projectProviderSite("scrypt API",jwt("enabled")),/invalid closed provider evidence/);
  const mixed=jwt("enabled");
  assert.throws(()=>projectProviderSite("PyJWT API",{...mixed,dataFlow:{...mixed.dataFlow,kdf:{}}}),/invalid closed provider evidence/);
}]);
cases.push(["projected PBKDF2 purpose, units and effective static value", () => {
  const input=kdf("PBKDF2 API","hashlib.pbkdf2_hmac",{iterations:200000,outputBytes:32,saltLiteral:false,saltBytes:16});
  const facts=projectProviderSite("PBKDF2 API",input);
  assert.deepEqual(facts.find(r=>r.fact.setting==="iterations"),{family:"python-kdf",fact:{
    provider:"hashlib",operation:"key-derivation",context:"password-based-derivation",setting:"iterations",value:200000,
  }});
  assert.equal(lookup("PBKDF2 API",input).get("pbkdf2-output-bytes"),32);
  assert.equal(lookup("PBKDF2 API",input).get("pbkdf2-salt-source"),"not-literal");
  assert(!lookup("PBKDF2 API",input).has("N"));
}]);
cases.push(["unavailable effective scrypt settings do not inherit source-literal narrative", () => {
  const input=kdf("scrypt API","node:crypto.scrypt",{});
  const opaque={...input,sourceContext:{...input.sourceContext,setting:"N",value:8192},matchedText:"N=8192"};
  const facts=lookup("scrypt API",opaque);
  assert.equal(facts.get("N"),"unknown");
  assert.equal(facts.get("scrypt-output-bytes"),"unknown");
  assert(!facts.has("pbkdf2-output-bytes"));
}]);
cases.push(["KDF aliases do not expose provider-controlled material and preserve effective numbers", () => {
  const input=kdf("scrypt API","node:crypto.scryptSync",{N:16384,r:8,p:1});
  assert.equal(lookup("scrypt API",input).get("N"),16384);
  assert.equal(lookup("scrypt API",input).get("r"),8);
  assert.equal(lookup("scrypt API",input).get("p"),1);
  assert.equal(projectProviderSite("scrypt API",input)[0].family,"node-kdf");
  const odd=kdf("PBKDF2 API","hashlib.pbkdf2_hmac",{iterations:-1});
  assert.equal(lookup("PBKDF2 API",odd).get("iterations"),-1);
}]);
cases.push(["KDF contradictory purpose or availability does not become policy evidence", () => {
  const input=kdf("PBKDF2 API","hashlib.pbkdf2_hmac",{iterations:300000});
  input.dataFlow.kdf.purpose="key-expansion";
  assert.throws(()=>projectProviderSite("PBKDF2 API",input),/invalid closed provider evidence/);
  const wrong=kdf("PBKDF2 API","hashlib.pbkdf2_hmac",{iterations:300000});
  wrong.dataFlow.kdf.unknownParameters.push("iterations");
  assert.throws(()=>projectProviderSite("PBKDF2 API",wrong),/invalid closed provider evidence/);
}]);
cases.push(["HKDF key expansion does not claim password-work settings", () => {
  const input=kdf("HKDF API","node:crypto.hkdf",{outputBytes:32});
  const facts=projectProviderSite("HKDF API",input);
  assert(facts.every(r=>r.fact.context==="key-expansion"));
  assert.equal(lookup("HKDF API",input).get("hkdf-output-bytes"),32);
  assert(!lookup("HKDF API",input).has("iterations"));
}]);
cases.push(["password provider preserves cost, purpose and units without warnings", () => {
  const settings=analyzePassword({saltSource:"generated",rounds:12},"password-hashing","bcrypt.hashpw");
  const input=row("bcrypt API","bcrypt.hashpw","password-hashing",{password:settings});
  assert.equal(lookup("bcrypt API",input).get("rounds"),12);
  assert.equal(lookup("bcrypt API",input).get("salt-source"),"generated");
  const argon=analyzePassword({saltSource:"provider-managed",memoryKiB:19456,timeCost:2},"password-hashing","argon2.PasswordHasher.hash");
  const other=row("Argon2 API","argon2.PasswordHasher.hash","password-hashing",{password:argon});
  assert.equal(lookup("Argon2 API",other).get("memory-kib"),19456);
  assert.equal(lookup("Argon2 API",other).get("time-cost"),2);
  assert.equal(lookup("Argon2 API",other).get("variant"),"unknown");
}]);
cases.push(["verification doesn't infer hashing settings", () => {
  const settings=analyzePassword({saltSource:"encoded-hash"},"password-verification","bcrypt.checkpw");
  const input=row("bcrypt API","bcrypt.checkpw","password-verification",{password:settings});
  const facts=projectProviderSite("bcrypt API",input);
  assert.deepEqual(facts.map(r=>[r.fact.context,r.fact.setting,r.fact.value]),[["verification","salt-source","encoded-hash"]]);
}]);
cases.push(["AES provenance and static-auth designation remain separate", () => {
  const aes={version:"aes-static-1",provider:"cryptography",mode:"GCM",role:"encrypt",direction:"encrypt",
    keySource:"literal",ivSource:"not-applicable",nonceSource:"caller-supplied",counterSource:"not-applicable",
    tagFormat:"appended",authentication:"appended-tag",reasons:["literal-key"]};
  const input=row("AES-GCM","cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt","encryption",{aes});
  const facts=lookup("AES-GCM",input);
  for (const [key,val] of Object.entries({"key-source":"literal","nonce-source":"caller-supplied","iv-source":"not-applicable",
    authentication:"appended-tag","review-category":"literal-key"})) assert.equal(facts.get(key),val);
  assert(!facts.has("authentication-success"));
  assert.equal(projectProviderSite("AES-GCM",input)[0].family,"python-aes");
}]);
cases.push(["PyNaCl closed provenance without key bytes", () => {
  const input=row("PyNaCl Box API","nacl.public.Box.encrypt","encryption",{nacl:{
    keySource:"generated",nonceSource:"provider-managed",warnings:[],
  }});
  assert.deepEqual([...lookup("PyNaCl Box API",input)],[["key-source","generated"],["nonce-source","provider-managed"]]);
  assert.equal(projectProviderSite("PyNaCl Box API",input)[0].fact.context,"box");
}]);
cases.push(["partial credit retains independent side facts and no inference from restricted input", () => {
  const payload=report([bucket("PyJWT API",jwt("disabled"))],true);
  assert.equal(family(payload,"python-jwt").coverage,"partial");
  assert.equal(family(payload,"node-kdf").coverage,"unavailable");
  assert.equal(family(payload,"python-jwt").facts.find(f=>f.setting==="verify-signature")?.value,"disabled");
  assert.throws(()=>projectProviderPolicy({...payload,schemaVersion:"1.0"}),/invalid closed provider evidence/);
}]);
cases.push(["proof unavailable for opaque empty reports and when worker removed", () => {
  assert.equal(family(report([]),"python-jwt").coverage,"unavailable");
  assert.equal(family(report([bucket("PyJWT API",jwt("disabled"))],false,false),"python-jwt").coverage,"partial");
  const source=report([]);
  source.syntaxAnalysis.files[0].path="main.py";
  assert.equal(family(source,"python-jwt").coverage,"complete");
  source.syntaxAnalysis.files[0].flow.limitReached=true;
  assert.equal(family(source,"python-jwt").coverage,"partial");
}]);

cases.push(["cross-labeled provider evidence cannot manufacture language coverage", () => {
  const wrongPath = {...jwt("enabled"),path:"main.ts"};
  assert.throws(()=>projectProviderPolicy(report([bucket("PyJWT API",wrongPath)])),/invalid closed provider evidence/);
  const mixedFile = report([bucket("PyJWT API",jwt("enabled")),bucket("scrypt API",kdf("scrypt API","node:crypto.scrypt",{}))]);
  assert.throws(()=>projectProviderPolicy(mixedFile),/invalid closed provider evidence/);
  const failed = report([bucket("PyJWT API",jwt("enabled"))],true);
  failed.syntaxAnalysis.files[0].status="parse-error";
  assert.throws(()=>projectProviderPolicy(failed),/invalid closed provider evidence/);
}]);

for (const [id,check] of cases) { check(); console.log(id + ": passed"); }
console.log(cases.length + " closed provider checks");
