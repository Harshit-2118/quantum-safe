/** Inert source strings only. The PQ sidecar is never an input to readiness scoring. */
import assert from "node:assert/strict";
import {scanText,aggregateResults} from "../src/lib/scanner";
import {buildQuantumScore,detectPqcSignals,isQuantumScoreReport} from "../src/lib/quantum-score";
import {buildWebJson,readWebReport,type WebReportInput} from "../src/lib/web-scan-report";
const source="key = RSA.generate(2048)";
const findings=scanText(source,"fixture.py");
assert.equal(findings.length,1);
const baseline=buildQuantumScore(findings,1);
const values=(r:ReturnType<typeof buildQuantumScore>)=>[r.score,r.grade,r.factors.map(x=>[x.key,x.score,x.weight])];
const cases=[
 ["comment","# ML-KEM-768"],
 ["todo","# TODO ML-DSA-65"],
 ["string",'message="SLH-DSA"'],
 ["dependency",'planned="PQC"'],
 ["unused-import","from cryptography.hazmat.primitives.asymmetric import mlkem"],
 ["type-declaration",'type Algorithm = "ML-KEM-768"'],
 ["ambiguous",'algorithm = choice("ML-KEM-768","ML-KEM-1024")'],
 ["standard-reference",'label="ML-DSA-65"'],
 ["static-generation","from cryptography.hazmat.primitives.asymmetric import mlkem\nx=mlkem.MLKEM768PrivateKey.generate()"],
 ["static-operation","from cryptography.hazmat.primitives.asymmetric import mldsa\nx=mldsa.MLDSA65PrivateKey.generate()\nx.sign(message)"],
 ["hybrid-config",'groups="X25519MLKEM768"'],
 ["repeat-mentions","# ML-KEM-768\n".repeat(25)]
] as const;
const results:{id:string;status:"pass"}[]=[];
for(const [id,added] of cases){
 const text=source+"\n"+added;const hits=scanText(text,"fixture.py"),signals=detectPqcSignals(text);
 const r=buildQuantumScore(hits,1,{filesWithPqc:signals.length?1:0,signals});
 // No positive credit, even where a classical regex finding is added.
 assert(r.score<=baseline.score,id);
 assert(r.factors.find(x=>x.key==="agility")?.score===baseline.factors.find(x=>x.key==="agility")?.score,id);
 if(hits.length===findings.length&&hits.every((x,i)=>x.rule.name===findings[i].rule.name))assert.deepEqual(values(r),values(baseline));
 assert(!/in good shape|No migration work required|Nothing exposed|No exposed cryptography/i.test(JSON.stringify(r)));
 results.push({id,status:"pass"});
}
const full:WebReportInput={...aggregateResults(findings,1),coverage:{schemaVersion:"1.0",status:"complete",inputsAttempted:1,inputsScanned:1,inputsUnscanned:0,omittedLines:0,entries:[{input:"paste",index:1,mode:"regex-only",status:"complete",omittedLines:0,reasons:[]}]}};
assert.deepEqual(values(buildWebJson(full).readiness!),values(baseline));results.push({id:"web-complete-score",status:"pass"});
const partial:WebReportInput={...full,coverage:{...full.coverage!,status:"partial",omittedLines:1,entries:[{input:"paste",index:1,mode:"regex-only",status:"partial",omittedLines:1,reasons:["line-length-limit"]}]}};
assert.equal(buildWebJson(partial).readiness,null);results.push({id:"web-partial-no-score",status:"pass"});
const old={...full,readiness:{...baseline,level:"Transitioning",advice:"historical text"}};
if(baseline.grade==="C"){assert(isQuantumScoreReport(old.readiness));const read=readWebReport(old);assert(read?.readiness);assert.deepEqual(values(read.readiness),values(baseline));assert.equal(read.readiness.level,baseline.level);assert.equal(read.readiness.advice,baseline.advice);results.push({id:"historical-grade-label-read-normalized",status:"pass"});}
const zero=buildQuantumScore([],1);
assert(!/Nothing exposed|No exposed cryptography|No migration work required/i.test(JSON.stringify(zero)));results.push({id:"zero-scored-findings-no-protection-claim",status:"pass"});
console.log(JSON.stringify({fidelity:"actual regex scorer and web report serializer; no Next route or parser claim",results,baseline:{score:baseline.score,grade:baseline.grade,agility:baseline.factors.find(x=>x.key==="agility")?.score}}));
