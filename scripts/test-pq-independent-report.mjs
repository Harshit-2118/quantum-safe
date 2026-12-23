// Frozen oracle report/scoring controls: actual pure product modules, inert inputs only.
import {readFileSync} from "node:fs";
// Node's type stripper requires a JSON attribute not required by tsx. This hook
// supplies only that attribute for the existing trusted checked-in rule list.
import {registerHooks} from "node:module";
const ruleUrl=new URL("../src/lib/rule-identifiers.json", import.meta.url).href;
registerHooks({load(url,context,next){
  if(url===ruleUrl)return {format:"module",shortCircuit:true,source:"export default "+JSON.stringify(JSON.parse(readFileSync(new URL(ruleUrl),"utf8")))+";"};
  return next(url,context);
}});
const {scanText,aggregateResults}=await import("../src/lib/scanner.ts");
import {detectPqcSignals} from "../src/lib/quantum-score.ts";
import {readPqInventory,parsePqInventory,makePqInventory,restrictPqInventory,pqWorksheet,comparePqInventories,explainPqRow} from "../src/lib/pq-inventory-report.ts";
const plan=JSON.parse(readFileSync(new URL("./pq-challenge-plan.json",import.meta.url),"utf8"));
let data="";for await (const s of process.stdin)data+=s;
const worker=JSON.parse(data);
const caseById=new Map(worker.results.map(r=>[r.id,r]));
const rows=[];
function assert(v){if(!v)throw new Error("assertion");}
function guard(id,fn,summary){
 let state="pass";try{fn();}catch{state="fail";}
 rows.push({id,state,fidelity:"native-type-strip",classification:"guard",actual:{summary},expected:plan.decision_units.find(x=>x.id===id).expect});
}
function rejects(obj){try{readPqInventory(obj);}catch{return true;}return false;}
function parseRejects(text){try{parsePqInventory(Buffer.from(text));}catch{return true;}return false;}
const localScope={rootId:"a".repeat(64),selectionId:"b".repeat(64)};
const get=(id,scope=null)=>{
 const r=caseById.get(id); assert(r);
 const facts=r.actual.facts, reasons=r.actual.reasons;
 const status=r.actual.statuses[0]; const valid=["bounded","partial"].includes(status);
 return makePqInventory([
    {language:"python",status,discovered:1,admitted:1,textSignalFiles:1,observed:valid?facts.length:null,reasons},
    {language:"javascript-typescript",status:"not-applicable",discovered:0,admitted:0,textSignalFiles:0,observed:null,reasons:[]}
 ],valid?[{language:"python",result:{status,facts,reasons}}]:[],false,scope);
};
const score=s=>{const findings=scanText(s,"main.py"); const signals=detectPqcSignals(s);return aggregateResults(findings,1,{filesWithPqc:Number(Boolean(signals.length)),signals}).readiness;};
const classical="import hashlib\nhashlib.md5(data)\n";
const baseline=score(classical);
guard("PQC-S-01",()=>{const r=get("PQC-PY-01");assert(r.totals.resolved===0 && r.scoreCredit===0);},"actual reference case inventory has zero resolved operation credit");
guard("PQC-S-02",()=>{const b=score(classical+"# ML-KEM-768 TODO\n");assert(b.score===baseline.score && b.pqcSignals.length>0);},"actual scanner/score comment signal no positive credit");
guard("PQC-S-03",()=>{const r=get("PQC-PY-02");assert(r.totals.resolved>0&&r.scoreCredit===0&&r.runtimeEvidence==="not-collected");},"actual generation case is static only");
guard("PQC-S-04",()=>{const r=get("PQC-PY-12");assert(r.totals.experimental>0&&r.totals.resolved===0&&r.scoreCredit===0);},"actual experimental case not promoted");
guard("PQC-S-05",()=>{const r=get("PQC-PY-02",localScope);assert(explainPqRow(r,0).runtimeEvidence==="not-collected");assert(rejects({...r,runtimeEvidence:"verified"}));},"actual explanation and reader reject invented runtime");
guard("PQC-S-06",()=>{const r=get("PQC-PY-11");assert(r.totals.resolved===0&&r.scoreCredit===0);},"unknown algorithm no positive credit");
guard("PQC-S-07",()=>{const a=get("PQC-PY-02"),b=get("PQC-PY-24");const c=comparePqInventories(a,b);assert(c.incomplete&&c.coverageChanged&&c.scoreCredit===0);},"actual partial vs bounded population comparison not readiness");
guard("PQC-S-08",()=>{const r=get("PQC-PY-24");assert(r.receipts[0].status!=="bounded"&&r.scoreCredit===0);},"malformed input not reported bounded");
guard("PQC-S-09",()=>{const r=makePqInventory([
{language:"python",status:"not-applicable",discovered:0,admitted:0,textSignalFiles:0,observed:null,reasons:[]},
{language:"javascript-typescript",status:"unavailable",discovered:1,admitted:1,textSignalFiles:1,observed:null,reasons:["missing-parser"]}],[],false);
assert(r.receipts[1].observed===null&&r.totals.records===0&&r.scoreCredit===0);},"product report distinguishes unavailable from measured zero (synthetic receipt)");
guard("PQC-S-10",()=>{const r=pqWorksheet(get("PQC-PY-02"));assert(r.items.length>0&&r.items.every(i=>i.decision==="pending")&&r.runtimeEvidence==="not-collected");},"actual worksheet leaves decisions pending");
guard("PQC-S-11",()=>{const a=score(classical+"# X25519MLKEM768\n"),b=score(classical+"# TLS group X25519MLKEM768\n");assert(a.score===baseline.score&&b.score===baseline.score);},"TLS hybrid name text cannot earn readiness credit, no live claim");
guard("PQC-S-12",()=>{for(const [,extras] of Object.entries({todo:"# TODO ML-KEM\n",str:"x='ML-KEM-768'\n",dependency:"# cryptography ML-DSA dependency\n",unused:"from cryptography.hazmat.primitives.asymmetric import mlkem\n",typed:"x: 'ML-KEM-768'\n",fallback:"x=['ML-KEM-768','x25519']\n"})){const b=score(classical+extras);assert(extras.includes("x25519")? b.score<=baseline.score:b.score===baseline.score);}},"five inert PQ-only variants preserve score; mixed classical fallback cannot grant positive credit");
// Reader/projection controls. Canaries deliberately introduced at boundaries; fixtures never executed.
const local=get("PQC-PY-02",localScope),restricted=restrictPqInventory(local),txt=JSON.stringify(restricted);
const canary="QSPQ_UNIQUE_SYNTHETIC_MARKER";
for(const [id,key] of [["01","source"],["02","argument"],["03","variable"],["04","absolutePath"],["05","privateValue"],["06","snippet"],["09","filename"],["10","context"]]){
 guard("PQC-D-"+id,()=>{const altered=structuredClone(local);altered.rows[0][key]=canary;assert(rejects(altered));assert(!txt.includes(canary));},"reader rejects injected "+key+" field; restricted serializer exact row dimensions");
}
guard("PQC-D-07",()=>{try{parsePqInventory(Buffer.from('{"bad":'+canary));throw new Error("accepted");}catch(e){assert(!String(e.message).includes(canary)&&e.message!=="accepted");}},"malformed input generic diagnostic");
guard("PQC-D-08",()=>{assert(restricted.locations===null&&restricted.scope===null);assert(rejects({...restricted,locations:local.locations}));},"restricted projection strips all local coordinates");
guard("PQC-D-11",()=>{const r=caseById.get("PQC-PY-02").actual;const rev=makePqInventory(local.receipts,[{language:"python",result:{status:"bounded",facts:[...r.facts].reverse(),reasons:[]}}],false);assert(JSON.stringify(rev)===txt);},"deterministic grouping of reversed worker facts");
guard("PQC-D-12",()=>{assert(rejects({...restricted,unknown:canary})&&rejects({...restricted,scoreCredit:1})&&rejects({...restricted,version:"2"}));},"strict closed top-level fields, invalid score, unsupported version");
guard("PQC-W-03",()=>{assert(parseRejects('{"bad":1,"bad":2}')&&parseRejects(JSON.stringify(restricted).replace('"records":'+restricted.totals.records,'"records":999')));},"strict duplicate keys and contradictory totals");
guard("PQC-W-04",()=>{assert(JSON.stringify(restrictPqInventory(get("PQC-PY-02",localScope)))===txt);},"repeat pure report construction byte equal");
console.log(JSON.stringify(rows));
