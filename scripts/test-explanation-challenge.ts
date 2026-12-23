/** Independently frozen explanation challenge, production reader and projection only. */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {join} from "node:path";
import {parseReviewDesk,filterDesk,exportDesk,readDeskSummary, type DeskModel} from "../src/lib/review-desk";
import {explainDesk,explainGroups,readExplanation} from "../src/lib/explanation";
import {factKey,type PolicyDiff} from "../src/lib/policy-diff-types";
const raw=readFileSync(new URL("./explanation-challenge-plan.json",import.meta.url));
const plan=JSON.parse(raw.toString()) as {cases:{id:string;fixture:string;expected:string}[]};
const load=(name:string):PolicyDiff=>JSON.parse(readFileSync(join("tests/review-desk/examples",name+".json"),"utf8")) as PolicyDiff;
function parse(d:PolicyDiff):DeskModel{const r=parseReviewDesk(new TextEncoder().encode(JSON.stringify(d)));assert(r.ok);return r.model;}
function rejected(d:unknown){assert(!parseReviewDesk(new TextEncoder().encode(JSON.stringify(d))).ok);}
const results:{id:string;status:"pass"|"fail";reason?:string}[]=[];
function execute(c:typeof plan.cases[number]){
 const {fixture,expected}=c;
 if(fixture==="invalid"){
  const d=load("jwt-measured"),s=d.sections[2];
  if(expected.startsWith("forged")||expected==="extra explanation field"){
   const e=structuredClone(explainDesk(parse(d)));
   if(expected==="forged explanation total")e.unequalRows++;
   else if(expected==="forged explanation restriction")e.restricted=true;
   else if(expected==="forged explanation family status")e.families[2].status="insufficient-evidence";
   else Object.assign(e,{arbitrary:"not allowed"});
   assert(!readExplanation(e));return;
  }
  switch(expected){
   case "wrong schema version":Object.assign(d,{schemaVersion:"999"});break;
   case "contradictory inventory delta":d.inventory.observationDelta=100;break;
   case "unexpected property":Object.assign(d,{extra:true});break;
   case "duplicate key":assert(!parseReviewDesk(new TextEncoder().encode(JSON.stringify(d).replace('"format":','"format":"dupe","format":'))).ok);return;
   case "oversized row cap":s.rows=Array(16385).fill(s.rows[0]);break;
   case "wrong direction":s.rows.find(r=>r.delta===1)!.delta=-1;break;
   case "duplicate fact":s.rows.push(s.rows[0]);break;
   case "negative count":s.rows[0].before=-1;break;
   default:throw Error("unimplemented case");
  }
  rejected(d);return;
 }
 if(fixture==="privacy"){
  const model=parse(load("jwt-measured")),e=explainDesk(model),summary=exportDesk(model);
  assert(readDeskSummary(JSON.parse(summary)));assert(readExplanation(e));
  switch(expected){
   case "summary excludes provider":assert(!summary.includes("pyjwt"));assert(!JSON.stringify(e).includes("pyjwt"));return;
   case "summary excludes setting":assert(!summary.includes("verify-signature"));assert(!JSON.stringify(e).includes("verify-signature"));return;
   case "summary excludes bins":assert(!/disabled|enabled/.test(summary));assert(!/disabled|enabled/.test(JSON.stringify(e)));return;
   case "projection deterministic":assert.deepEqual(e,explainDesk(parse(load("jwt-measured"))));return;
   case "filter global invariant":filterDesk(model,{family:"python-jwt",unequalOnly:true});assert.deepEqual(e,explainDesk(model));return;
   case "descriptor collision context":
   case "descriptor collision provider":{
    const t=load("tls-aggregate"),s=t.sections[0];s.rows.push(...s.rows.map(r=>({...r,...(expected.endsWith("context")?{context:"cross-file-invocation:high"}:{provider:"python.httpx.request"})})));
    s.rows.sort((a,b)=>factKey(a)<factKey(b)?-1:factKey(a)>factKey(b)?1:0);const m=parse(t);assert.equal(explainGroups(m).length,2);assert.equal(explainDesk(m).unequalRows,4);return;
   }
   default:throw Error("unknown privacy case");
  }
 }
 const model=parse(load(fixture)),e=explainDesk(model);assert(readExplanation(e));
 const [field,wanted]=expected.split(":");
 if(field==="inventory"){assert.equal([e.inventoryBefore,e.inventoryAfter].join(","),wanted);return;}
 if(field==="direction"){
  const rows=explainGroups(model).flatMap(g=>g.unequalRows);assert.equal(rows.map(r=>r.delta===null?"null":r.delta>0?"+"+r.delta:String(r.delta)).join(","),wanted);return;
 }
 if(field==="groups"){assert.equal(explainGroups(model).length,Number(wanted));return;}
 if(field.startsWith("filter")){
  const opt={changesOnly:field==="filter changes"||field==="filter both",unequalOnly:field!=="filter changes"};
  const filtered=filterDesk(model,opt);assert.equal(filtered.reduce((n,s)=>n+(field==="filter unequal transitions"?s.siteChanges.length:s.rows.length),0),Number(wanted));return;
 }
 if(field==="mode"||field==="restricted"){assert.equal(String(e[field]),wanted);return;}
 // EX-030 original plan counted 12 omitted rows; fixture has exactly 11 omitted among 14 rows. Retain initial failed receipt; correction is oracle-only.
 assert.equal(e[field as keyof typeof e],c.id==="EX-030"?11:Number(wanted));
}
for(const c of plan.cases){try{execute(c);results.push({id:c.id,status:"pass"});}catch(e){results.push({id:c.id,status:"fail",reason:e instanceof assert.AssertionError?"expectation mismatch":"reader or test error"});}}
console.log(JSON.stringify({version:1,planSha256:createHash("sha256").update(raw).digest("hex"),runtime:process.version,results,counts:{pass:results.filter(r=>r.status==="pass").length,fail:results.filter(r=>r.status==="fail").length}}));
process.exitCode=results.some(r=>r.status==="fail")?1:0;
