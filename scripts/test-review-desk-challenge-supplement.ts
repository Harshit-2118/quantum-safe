/** Post-preregistration control tests; kept separate from challenge count. */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {parseReviewDesk,MAX_DESK_BYTES,exportDesk,readDeskSummary,filterDesk} from "../src/lib/review-desk";
import {createDeskSession} from "../src/review-desk/session";
const raw=readFileSync("tests/review-desk/examples/jwt-measured.json");
const decoded=new TextDecoder().decode(raw);
const encoder=new TextEncoder();
const encode=(s:string)=>encoder.encode(s);
const results:{id:string;status:string}[]=[];
async function check(id:string,fn:()=>unknown|Promise<unknown>){
 try{await fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail"});}
}
async function main(){
 await check("byte-cap-exact-and-one-more",()=>{
  const padded=encode(decoded+" ".repeat(MAX_DESK_BYTES-raw.length));
  assert.equal(padded.byteLength,MAX_DESK_BYTES);assert(parseReviewDesk(padded).ok);
  const over=encode(decoded+" ".repeat(MAX_DESK_BYTES-raw.length+1));
  assert.deepEqual(parseReviewDesk(over),{ok:false,reason:"too-large"});
 });
 await check("tiny-fraction-rounded-to-int",()=>{
  const input=decoded.replace('"after": 1,\n          "before"','"after": 1.00000000000000001,\n          "before"');
  assert.notEqual(input,decoded);assert(!parseReviewDesk(encode(input)).ok);
 });
 await check("nonzero-underflow-rounded-to-zero",()=>{
  const input=decoded.replace('"delta": 0','"delta": 1e-999');
  assert.notEqual(input,decoded);assert(!parseReviewDesk(encode(input)).ok);
 });
 await check("summary-invalid-direction",()=>{
  const p=parseReviewDesk(raw);assert(p.ok);
  const summary=JSON.parse(exportDesk(p.model));summary.sections[0].status="coverage-changed";
  assert(!readDeskSummary(summary));
 });
 await check("summary-invalid-scope",()=>{
  const p=parseReviewDesk(raw);assert(p.ok);
  const summary=JSON.parse(exportDesk(p.model));summary.mode="aggregate";summary.reasons=["different-project"];
  assert(!readDeskSummary(summary));
 });
 await check("summary-restricted-details",()=>{
  const p=parseReviewDesk(readFileSync("tests/review-desk/examples/restricted.json"));assert(p.ok);
  const summary=JSON.parse(exportDesk(p.model));assert(summary.restricted);summary.sections[0].distributionRows=1;
  assert(!readDeskSummary(summary));
 });
 await check("summary-reimport-not-policy-report",()=>{
  const p=parseReviewDesk(raw);assert(p.ok);
  assert(!parseReviewDesk(encode(exportDesk(p.model))).ok);
 });
 await check("summary-unavailable-never-loses-unknowns",()=>{
  const p=parseReviewDesk(readFileSync("tests/review-desk/examples/coverage-loss.json"));assert(p.ok);
  const rows=filterDesk(p.model,{changesOnly:true}).flatMap(s=>s.rows);
  assert(rows.some(r=>r.delta===null));assert(p.model.limitedFamilies>0);
 });
 await check("session-read-failure-canary",async()=>{
  const s=createDeskSession(parseReviewDesk,()=>{},MAX_DESK_BYTES);
  await s.load(raw.length,async()=>raw,"file");assert.equal(s.getState().kind,"valid");
  await s.load(raw.length,async()=>{throw Error("SYNTHETIC_PRIVATE_FILENAME");},"file");
  assert.deepEqual(s.getState(),{kind:"error",reason:"read-failed"});
 });
 await check("session-size-discrepancy",async()=>{
  const s=createDeskSession(parseReviewDesk,()=>{},MAX_DESK_BYTES);
  await s.load(raw.length+1,async()=>raw,"file");
  assert.deepEqual(s.getState(),{kind:"error",reason:"read-failed"});
 });
 console.log(JSON.stringify({scope:"post-preregistration supplemental controls",results}));
 if(results.some(r=>r.status==="fail"))process.exitCode=1;
}
void main();
