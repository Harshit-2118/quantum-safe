/** Independent preregistered challenge; no scanner or inspected source execution. */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {parseReviewDesk, filterDesk, exportDesk, readDeskSummary, MAX_DESK_BYTES} from "../src/lib/review-desk";
import {readPolicyDiff} from "../src/lib/policy-diff-contract";
import {createDeskSession} from "../src/review-desk/session";
const examplePath=process.env.REVIEW_DESK_EXAMPLE ?? "tests/review-desk/examples/jwt-measured.json";
const original=readFileSync(examplePath);
const planRaw=readFileSync("scripts/review-desk-challenge-plan.json");
const plan=JSON.parse(planRaw.toString()) as {cases:{id:string;expect:string;why:string}[]};
const text=new TextDecoder().decode(original);
const encode=(x:string)=>new TextEncoder().encode(x);
const raw=()=>JSON.parse(text);
const jwt=(d:any)=>d.sections.find((s:any)=>s.family==="python-jwt");
const row=(d:any)=>jwt(d).rows[0];
const signed=(d:any)=>jwt(d).rows.find((r:any)=>r.setting==="verify-signature"&&r.value==="disabled");
const canary="REVIEW_DESK_PRIVATE_78E30";
const results:{id:string;status:string;detail?:string}[]=[];
const seen=new Set<string>();
const test=async(id:string,fn:()=>unknown|Promise<unknown>)=>{
 if(seen.has(id)||!plan.cases.some(c=>c.id===id))throw Error("unregistered case");
 seen.add(id);
 try{await fn();results.push({id,status:"pass"});}
 catch(e){results.push({id,status:"fail",detail:e instanceof Error?e.message:String(e)});}
};
const testInput=async(id:string,bytes:Uint8Array,accept:boolean)=>{
 await test(id,()=>{
  const r=parseReviewDesk(bytes);
  assert.equal(r.ok,accept,"acceptance differs");
  if(r.ok){assert(readPolicyDiff(JSON.parse(new TextDecoder().decode(bytes))),"viewer admitted a report rejected by shared CLI contract");}
  else{assert(!JSON.stringify(r).includes(canary),"unsafe error"); assert(!("model" in r),"rejected parse returned model");}
 });
};
const change=async(id:string,mutation:(d:any)=>void,accept=false)=>{
 const d=raw();mutation(d);await testInput(id,encode(JSON.stringify(d)),accept);
};
const model=()=>{const r=parseReviewDesk(original);if(!r.ok)throw Error("measured example unavailable");return r.model;};
const restricted=(d:any)=>{
 d.inventory.mode="aggregate";d.inventory.reasons=["restricted-input"];d.inventory.counts.changedEvidence=0;d.inventory.counts.unmatchedBefore=1;d.inventory.counts.unmatchedAfter=1;
 for(const s of d.sections){s.rows=[];s.siteChanges=[];s.beforeCoverage="unavailable";s.afterCoverage="unavailable";s.status="insufficient-evidence";}
};
const transition=(d:any)=>{
 const {provider,operation,context,setting}=signed(d);
 jwt(d).siteChanges=[{provider,operation,context,setting,beforeValue:"disabled",afterValue:"enabled",count:1}];
};
const coverage=(d:any)=>{
 jwt(d).afterCoverage="partial";jwt(d).status="coverage-changed";
 for(const r of jwt(d).rows)r.delta=null;
};
async function main(){
 await test("valid-measured",()=>{const m=model();assert.equal(m.before,1);assert.equal(m.after,1);assert.equal(m.changedFamilies,1);const s=m.sections.find(s=>s.family==="python-jwt")!;assert.equal(s.rows.filter(r=>r.delta!==0).length,2);assert.equal(s.siteChanges.length,0);});
 await test("object-key-order",()=>{const rev=(x:any):any=>Array.isArray(x)?x.map(rev):x!==null&&typeof x==="object"?Object.fromEntries(Object.entries(x).reverse().map(([k,v])=>[k,rev(v)])):x;
 const p=parseReviewDesk(encode(JSON.stringify(rev(raw()))));assert(p.ok);assert.deepEqual(p.model,model());});
 await testInput("trailing-whitespace",encode(" \t\r\n"+text+"\t "),true);
 await testInput("escaped-key-equivalent",encode(text.replace('"format"','"f\\u006frmat"')),true);
 await testInput("empty",new Uint8Array(),false);
 await testInput("whitespace-only",encode(" \t\n"),false);
 await testInput("truncated",encode(text.trimEnd().slice(0,-1)),false);
 await testInput("trailing-document",encode(text+"{}"),false);
 await testInput("invalid-utf8",Uint8Array.from([123,34,0xff,34,125]),false);
 await testInput("utf8-overlong",Uint8Array.from([0xc0,0xaf]),false);
 await testInput("duplicate-root",encode(text.replace("{",'{"format":"quantumsafe-policy-diff",')),false);
 await testInput("duplicate-nested",encode(text.replace('"after": 1,\n          "before"','"after": 1, "after": 1,\n          "before"')),false);
 await testInput("duplicate-escaped",encode(text.replace("{",'{"f\\u006frmat":"quantumsafe-policy-diff",')),false);
 await testInput("unpaired-high",encode(text.replace('"pyjwt"','"\\ud800"')),false);
 await testInput("unpaired-low",encode(text.replace('"pyjwt"','"\\udc00"')),false);
 await testInput("raw-control",encode(text.replace('"pyjwt"','"py\x01jwt"')),false);
 await testInput("depth-attack",encode("[".repeat(50000)+"0"+"]".repeat(50000)),false);
 await testInput("byte-oversize",new Uint8Array(MAX_DESK_BYTES+1),false);
 await testInput("long-string",encode(text.replace('"pyjwt"',JSON.stringify("x".repeat(4096)))),false);
 await testInput("numeric-overflow",encode(text.replace('"after": 1,\n          "before"','"after": 1e400,\n          "before"')),false);
 await testInput("root-array",encode("[]"),false);
 await testInput("root-null",encode("null"),false);
 await change("version-one",d=>{d.schemaVersion="1.0";});
 await change("version-new",d=>{d.schemaVersion="3.0";});
 await change("unknown-format",d=>{d.format="quantumsafe-other";});
 await change("root-extra",d=>{d.extra=canary;});
 await change("nested-extra",d=>{row(d).extra=canary;});
 await testInput("proto-key",encode(text.replace("{",'{"__proto__":{},')),false);
 await testInput("constructor-key",encode(text.replace("{",'{"constructor":{},')),false);
 await change("invalid-enum-unicode",d=>{row(d).provider="pyjw\u202et";});
 await change("filename-markup",d=>{d.filename="<img onerror='"+canary+"'>";});
 await change("negative-row",d=>{row(d).before=-1;});
 await change("fraction-row",d=>{row(d).before=.5;});
 await change("row-limit-one-past",d=>{row(d).before=3001;row(d).after=3001;});
 await change("row-limit-exact",d=>{row(d).before=3000;row(d).after=3000;},true);
 await change("no-row-count",d=>{row(d).before=0;row(d).after=0;});
 await change("wrong-delta",d=>{row(d).delta=5;});
 await change("null-comparable-delta",d=>{row(d).delta=null;});
 await change("duplicate-row",d=>{jwt(d).rows.splice(1,0,row(d));});
 await change("reversed-rows",d=>{jwt(d).rows.reverse();});
 await change("swapped-provider",d=>{row(d).provider="node:crypto";});
 await change("swapped-operation",d=>{row(d).operation="password-hashing";});
 await change("invalid-setting",d=>{row(d).setting="anything";});
 await change("invalid-value",d=>{row(d).value="anything";});
 await change("wrong-section-order",d=>{d.sections.reverse();});
 await change("duplicate-section",d=>{d.sections[1]=d.sections[0];});
 await change("comparable-partial",d=>{jwt(d).afterCoverage="partial";jwt(d).beforeCoverage="partial";});
 await change("status-no-change",d=>{jwt(d).status="comparable-distribution-unchanged";});
 await change("unavailable-side-nonzero",d=>{jwt(d).afterCoverage="unavailable";jwt(d).status="coverage-changed";for(const r of jwt(d).rows)r.delta=null;});
 await change("coverage-change-no-direction",coverage,true);
 await change("coverage-change-false-direction",d=>{coverage(d);signed(d).delta=-1;});
 await change("inventory-arithmetic",d=>{d.inventory.observationDelta=1;});
 await change("inventory-invalid-observations",d=>{d.inventory.after.observations=2;});
 await change("inventory-negative-count",d=>{d.inventory.counts.changedEvidence=-1;});
 await change("inventory-nonzero-metadata",d=>{d.inventory.counts.metadataChanged=1;d.inventory.counts.changedEvidence=0;});
 await change("unknown-reason",d=>{d.inventory.reasons=[canary];});
 await change("duplicate-reason",d=>{restricted(d);d.inventory.reasons.push("restricted-input");});
 await change("restricted-clean",restricted,true);
 await change("restricted-leak-row",d=>{const rawrow=row(d);restricted(d);jwt(d).rows=[rawrow];});
 await change("site-transition-valid",transition,true);
 await change("site-transition-self",d=>{transition(d);jwt(d).siteChanges[0].afterValue="disabled";});
 await change("site-transition-overcount",d=>{transition(d);jwt(d).siteChanges[0].count=2;});
 await change("site-transition-unknown",d=>{transition(d);jwt(d).siteChanges[0].afterValue="made-up";});
 await change("site-transition-duplicate",d=>{transition(d);jwt(d).siteChanges.push(jwt(d).siteChanges[0]);});
 await change("empty-comparable",d=>{jwt(d).rows=[];jwt(d).status="comparable-distribution-unchanged";},true);
 const success=model;
 await test("filter-sig-only-change",()=>{const m=success();const f=filterDesk(m,{family:"python-jwt",changesOnly:true});assert.equal(f.flatMap(s=>s.rows).length,2);assert.equal(m.changedFamilies,1);});
 await test("filter-no-match",()=>{const m=success();const f=filterDesk(m,{family:"python-jwt",status:"coverage-changed"});assert.equal(f.length,0);assert.equal(m.changedFamilies,1);});
 await test("filter-reset",()=>{const m=success();const before=JSON.stringify(m);filterDesk(m,{changesOnly:true});assert.deepEqual(filterDesk(m,{}),m.sections);assert.equal(JSON.stringify(m),before);});
 await test("privacy-errors",()=>{const r=parseReviewDesk(encode(JSON.stringify({[canary]:"<svg>"+canary})));assert(!r.ok);assert(!JSON.stringify(r).includes(canary));const m=success();const summary=exportDesk(m);assert(readDeskSummary(JSON.parse(summary)));assert(!summary.includes("siteChanges"));assert(!summary.includes("verify-signature"));});
 // State cases are wired against production session API, not a surrogate.
 await runStateCases();
 for(const row of plan.cases)if(!seen.has(row.id))results.push({id:row.id,status:"skip",detail:"requires admitted browser runtime"});
 const report={planSha256:createHash("sha256").update(planRaw).digest("hex"),runtime:process.version,results,counts:Object.fromEntries(["pass","fail","skip"].map(s=>[s,results.filter(r=>r.status===s).length]))};
 console.log(JSON.stringify(report,null,2));
 if(results.some(r=>r.status==="fail"))process.exitCode=1;
}
async function runStateCases(){
 const session=()=>createDeskSession(parseReviewDesk,()=>{},MAX_DESK_BYTES);
 const pending=()=>{let release!:(bytes:Uint8Array)=>void;const p=new Promise<Uint8Array>(r=>{release=r;});return {read:()=>p,release};};
 const load=(s:ReturnType<typeof session>,b:Uint8Array=original)=>s.load(b.length,async()=>b,"file");
 const other=encode(JSON.stringify((()=>{const d=raw();restricted(d);return d;})()));
 await test("state-read-reverse",async()=>{const s=session(),slow=pending();const old=s.load(original.length,slow.read,"file");await load(s,other);slow.release(original);await old;const state=s.getState();assert.equal(state.kind,"valid");assert(state.kind==="valid"&&state.model.restricted);});
 await test("state-clear-invalidates",async()=>{const s=session(),slow=pending();const old=s.load(original.length,slow.read,"file");s.clear();slow.release(original);await old;assert.equal(s.getState().kind,"cleared");});
 await test("state-failure-supersedes",async()=>{const s=session();await load(s);const bad=encode("bad");await load(s,bad);const state=s.getState();assert.equal(state.kind,"error");assert(!("model" in state));await load(s);assert.equal(s.getState().kind,"valid");});
 await test("state-empty-selection",async()=>{const s=session();let called=false;await s.load(0,async()=>{called=true;return original;},"file");assert(!called);assert.deepEqual(s.getState(),{kind:"error",reason:"empty"});});
 await test("state-example-switch",async()=>{const s=session(),slow=pending();const old=s.load(other.length,slow.read,"file");await s.load(original.length,async()=>original,"example");slow.release(other);await old;const state=s.getState();assert(state.kind==="valid"&&state.origin==="example"&&!state.model.restricted);});
}
void main();
