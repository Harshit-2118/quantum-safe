/** Pure reducer, actual comparison reader, schema sync and disclosure controls. */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {parseReviewDesk,filterDesk,exportDesk} from "../src/lib/review-desk";
import {explainDesk,explainGroups,readExplanation,explanationSchema} from "../src/lib/explanation";
import {factKey,type PolicyDiff,type PolicyRow} from "../src/lib/policy-diff-types";
const ids:string[]=[];
function test(id:string,fn:()=>void){fn();ids.push(id);}
const raw=(id:string)=>JSON.parse(readFileSync("tests/review-desk/examples/"+id+".json","utf8")) as PolicyDiff;
function load(v:PolicyDiff){const p=parseReviewDesk(Buffer.from(JSON.stringify(v)));assert(p.ok);return p.model;}
const e=(id:string)=>explainDesk(load(raw(id)));
const reorder=(rows:PolicyRow[])=>rows.sort((a,b)=>factKey(a)<factKey(b)?-1:1);
const clone=(x:PolicyDiff)=>structuredClone(x);
for(const id of ["jwt-measured","tls-aggregate","coverage-loss","restricted","unknowns","no-change","caller-swaps"]){
 test("roundtrip-"+id,()=>{const x=e(id);assert.deepEqual(readExplanation(JSON.parse(JSON.stringify(x))),x);});
}
test("same-count-two-bins-one-setting",()=>{const x=e("jwt-measured");assert.equal(x.inventoryBefore,x.inventoryAfter);assert.equal(x.unequalRows,2);assert.equal(x.unequalSettings,1);assert.equal(x.changedFamilies,1);});
test("partial-counts-visible-not-directional",()=>{const x=e("coverage-loss");assert.equal(x.unequalRows,2);assert.equal(x.unequalSettings,1);assert.equal(x.changedFamilies,0);assert.equal(x.unmeasurableRows,15);});
test("zero-inventory-tls-not-zero-evidence",()=>{const x=e("tls-aggregate");assert.equal(x.inventoryBefore,0);assert.equal(x.inventoryAfter,0);assert.equal(x.unequalRows,2);});
test("equal-bins-can-have-paired-transitions",()=>{const x=e("caller-swaps");assert.equal(x.unequalRows,0);assert.equal(x.pairedTransitionRows,2);assert.equal(x.pairedSettings,1);});
test("restricted-no-detail",()=>{const m=load(raw("restricted")),x=explainDesk(m);assert(x.restricted);assert.equal(x.distributionRows,0);assert.equal(x.limitedFamilies,9);assert.deepEqual(explainGroups(m),[]);assert(!JSON.stringify(x).includes("provider"));});
test("unknown-and-omitted",()=>{const u=e("unknowns"),j=e("jwt-measured");assert.equal(u.unknownRows,1);assert.equal(u.omittedRows,0);assert(j.omittedRows>0);});
test("unavailable-side-not-zero",()=>{const v=raw("tls-aggregate"),s=v.sections[0];s.beforeCoverage="unavailable";s.status="coverage-changed";s.rows=s.rows.filter(r=>r.after>0).map(r=>({...r,before:0,delta:null}));const x=explainDesk(load(v));assert.equal(x.unequalRows,0);assert.equal(x.unavailableRows,1);assert.equal(x.unmeasurableRows,1);});
test("legacy-change-filter-keeps-null",()=>{const m=load(raw("coverage-loss"));assert.equal(filterDesk(m,{family:"python-jwt",changesOnly:true})[0].rows.length,15);assert.equal(filterDesk(m,{family:"python-jwt",unequalOnly:true})[0].rows.length,2);assert.equal(filterDesk(m,{family:"python-jwt",changesOnly:true,unequalOnly:true})[0].rows.length,2);});
test("unequal-filter-preserves-paired-only",()=>{const m=load(raw("caller-swaps")),v=filterDesk(m,{unequalOnly:true});assert.equal(v.length,1);assert.equal(v[0].rows.length,0);assert.equal(v[0].siteChanges.length,2);});
test("filter-global-invariant",()=>{const m=load(raw("coverage-loss")),a=JSON.stringify(explainDesk(m));filterDesk(m,{family:"node-kdf",unequalOnly:true});assert.equal(JSON.stringify(explainDesk(m)),a);assert.equal(filterDesk(m,{family:"node-kdf",unequalOnly:true}).length,0);});
test("detail-group-deterministic-and-isolated",()=>{const m=load(raw("jwt-measured")),a=explainGroups(m);assert.equal(a.length,1);assert.equal(a[0].setting,"verify-signature");assert.equal(a[0].unequalRows.length,2);a[0].unequalRows[0].before=99;assert.notEqual(explainGroups(m)[0].unequalRows[0].before,99);});
test("count-only-unchanged-export",()=>{const m=load(raw("jwt-measured"));assert(!exportDesk(m).includes("verify-signature"));assert(!JSON.stringify(explainDesk(m)).includes("verify-signature"));});
test("unknown-field-rejected",()=>assert.equal(readExplanation({...e("jwt-measured"),provider:"private"}),undefined));
test("contradictory-totals-rejected",()=>assert.equal(readExplanation({...e("jwt-measured"),unequalRows:9}),undefined));
test("contradictory-zero-setting-rejected",()=>{const v=e("jwt-measured");v.unequalSettings=0;v.families[2].unequalSettings=0;assert.equal(readExplanation(v),undefined);});
test("status-contradiction-rejected",()=>{const v=e("jwt-measured");v.changedFamilies=0;assert.equal(readExplanation(v),undefined);});
test("wrong-version-rejected",()=>assert.equal(readExplanation({...e("jwt-measured"),schemaVersion:"2.0"}),undefined));
test("arithmetic-over-cap",()=>assert.equal(readExplanation({...e("jwt-measured"),distributionRows:24577}),undefined));
test("restricted-count-injection",()=>{const v=e("restricted");v.unequalSettings=1;v.unequalRows=1;v.distributionRows=1;v.unavailableRows=1;v.unmeasurableRows=1;Object.assign(v.families[2],{unequalSettings:1,unequalRows:1,distributionRows:1,unavailableRows:1,unmeasurableRows:1});assert.equal(readExplanation(v),undefined);});
test("wrong-reason",()=>assert.equal(readExplanation({...e("jwt-measured"),reasons:["different-project"]}),undefined));
test("duplicate-family",()=>{const v=e("jwt-measured");v.families[2]={...v.families[1]};assert.equal(readExplanation(v),undefined);});
test("bad-wire-direction-reader",()=>{const v=raw("coverage-loss");v.sections[2].rows[0].delta=0;assert(!parseReviewDesk(Buffer.from(JSON.stringify(v))).ok);});
test("comparison-reader-rejects-duplicate",()=>{const v=clone(raw("jwt-measured"));v.sections[2].rows.push(v.sections[2].rows[0]);reorder(v.sections[2].rows);assert(!parseReviewDesk(Buffer.from(JSON.stringify(v))).ok);});
test("schema-artifact-current",()=>assert.deepEqual(JSON.parse(readFileSync("schemas/explanation-1.0.schema.json","utf8")),explanationSchema));
console.log(JSON.stringify({lane:"native pure projection, comparison reader and schema drift check",count:ids.length,results:ids.map(id=>({id,status:"pass"}))}));
