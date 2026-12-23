/** Browser test preparation / separately validate downloaded summary via actual reader. */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {validTlsPolicyFact,TLS_POLICY_CONTEXTS} from "../src/lib/policy-diff-tls";
import {TLS_SOURCE_CONSUMERS,TLS_SOURCE_SETTINGS,TLS_SOURCE_ROLES} from "../src/lib/source-tls-report";
import {factKey,type PolicyRow,type PolicyDiff} from "../src/lib/policy-diff-types";
import {parseReviewDesk,readDeskSummary} from "../src/lib/review-desk";
if(process.argv[2]==="validate"){
 const summary=readDeskSummary(JSON.parse(readFileSync(process.argv[3],"utf8")));
 assert(summary);assert(!summary.restricted);assert.equal(summary.before,1);assert.equal(summary.after,1);
 assert.equal(summary.sections.find(s=>s.family==="python-jwt")?.distributionRows,15);
}else{
 const d=JSON.parse(readFileSync("tests/review-desk/examples/tls-aggregate.json","utf8")) as PolicyDiff;
 const section=d.sections[0];
 const rows:PolicyRow[]=[];
 for(const provider of TLS_SOURCE_CONSUMERS.filter(p=>p.startsWith("python.")))
  for(const operation of TLS_SOURCE_ROLES)for(const context of TLS_POLICY_CONTEXTS)
   for(const [setting,values] of Object.entries(TLS_SOURCE_SETTINGS))for(const value of values){
    const fact={provider,operation,context,setting,value};
    if(validTlsPolicyFact("python-tls",fact))rows.push({...fact,before:1,after:1,delta:0});
   }
 rows.sort((a,b)=>factKey(a)<factKey(b)?-1:factKey(a)>factKey(b)?1:0);
 section.rows=rows.slice(0,81);
 section.status="comparable-distribution-unchanged";
 assert.equal(section.rows.length,81);
 const bytes=new TextEncoder().encode(JSON.stringify(d));assert(parseReviewDesk(bytes).ok);
 process.stdout.write(JSON.stringify(d));
}
