import assert from "node:assert/strict";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";
import { buildCbom, buildSarif } from "../src/lib/export-formats";

const canary="BROWSER_NO_SHARED_ROOT_CANARY";
const provider = "import {request} from 'node:https'; export function send(check:boolean) { return request({rejectUnauthorized:check,ca:'"+canary+"'}); }";
const caller = "import {send} from './provider'; send(false);";
const req = (body:FormData) => new NextRequest("http://localhost/api",{method:"POST",body});
async function main() {
  const illegal=new FormData();
  illegal.append("sourceTls","1");
  illegal.append("sourceTlsProject","1");
  illegal.append("files",new File([caller],canary+".ts"));
  assert.equal((await POST(req(illegal))).status,400);

  const form=new FormData();
  form.append("sourceTls","1");
  form.append("files",new File([provider],"provider.ts"));
  form.append("files",new File([caller],canary+"-caller.ts"));
  const response=await POST(req(form));
  assert.equal(response.status,200);
  const wire=await response.text();
  assert(!wire.includes(canary));
  const excerpt=readWebReport(JSON.parse(wire));
  assert(excerpt?.sourceTls && excerpt.coverage);
  assert.equal(excerpt.sourceTls.scope,"web-upload");
  assert(!Object.hasOwn(excerpt.sourceTls,"projectGraph"));
  assert(excerpt.sourceTls.observations.some(row=>row.consumer==="node.https.request" && row.input===1));
  assert(excerpt.sourceTls.observations.every(row=>row.input!==2 && row.invocation?.input===undefined));
  assert(!JSON.stringify(buildWebJson(excerpt)).includes(canary));
  assert(!buildWebCsv(excerpt).includes(canary));
  const duplicateName = canary + "-same.js";
  const literal = "https://name:" + canary + "@example.invalid/?token=" + canary;
  const ownCalls = "send(false); /* 😀 */ send(true);";
  const a = [
    "import {request} from 'node:https';",
    "export function send(ok) { return request({rejectUnauthorized:ok, ca:" + JSON.stringify(canary) + "}); }",
    ownCalls,
  ].join("\r\n");
  const b = [
    "import {send} from './" + duplicateName + "';",
    "import {get} from 'node:https';",
    "send(true);",
    "get(" + JSON.stringify(literal) + ",{rejectUnauthorized:true});",
  ].join("\n");
  const duplicate=new FormData();
  duplicate.append("sourceTls","1");
  duplicate.append("files",new File([a],duplicateName));
  duplicate.append("files",new File([b],duplicateName));
  const two = await POST(req(duplicate));
  assert.equal(two.status,200);
  const text=await two.text();
  const parsed=readWebReport(JSON.parse(text));
  assert(parsed?.sourceTls && parsed.coverage);
  assert.equal(parsed.coverage.inputsScanned,2);
  assert.equal(parsed.sourceTls.scope,"web-upload");
  assert(!Object.hasOwn(parsed.sourceTls,"projectGraph") && !Object.hasOwn(parsed.sourceTls,"admission"));
  const calls=parsed.sourceTls.observations.filter(row=>row.input===1 && row.invocation);
  assert.deepEqual(calls.map(row=>[row.invocation?.line,row.invocation?.column,
    row.settings.find(item=>item.name==="trust-chain")?.value]),[
    [3,1,"disabled"],[3,ownCalls.lastIndexOf("send")+1,"enabled"],
  ]);
  assert(parsed.sourceTls.observations.some(row=>row.input===2 && row.consumer==="node.https.get" &&
    row.settings.some(setting=>setting.name==="trust-chain" && setting.value==="enabled")));
  assert(!parsed.sourceTls.observations.some(row=>row.input===2 && row.consumer==="node.https.request"));
  assert(parsed.sourceTls.observations.every(row=>row.invocation?.input===undefined));
  const exports = [text, JSON.stringify(buildWebJson(parsed)),buildWebCsv(parsed),
    JSON.stringify(buildSarif(parsed)),JSON.stringify(buildCbom(parsed))];
  for (const encoded of exports) assert.doesNotMatch(encoded,new RegExp(canary + "|name:|example\\.invalid|\\?token="));
  assert(exports[2].includes('"static-tls"'));
  for (const encoded of exports.slice(3)) assert.doesNotMatch(encoded,/node\.https\.get|"sourceTls"/); // Not findings or crypto assets.

  // Start from a real projected result and deliberately damage its external wire shape.
  const malformed={...parsed,sourceTls:{...parsed.sourceTls,observations:[
    ...parsed.sourceTls.observations,
    {...calls[0],invocation:{...calls[0].invocation,path:duplicateName}},
  ]}};
  assert.equal(readWebReport(malformed),null);
  assert.equal(buildWebJson(malformed).readiness,null);
  for (const exported of [JSON.stringify(buildWebJson(malformed)),buildWebCsv(malformed),
    JSON.stringify(buildSarif(malformed)),JSON.stringify(buildCbom(malformed))]) assert(!exported.includes(canary));
  console.log("Browser POST and protected exports: single-file caller policies, duplicate names isolated, malformed transport withheld.");
}
void main().catch(error=>{console.error(error);process.exitCode=1;});
