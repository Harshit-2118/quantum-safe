// Explicitly local subprocess and in-process NextRequest. All fixture text is inert.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { assertContract } from "../src/lib/report-contracts";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";

const tmp=mkdtempSync(path.join(tmpdir(),"qs-static-tls-"));
const canary="SensitiveExampleCanary";
const fixture=`import ssl
ctx = ssl.create_default_context(cafile="/${canary}/trust.pem")
ctx.wrap_socket(sock, server_hostname="${canary}.invalid")
`;
const js=`import { request } from "node:https";
request("https://person:${canary}@example.invalid/?token=${canary}", {rejectUnauthorized:false, ca:"${canary}"});
`;
const py=process.env.QS_TEST_PYTHON || (process.platform==="win32" ? "python" : "python3");
const cli=(...args:string[])=>spawnSync(process.execPath,
  [path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",tmp,"--format","json",...args],
  {encoding:"utf8",timeout:40000,maxBuffer:8*1024*1024});
async function main() {
  writeFileSync(path.join(tmp,canary+".py"),fixture);
  writeFileSync(path.join(tmp,canary+".ts"),js);
  const result=cli("--source-tls","--python-syntax",py);
  assert.equal(result.status,0,result.stderr);
  const report=JSON.parse(result.stdout);
  assertContract("inventory",report);
  assertContract("source-tls",report.sourceTls);
  assert(!result.stdout.includes(canary));
  assert.equal(report.tlsProbes.length,0);
  assert.equal(report.migrationActions.filter((a:{subject:{kind:string}})=>a.subject.kind==="tls-connection").length,0);
  assert(report.sourceTls.observations.some((r:{consumer:string})=>r.consumer==="python.ssl.wrap-socket"));
  assert(report.sourceTls.observations.some((r:{consumer:string})=>r.consumer==="node.https.request"));
  const restricted=cli("--source-tls","--redact","--python-syntax",py);
  assert.equal(restricted.status,0,restricted.stderr);
  assertContract("redacted",JSON.parse(restricted.stdout));
  assert(!restricted.stdout.includes(canary) && !restricted.stdout.includes("wrap-socket"));
  const noParser=cli("--source-tls");
  assert.equal(noParser.status,2,noParser.stderr);
  assert.equal(JSON.parse(noParser.stdout).sourceTls.coverage.python.mode,"partial");
  const refused=cli("--source-tls","--tls","https://example.invalid");
  assert.equal(refused.status,2); assert.equal(refused.stdout,""); // blocked before probes
  function req(form:FormData) { return new NextRequest("http://localhost/api",{method:"POST",body:form}); }
  const form=new FormData();
  form.append("sourceTls","1");
  form.append("files",new File([js],canary+".ts"));
  form.append("files",new File([fixture],canary+".py"));
  form.append("text",js);
  const response=await POST(req(form));
  assert.equal(response.status,200);
  const wire=await response.text();
  assert(!wire.includes(canary));
  const checked=readWebReport(JSON.parse(wire));
  assert(checked?.sourceTls);
  assertContract("source-tls",checked.sourceTls);
  assert.equal(checked.sourceTls.coverage.python.mode,"not-inspected");
  assert.equal(checked.sourceTls.coverage.node.mode,"partial");
  assert.equal(checked.sourceTls.observations.length,1);
  assert.equal(checked.sourceTls.observations[0].consumer,"node.https.request");
  assert.equal(checked.sourceTls.observations[0].input,1);
  assert(!JSON.stringify(buildWebJson(checked)).includes(canary));
  // Real Node analyzer, two same-line invocations and UTF-16 after an astral comment.
  const calls = "send(true); /* 😀 */ send(false);";
  const wrapper = [
    "import {request} from 'node:https';",
    "function send(check:boolean){ return request({rejectUnauthorized:check}); }",
    "const privateLabel = " + JSON.stringify(canary) + ";",
    calls,
  ].join("\r\n");
  const wr = new FormData(); wr.append("sourceTls","1");
  wr.append("files",new File([wrapper],canary+"-wrapper.ts"));
  const wrappedResponse = await POST(req(wr));
  assert.equal(wrappedResponse.status,200);
  const wrappedWire=await wrappedResponse.text();
  assert(!wrappedWire.includes(canary) && !wrappedWire.includes('"send"'));
  const view = readWebReport(JSON.parse(wrappedWire));
  assert(view?.sourceTls);
  assertContract("source-tls",view.sourceTls);
  const observations = view.sourceTls.observations.filter(row=>row.invocation);
  assert.deepEqual(observations.map(row=>[
    row.line,row.column,row.invocation?.line,row.invocation?.column,
    row.settings.find(setting=>setting.name==="trust-chain")?.value,
  ]),[[2,38,4,1,"enabled"],[2,38,4,calls.lastIndexOf("send")+1,"disabled"]]);
  assert.match(buildWebCsv(view),/"static-tls"/);
  assert(!JSON.stringify(buildWebJson(view)).includes(canary));

  const skippedWrapper = new FormData(); skippedWrapper.append("sourceTls","1");
  skippedWrapper.append("files",new File([wrapper+"\r\n// "+"X".repeat(2000)],canary+"-long.ts"));
  const omitted = await POST(req(skippedWrapper));
  assert.equal(omitted.status,200);
  const skippedWire = await omitted.text();
  assert(!skippedWire.includes(canary));
  const skippedView = readWebReport(JSON.parse(skippedWire));
  assert.equal(skippedView?.sourceTls?.coverage.node.mode,"partial");
  assert.equal(skippedView?.sourceTls?.observations.length,0);

  const bad=new FormData(); bad.append("sourceTls",canary);bad.append("text","fixture");
  assert.equal((await POST(req(bad))).status,400);
  console.log("Static TLS native pipeline: local CLI Node/Python and web upload/export, rejection and privacy controls.");
}
void main().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>rmSync(tmp,{recursive:true,force:true}));
