// Local CLI and in-process NextRequest, without a listener or external fetch.
// These are inert scanned strings, not modules loaded by the test runner.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { assertContract } from "../src/lib/report-contracts";
import { readWebReport } from "../src/lib/web-scan-report";
import type { TlsSourceSite } from "../src/lib/source-tls-report";

const pythonOnly=process.argv.includes("--python-only");
const tmp=mkdtempSync(path.join(tmpdir(),"qs-tls-wrapper-pipeline-"));
const canary="QSTlsWrapperPrivateCanary";
const py=process.env.QS_TEST_PYTHON || (process.platform==="win32" ? "python" : "python3");
const pythonSource=`import requests as http
def private_helper(flag=True):
    return http.get("https://person:${canary}@example.invalid/?token=${canary}", verify=flag)
private_helper(False)
private_helper(flag=True)
`;
const jsSource=`import {request} from "node:https";
function privateHelper(flag=true) {
    return request("https://person:${canary}@example.invalid/?token=${canary}",{rejectUnauthorized:flag});
}
privateHelper(false);
privateHelper(true);
`;
const runner: string[] = process.env.QS_TEST_CLI_LOADER ?
  JSON.parse(process.env.QS_TEST_CLI_LOADER) as string[] : [path.resolve("node_modules/tsx/dist/cli.mjs")];
function cli(format:string,...args:string[]) {
  const result=spawnSync(process.execPath,[...runner,"scripts/cli.ts",tmp,"--format",format,...args],
    {encoding:"utf8",timeout:40000,maxBuffer:8*1024*1024});
  assert.ifError(result.error);
  assert.equal(result.status,0,result.stderr);
  if (args.includes("--source-tls")) assert(!result.stdout.includes(canary));
  return result.stdout;
}
function checkInvocations(rows:TlsSourceSite[], consumer:string, lines:number[]) {
  const invoked=rows.filter(row=>row.consumer===consumer && row.invocation);
  assert.deepEqual(invoked.map(row=>row.invocation!.line),lines);
  assert(invoked.every(row=>row.line===3 && row.invocation!.column===1));
  assert.deepEqual(invoked.map(row=>row.settings.find(setting=>setting.name==="trust-chain")?.value),["disabled","enabled"]);
}
async function main() {
  writeFileSync(path.join(tmp,canary+".py"),pythonSource);
  if (!pythonOnly) writeFileSync(path.join(tmp,canary+".ts"),jsSource);
  const defaultReport=JSON.parse(cli("json","--python-syntax",py));
  assertContract("inventory",defaultReport);
  assert(!Object.hasOwn(defaultReport,"sourceTls"));
  const flags=["--source-tls","--python-syntax",py];
  const report=JSON.parse(cli("json",...flags));
  assertContract("inventory",report);
  assertContract("source-tls",report.sourceTls);
  checkInvocations(report.sourceTls.observations,"python.requests.request",[4,5]);
  if (!pythonOnly) checkInvocations(report.sourceTls.observations,"node.https.request",[5,6]);
  assert(report.tlsProbes.length===0);
  assert(!report.migrationActions.some((a:{subject:{kind:string}})=>a.subject.kind==="tls-connection"));
  const repeat=JSON.parse(cli("json",...flags));
  assert.deepEqual(repeat.sourceTls,report.sourceTls);
  assert.match(cli("text",...flags),/via local call at 4:1/);
  const restricted=JSON.parse(cli("json",...flags,"--redact"));
  assertContract("redacted",restricted);
  assert.equal(restricted.sourceTls.counts.observations,report.sourceTls.observations.length);
  assert.doesNotMatch(JSON.stringify(restricted.sourceTls),/"line"|"column"|"invocation"|private_helper/);
  const malformed=structuredClone(report);
  malformed.sourceTls.observations.find((row:TlsSourceSite)=>row.invocation).invocation.path=canary;
  assert.throws(()=>assertContract("inventory",malformed));

  if (!pythonOnly) {
    const { NextRequest }=await import("next/server");
    const { POST }=await import("../src/app/api/route");
    const form=new FormData();
    form.append("sourceTls","1");
    form.append("files",new File([jsSource],canary+".ts"));
    const response=await POST(new NextRequest("http://localhost/api",{method:"POST",body:form}));
    assert.equal(response.status,200);
    const wire=await response.text();
    assert(!wire.includes(canary) && !wire.includes("privateHelper"));
    const loaded=readWebReport(JSON.parse(wire));
    assert(loaded?.sourceTls);
    checkInvocations(loaded.sourceTls.observations,"node.https.request",[5,6]);
  }
  console.log(pythonOnly ? "Local Python wrapper CLI controls passed; Node/Next path not run." :
    "Native wrapper CLI and in-process Next handler controls passed.");
}
void main().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>rmSync(tmp,{recursive:true,force:true}));
