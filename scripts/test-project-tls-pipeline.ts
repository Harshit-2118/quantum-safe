// These development sources are strings passed to the scanner, never loaded.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { assertContract } from "../src/lib/report-contracts";
import type { TlsSourceReport, TlsSourceSite } from "../src/lib/source-tls-report";

const pythonOnly=process.argv.includes("--python-only");
const canary="PrivateProjectTLSExample";
const root=mkdtempSync(path.join(tmpdir(),"qs-project-tls-"));
const py=process.env.QS_TEST_PYTHON || (process.platform==="win32" ? "python" : "python3");
const runner: string[]=process.env.QS_TEST_CLI_LOADER ? JSON.parse(process.env.QS_TEST_CLI_LOADER) :
  [path.resolve("node_modules/tsx/dist/cli.mjs")];
const write=(file:string,src:string)=>{const target=path.join(root,file);mkdirSync(path.dirname(target),{recursive:true});writeFileSync(target,src);};
type Inventory = {sourceTls?:TlsSourceReport;summary:{incomplete:boolean};tlsProbes:unknown[];migrationActions:{subject:{kind:string}}[]};
function cli(args:string[],status:number,format="json"):string {
  const response=spawnSync(process.execPath,[...runner,"scripts/cli.ts",root,"--format",format,...args],
    {encoding:"utf8",timeout:45000,maxBuffer:8*1024*1024});
  assert.ifError(response.error);
  assert.equal(response.status,status,response.stderr);
  if (args.includes("--source-tls")) assert.doesNotMatch(response.stdout+response.stderr,new RegExp(canary,"i"));
  return response.stdout;
}
const parse=(args:string[],status:number):Inventory=>{
  const output=cli(args,status);
  assert(output.trim().startsWith("{"),"A valid incomplete report is not an empty stdout error");
  const result=JSON.parse(output) as Inventory;
  assertContract("inventory",result);
  if (result.sourceTls) assertContract("source-tls",result.sourceTls);
  return result;
};
const cross=(section:TlsSourceReport,consumer:string)=>section.observations.filter(row=>row.consumer===consumer && row.invocation?.input);
const trust=(row:TlsSourceSite)=>row.settings.find(setting=>setting.name==="trust-chain")?.value;
async function main() {
  const pkg=canary.toLowerCase();
  write(pkg+"/__init__.py","");
  write(pkg+"/network.py",`import requests as r
def send(flag=True):
    return r.get("https://user:${canary}@example.invalid/?secret=${canary}",verify=flag)
`);
  write(pkg+"/caller.py","from .network import send as go\ngo(False)\ngo(flag=True)\n");
  const js=`import {request} from "node:https";
export function send(flag:boolean){ return request("https://user:${canary}@example.invalid/?q=${canary}",{rejectUnauthorized:flag}); }
`;
  if (!pythonOnly) {
    write("web/"+canary+".ts",js);
    write("web/caller.ts",'import {send as dispatch} from "./'+canary+'";\ndispatch(false);\ndispatch(true);\n');
  }
  const syntax=["--python-syntax",py];
  const local=["--source-tls",...syntax];
  const flags=["--source-tls-project",...local];
  assert.equal(parse(syntax,0).sourceTls,undefined);
  const same=parse(local,0).sourceTls!;
  assert.equal(same.projectGraph,undefined);
  assert.equal(same.observations.some(row=>row.invocation?.input),false);
  assert.equal(cli(["--source-tls-project"],2),"");

  const result=parse(flags,0);
  const project=result.sourceTls!;
  assert(project.projectGraph);
  const pyRows=cross(project,"python.requests.request");
  assert.equal(pyRows.length,2);
  assert.deepEqual(pyRows.map(trust),["disabled","enabled"]);
  for (const [i,row] of pyRows.entries()) {
    assert.equal(row.line,3);
    assert.equal(row.invocation?.line,i+2);
    assert.notEqual(row.invocation?.input,row.input);
    assert(project.projectGraph.python.members.includes(row.input));
    assert(project.projectGraph.python.members.includes(row.invocation!.input!));
  }
  if (!pythonOnly) assert.deepEqual(cross(project,"node.https.request").map(trust),["disabled","enabled"]);
  assert.deepEqual(parse(flags,0).sourceTls,project);
  const text=cli(flags,0,"text");
  const first=pyRows[0];
  const label=(input:number)=>"file-"+String(input).padStart(4,"0");
  assert(text.includes(label(first.invocation!.input!)+":2:1"));
  assert.equal(result.tlsProbes.length,0);
  assert(!result.migrationActions.some(action=>action.subject.kind==="tls-connection"));
  const restricted=JSON.parse(cli([...flags,"--redact"],0));
  assertContract("redacted",restricted);
  assert.equal(restricted.sourceTls.counts.observations,project.observations.length);
  assert.doesNotMatch(JSON.stringify(restricted.sourceTls),/projectGraph|invocation|members|column/);
  // No scanner error may leak the selected interpreter string, even on a
  // valid partial report. This path is intentionally absent, never executed.
  const missingWorker=parse(["--source-tls-project","--source-tls","--python-syntax",path.join(root,canary+"-absent")],2);
  assert.equal(missingWorker.summary.incomplete,true);
  assert(missingWorker.sourceTls?.coverage.python.reasons.includes("analysis-failed"));

  const invalid=structuredClone(result);
  const bad=invalid.sourceTls!.observations.find(row=>row.invocation?.input)!;
  bad.invocation!.input=invalid.sourceTls!.projectGraph!.inputs+1;
  assert.throws(()=>assertContract("inventory",invalid));
  const lookup=`${first.input}:${first.line}:${first.column}@${first.invocation!.input}:${first.invocation!.line}:${first.invocation!.column}`;
  // A redirected invocation cannot produce a mapping even for real coordinates.
  assert.equal(cli([...flags,"--lookup-tls-pair",lookup],2),"");

  write(pkg+"/broken.py","from .not_present import transmit\ntransmit(False)\n");
  const partial=parse(flags,2);
  assert.equal(partial.summary.incomplete,true);
  assert.equal(partial.sourceTls!.coverage.python.mode,"partial");
  assert(partial.sourceTls!.projectGraph!.python.reasons.includes("local-missing"));
  assert.deepEqual(cross(partial.sourceTls!,"python.requests.request").map(trust),["disabled","enabled"]);
  const excluded=parse([...flags,"--exclude",pkg+"/network.py"],2);
  assert.equal(cross(excluded.sourceTls!,"python.requests.request").length,0);
  assert(excluded.sourceTls?.projectGraph?.python.reasons.includes("local-missing"));

  if (!pythonOnly) {
    const { NextRequest }=await import("next/server");
    const { POST }=await import("../src/app/api/route");
    const { readWebReport }=await import("../src/lib/web-scan-report");
    const body=new FormData();body.append("sourceTls","1");
    body.append("files",new File([js],canary+".ts"));body.append("files",new File(['import {send} from "./'+canary+'";\nsend(false);'],"caller.ts"));
    const response=await POST(new NextRequest("http://localhost/api",{method:"POST",body}));
    assert.equal(response.status,200);
    const observed=readWebReport(await response.json());
    assert(observed?.sourceTls);
    assert(!observed.sourceTls.projectGraph && !observed.sourceTls.observations.some(row=>row.invocation?.input));
    assert.doesNotMatch(JSON.stringify(observed),new RegExp(canary,"i"));
  }
  console.log(pythonOnly ? "Actual Python project TLS CLI, privacy, and valid partial controls passed; Node and Next not exercised." :
    "Native Python, Node and browser-handler project TLS boundary controls passed.");
}
void main().catch(err=>{console.error(err);process.exitCode=1;}).finally(()=>rmSync(root,{recursive:true,force:true}));
