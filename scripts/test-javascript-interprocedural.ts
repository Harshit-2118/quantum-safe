import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { annotateSource } from "../src/lib/source-context";
import { identifyFindings } from "../src/lib/cli-evidence";
import { scanText } from "../src/lib/scanner";

const prefix = 'import {createHash as hash, createHmac as mac} from "node:crypto";\n';
const positives: [string, string, string][] = [
  ["parameter to crypto call", 'function digest(name){return hash(name)}\ndigest("md5");', "MD5"],
  ["hoisted declaration", 'digest("md5");\nfunction digest(name){return hash(name)}', "MD5"],
  ["function alias", 'function digest(name){return hash(name)}\nconst f=digest; f("md5");', "MD5"],
  ["arrow parameter", 'const digest=name=>hash(name); digest("md5");', "MD5"],
  ["function expression", 'const digest=function(name){return hash(name)}; digest("md5");', "MD5"],
  ["multiple helper levels", 'function inner(name){return hash(name)}\nfunction outer(name){return inner(name)}\nouter("md5");', "MD5"],
  ["returned algorithm", 'function algorithm(){return "m"+"d5"}\nhash(algorithm());', "MD5"],
  ["identity return", 'function identity(value){return value}\nhash(identity("md5"));', "MD5"],
  ["returned callable", 'function factory(){return hash}\nconst make=factory(); make("md5");', "MD5"],
  ["callable argument", 'function use(make,name){return make(name)}\nuse(hash,"md5");', "MD5"],
  ["higher order closure", 'function factory(make){return name=>make(name)}\nconst digest=factory(hash); digest("md5");', "MD5"],
  ["captured argument", 'function factory(name){return ()=>hash(name)}\nconst digest=factory("md5"); digest();', "MD5"],
  ["omitted default", 'function digest(name="md5"){return hash(name)}\ndigest();', "MD5"],
  ["dependent default", 'function digest(a="m",b=a+"d5"){return hash(b)}\ndigest();', "MD5"],
  ["local constant", 'function digest(name){const suffix="5";const kind=name+suffix;return hash(kind)}\ndigest("md");', "MD5"],
  ["IIFE", '(name=>hash(name))("md5");', "MD5"],
  ["returned safe digest", 'function identity(name){return name}\nhash(identity("sha512"));', "SHA-512"],
  ["HMAC parameter", 'function sign(name){return mac(name,key)}\nsign("sha1");', "HMAC-SHA1"],
  ["TS parameter annotation", 'function digest(name: string): unknown {return hash(name)}\ndigest("md5");', "MD5"],
  ["destructured parameter", 'function digest({name}){return hash(name)}\ndigest({name:"md5"});', "MD5"],
  ["method dispatch", 'const helper={digest:name=>hash(name)};helper.digest("md5");', "MD5"],
];
const negatives: [string, string][] = [
  ["uncalled parameter", 'function digest(name){return hash(name)}'],
  ["unknown argument", 'function digest(name){return hash(name)}\ndigest(runtimeName);'],
  ["unknown supplied default", 'function digest(name="md5"){return hash(name)}\ndigest(runtimeName);'],
  ["default referring to later parameter", 'function digest(a=b,b="md5"){return hash(a)}\ndigest();'],
  ["missing required argument", 'function digest(name){return hash(name)}\ndigest();'],
  ["parameter write", 'function digest(name){name=runtimeName;return hash(name)}\ndigest("md5");'],
  ["function reassignment", 'function digest(name){return hash(name)}\ndigest=other; digest("md5");'],
  ["foreign callback", 'function use(make,name){return make(name)}\nuse(custom,"md5");'],
  ["shadowed helper", 'function digest(name){return hash(name)}\nfunction run(digest){return digest("md5")}'],
  ["conditional return", 'function algorithm(){if(flag)return "md5";return "sha1"}\nhash(algorithm());'],
  ["no return", 'function algorithm(){const name="md5"}\nhash(algorithm());'],
  ["async return", 'async function algorithm(){return "md5"}\nhash(algorithm());'],
  ["generator return", 'function* algorithm(){return "md5"}\nhash(algorithm());'],
  ["rest parameter", 'function digest(...names){return hash(names[0])}\ndigest("md5");'],
  ["destructured unknown parameter", 'function digest({name}){return hash(name)}\ndigest(opaque);'],
  ["spread argument", 'function digest(name){return hash(name)}\ndigest(...names);'],
  ["arguments object", 'function digest(){return hash(arguments[0])}\ndigest("md5");'],
  ["receiver dependent", 'function algorithm(){return this.name}\nhash(algorithm());'],
  ["recursive return", 'function algorithm(){return algorithm()}\nhash(algorithm());'],
  ["recursive before return", 'function algorithm(){algorithm();return "md5"}\nhash(algorithm());'],
  ["mutated method dispatch", 'const helper={digest:name=>hash(name)};helper.digest=opaque;helper.digest("md5");'],
  ["namespace escape", 'import c from "crypto";function use(provider,name){return provider.createHash(name)} use(c,"md5");'],
  ["default provider mutation", 'import c from "crypto";function mutate(provider=c){provider.createHash=custom}mutate();hash("md5");'],
  ["arrow provider escape", 'import c from "crypto";const provider=()=>c;const alias=provider();alias.createHash=custom;hash("md5");'],
];

async function main() {
  const analyze = (body: string) => {
    const source = prefix + body;
    const result = annotateSource(source, "functions.ts", scanText(source, "functions.ts"));
    assert.equal(result.status, "parsed", body);
    return { ...result, source };
  };
  for (const [name, source, algorithm] of positives) {
    const result = analyze(source);
    const found = result.findings.filter(f => f.dataFlow);
    assert.equal(found.length, 1, name);
    assert.equal(found[0].rule.name, algorithm, name);
    assert.equal(found[0].dataFlow?.method, "bounded-javascript-interprocedural-flow", name);
    assert(found[0].dataFlow?.callChains?.some(chain => chain.length > 0), name);
    assert(result.flowSummary!.interproceduralCalls > 0, name);
    assert.equal(result.flowSummary?.limitReached, false, name);
  }
  for (const [name, body] of negatives) {
    const result = analyze(body);
    assert.equal(result.findings.filter(f => f.dataFlow).length, 0, name);
    assert.equal(result.findings.length, scanText(result.source, "functions.ts").length, name + ": preserve patterns");
  }
  const contexts = analyze('function digest(name){return hash(name)}\ndigest("md5");\ndigest("sha1");\ndigest(runtimeName);');
  assert.deepEqual(contexts.findings.filter(f => f.dataFlow).map(f => f.rule.name).sort(), ["MD5", "SHA-1"]);
  assert.equal(contexts.findings.filter(f => f.dataFlow).every(f => f.line === 2), true);
  const repeated = analyze('function digest(name){return hash(name)}\ndigest("md5");\ndigest("md5");');
  assert.equal(repeated.flowSummary?.resolvedCalls, 1);
  assert.equal(repeated.findings.find(f => f.dataFlow)?.dataFlow?.callChains?.length, 2);
  const conditional = analyze('function digest(name){return hash(name)}\nif(flag)digest("md5");');
  assert(conditional.findings.find(f => f.dataFlow)?.dataFlow?.conditional);
  const factory = analyze('function factory(make){return name=>make(name)}\nconst digest=factory(hash);\ndigest("md5");');
  const history = factory.findings.find(f => f.dataFlow)?.dataFlow?.callChains?.flat();
  assert(history?.some(edge => edge.line === 3), "Preserve the factory invocation in returned-closure evidence");
  assert(history?.some(edge => edge.line === 4), "Preserve the returned closure invocation");
  const noLeak = analyze('function inner(name){return hash(name)}\nfunction outer(name){return inner("md5")}\nouter("sha1");');
  assert(noLeak.findings.filter(f => f.dataFlow).every(f => f.rule.name === "MD5"));
  assert.deepEqual(identifyFindings(repeated.findings, repeated.source),
    identifyFindings(analyze('function digest(name){return hash(name)}\ndigest("md5");\ndigest("md5");').findings, repeated.source));
  const frameIsolation = analyze('function identity(value){return value}\nhash(identity("md5"));hash(identity("sha1"));');
  assert.deepEqual(frameIsolation.findings.filter(f => f.dataFlow).map(f => f.rule.name).sort(), ["MD5", "SHA-1"]);
  assert(!Object.hasOwn(globalThis, "__qsCrossFunctionExecutionCanary"));
  analyze('function algorithm(){globalThis.__qsCrossFunctionExecutionCanary=true;return "md5"}\nhash(algorithm());');
  assert(!Object.hasOwn(globalThis, "__qsCrossFunctionExecutionCanary"), "Scanned helpers must never execute");
  const deep = Array.from({length:10}, (_,i) => `function f${i}(name){return ${i===9?'hash(name)':`f${i+1}(name)`}}`).join('\n');
  const bounded = analyze(deep+'\nf0("md5");');
  assert(bounded.flowSummary?.limitReached);
  assert(bounded.findings.every(f => !f.dataFlow), "Discard partial evidence at helper depth limit");
  const many = analyze('function algorithm(){return "md5"}\n'+'hash(algorithm());\n'.repeat(520));
  assert(many.flowSummary?.limitReached);
  assert(many.findings.every(f => !f.dataFlow));
  const wide = analyze('function digest(name){return hash(name)}\n'+'digest("md5");\n'.repeat(34));
  assert(wide.flowSummary?.limitReached);
  assert(wide.flowSummary!.skippedCalls["call-chain-limit"] > 0);
  assert(wide.findings.every(f => !f.dataFlow), "Discard partial evidence when caller contexts exceed the bound");
  const cyclicArgument = analyze('function identity(value){return value}\nconst value=identity(value);\nhash(value);');
  assert(!cyclicArgument.flowSummary?.limitReached,"Recognized initializer cycles should stop before exhausting the budget");
  assert(cyclicArgument.flowSummary!.skippedCalls["cyclic-initializer"] > 0);
  assert(cyclicArgument.findings.every(f => !f.dataFlow));
  const fixture = mkdtempSync(path.join(tmpdir(), "qs-js-functions-"));
  assert(path.resolve(fixture).startsWith(path.resolve(tmpdir()) + path.sep));
  try {
    writeFileSync(path.join(fixture, "functions.ts"), contexts.source);
    const child = spawnSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"), "scripts/cli.ts",
      fixture, "--format", "json"], { encoding: "utf8", timeout:30000 });
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.schemaVersion, "1.13");
    assert(report.syntaxAnalysis.files[0].flow.interproceduralCalls > 0);
    assert(report.inventory.some((i:any) => i.locations.some((l:any) => l.dataFlow?.callChains?.length)));
    writeFileSync(path.join(fixture, "functions.ts"), bounded.source);
    const limit = spawnSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"), "scripts/cli.ts",
      fixture,"--format","json"], { encoding:"utf8", timeout:30000 });
    assert.equal(limit.status, 2, limit.stderr);
    assert(JSON.parse(limit.stdout).summary.incomplete);
  } finally { rmSync(fixture, {recursive:true,force:true}); }
  const form = new FormData();form.append("files",new File([contexts.source],"functions.ts"));
  const response = await POST(new NextRequest("http://localhost/api",{method:"POST",body:form}));
  assert.equal(response.status,200);
  assert.deepEqual((await response.json()).findings,contexts.findings);
  console.log(`JS/TS cross-function regressions passed: ${positives.length} positive and ${negatives.length} negative cases, context isolation, call chains, limits, CLI and web.`);
}
main().catch(error => {console.error(error);process.exitCode=1;});
