import assert from "node:assert/strict";
import { realpathSync, mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { scanText, aggregateResults } from "../src/lib/scanner";

// Windows runners may supply an 8.3 alias. The private writer requires canonical parents.
const fixture = realpathSync.native(mkdtempSync(path.join(tmpdir(), "quantumsafe-cli-")));
const project = path.join(fixture, "project");
mkdirSync(project);
const run = (...args: string[]) => spawnSync(process.execPath, [
  path.resolve("node_modules/tsx/dist/cli.mjs"), "scripts/cli.ts", ...args,
], { encoding: "utf8" });
try {
  const observations = scanText('sha256(data)\nhttp://127.0.0.1:18080\nhttp://[::1]:5000\nhttp://demo.test', "app.py");
  assert.equal(observations.length, 4);
  assert(observations.every(item => item.assessment === "inventory-only"));
  assert.equal(aggregateResults(observations, 1).readiness.score, 100);
  for (const url of ["http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://192.168.1.2", "http://10.0.0.1", "http://public.example.com", "http://{host}:{port}"]) {
    const detected = scanText(url, "app.py").filter(item => item.rule.name === "HTTP (no TLS)");
    assert.equal(detected.length, 1, url);
    assert.equal(detected[0].assessment, "needs-review", url);
  }
  writeFileSync(path.join(project, "app.py"), "import hashlib\nhashlib.md5(data)\n");
  mkdirSync(path.join(project, "node_modules"));
  writeFileSync(path.join(project, "node_modules", "ignored.py"), "MD4");
  writeFileSync(path.join(project, ".env.local"), "MD4");
  const first = run(project, "--format", "json");
  assert.equal(first.status, 0, first.stderr);
  const report = JSON.parse(first.stdout);
  assert.equal(report.summary.totalFilesScanned, 1);
  const md5 = report.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5");
  assert(md5);
  assert(md5.recommendedChange);
  assert(md5.locations.some((item: { line: number }) => item.line === 2));
  assert(report.coverage.skipped.some((item: { path: string }) => item.path === ".env.local"));
  assert.equal(run(project, "--fail-on", "high").status, 1);
  if (process.env.QS_TEST_PYTHON) {
    const flowRoot = path.join(fixture, "python-flow");
    mkdirSync(flowRoot);
    const flowFile = path.join(flowRoot, "flow.py");
    const flowRun = (...args: string[]) => run(flowRoot, "--format", "json",
      "--python-syntax", process.env.QS_TEST_PYTHON!, ...args);
    const kdf = "    return pbkdf2_hmac('sha256', secret, salt, 500000)\n";
    for (const body of [
      "    if flag:\n        return None\n",
      "    for item in items:\n        if item:\n            break\n",
      "    for item in items:\n        if item:\n            continue\n",
    ]) {
      writeFileSync(flowFile, "from hashlib import pbkdf2_hmac\ndef derive(flag, items, secret, salt):\n" + body + kdf);
      const flow = flowRun();
      assert.equal(flow.status, 0, flow.stderr);
      const result = JSON.parse(flow.stdout);
      assert.equal(result.summary.incomplete, false);
      const operationLine = 3 + body.split("\n").length - 1;
      assert(result.inventory.some((item: { algorithm: string; locations: { line: number; dataFlow?: { operation?: string } }[] }) =>
        item.algorithm === "PBKDF2 API" && item.locations.some(location =>
          location.line === operationLine && location.dataFlow?.operation === "key-derivation")));
    }
    for (const body of [
      "    for item in [1]:\n        fn = provider\n        break\n",
      "    for item in [1]:\n        fn = provider\n",
      "    while True:\n        fn = provider\n        break\n",
    ]) {
      const source = "from hashlib import pbkdf2_hmac as provider\ndef demo(secret, salt):\n" + body
        + "    return fn('sha256', secret, salt, 500000)\n";
      writeFileSync(flowFile, source);
      const loop = flowRun();
      assert.equal(loop.status, 0, loop.stderr + loop.stdout);
      const loopReport = JSON.parse(loop.stdout);
      assert.equal(loopReport.summary.incomplete, false);
      const site = source.trimEnd().split("\n").length;
      assert(loopReport.inventory.some((item: { algorithm: string; locations: { line: number; dataFlow?: { operation?: string } }[] }) =>
        item.algorithm === "PBKDF2 API" && item.locations.some(location =>
          location.line === site && location.dataFlow?.operation === "key-derivation")));
    }
    const iterate = "from hashlib import pbkdf2_hmac as derive\ndef demo(p, s):\n";
    for (const [elements, resolved] of [["derive, derive", true], ["derive, other", false], ["other, derive", false]] as const) {
      writeFileSync(flowFile, iterate + "    for fn in [" + elements + "]:\n"
        + "        fn('sha256', p, s, 200000)\n");
      const loop = flowRun();
      assert.equal(loop.status, resolved ? 0 : 2, loop.stderr + loop.stdout);
      const loopReport = JSON.parse(loop.stdout);
      assert.equal(loopReport.summary.incomplete, !resolved);
      const finds = loopReport.inventory.find((item: {algorithm:string}) => item.algorithm === "PBKDF2 API");
      assert.equal(finds?.locations.length ?? 0, resolved ? 1 : 0);
      if (resolved) {
        assert.equal(finds.locations[0].line, 4);
        assert.equal(finds.locations[0].dataFlow?.conditional, true);
      } else assert(loopReport.syntaxAnalysis.files.some((f: { flow?: { skippedCalls: Record<string,number> } }) =>
        (f.flow?.skippedCalls["control-flow-iterator-target"] ?? 0) > 0));
    }

    writeFileSync(flowFile, "from hashlib import pbkdf2_hmac\n"
      + "if flag:\n    derive = pbkdf2_hmac\nelse:\n    derive = other\n"
      + "derive('sha256', secret, salt, 500000)\n");
    const ambiguous = flowRun();
    assert.equal(ambiguous.status, 2, ambiguous.stderr);
    const unresolved = JSON.parse(ambiguous.stdout);
    assert.equal(unresolved.summary.incomplete, true);
    assert(unresolved.syntaxAnalysis.files.some((file: { flow?: { skippedCalls: Record<string, number> } }) =>
      (file.flow?.skippedCalls["control-flow-binding-join"] ?? 0) > 0));
    assert(!unresolved.inventory.some((item: { algorithm: string }) => item.algorithm === "PBKDF2 API"));
    const ambiguousText = run(flowRoot, "--python-syntax", process.env.QS_TEST_PYTHON);
    assert.equal(ambiguousText.status, 2, ambiguousText.stderr);
    assert.match(ambiguousText.stdout, /control-flow-binding-join/);
    writeFileSync(flowFile, "from hashlib import pbkdf2_hmac as provider\ndef demo(secret, salt):\n"
      + "    fn = provider\n    while True:\n        fn('sha256', secret, salt, 500000)\n"
      + "        fn = unrelated\n        continue\n");
    const repeated = flowRun();
    assert.equal(repeated.status, 2, repeated.stderr + repeated.stdout);
    const repeatedReport = JSON.parse(repeated.stdout);
    assert.equal(repeatedReport.summary.incomplete, true);
    assert(repeatedReport.syntaxAnalysis.files.some((file: { flow?: { skippedCalls: Record<string, number> } }) =>
      (file.flow?.skippedCalls["control-flow-loop-state"] ?? 0) > 0));
    assert(!repeatedReport.inventory.some((item: { algorithm: string }) => item.algorithm === "PBKDF2 API"));

    writeFileSync(flowFile, "from hashlib import pbkdf2_hmac\ndef derive(flag, secret, salt):\n"
      + "    try:\n        if flag:\n            return None\n    finally:\n        pass\n" + kdf);
    const unsupported = flowRun();
    assert.equal(unsupported.status, 2, unsupported.stderr);
    const unsupportedReport = JSON.parse(unsupported.stdout);
    assert.equal(unsupportedReport.summary.incomplete, true);
    assert(unsupportedReport.syntaxAnalysis.files.some((file: { flow?: { skippedCalls: Record<string, number> } }) =>
      (file.flow?.skippedCalls["control-flow-unmodeled-exit"] ?? 0) > 0));

    writeFileSync(path.join(project, "app.ts"), "const value = 1;\n");
    writeFileSync(path.join(project, "app.py"), '"""MD5 documentation"""\n# MD5 note\nfrom hashlib import md5\n');
    const pythonSyntax = run(project, "--format", "json", "--python-syntax", process.env.QS_TEST_PYTHON, "--fail-on", "high");
    assert.equal(pythonSyntax.status, 0, pythonSyntax.stderr + pythonSyntax.stdout);
    const pythonSyntaxReport = JSON.parse(pythonSyntax.stdout);
    assert.equal(pythonSyntaxReport.summary.reviewRequired, 0);
    assert.equal(pythonSyntaxReport.python.runtime, null);
    assert(pythonSyntaxReport.syntaxAnalysis.files.some((file: { path: string; status: string }) => file.path === "app.py" && file.status === "parsed"));
    writeFileSync(path.join(project, "app.py"), 'from hashlib import md5\nmd5(data)\n');
    assert.equal(run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--fail-on", "high").status, 1);
    writeFileSync(path.join(project, "app.py"), 'import hashlib as h\nalgorithm = "m" + "d5"\nresult = h.new(algorithm)\n');
    const flowed = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(flowed.status, 1, flowed.stderr);
    const flowedReport = JSON.parse(flowed.stdout);
    const flowedLocation = flowedReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0];
    assert.equal(flowedLocation.path, "app.py");
    assert.equal(flowedLocation.line, 3);
    assert.equal(flowedLocation.dataFlow.resolvedCallee, "hashlib.new");
    writeFileSync(path.join(project, "app.py"), 'import hashlib as h\ndef digest(kind):\n return h.new(kind)\ndigest("m" + "d5")\n');
    const wrapped = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(wrapped.status, 1, wrapped.stderr);
    const wrappedReport = JSON.parse(wrapped.stdout);
    const wrappedLocation = wrappedReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0];
    assert.equal(wrappedLocation.line, 3);
    assert.deepEqual(wrappedLocation.dataFlow.callChains, [[{ line: 4, functionLine: 2, path: "app.py", functionPath: "app.py" }]]);
    writeFileSync(path.join(project, "helper.py"), 'def choose():\n return "m" + "d5"\n');
    writeFileSync(path.join(project, "app.py"), 'import hashlib as h\nfrom helper import choose\nh.new(choose())\n');
    const modules = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(modules.status, 1, modules.stderr);
    const moduleReport = JSON.parse(modules.stdout);
    const moduleLocation = moduleReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0];
    assert.equal(moduleLocation.path, "app.py");
    assert.equal(moduleLocation.line, 3);
    assert(moduleLocation.dataFlow.evidence.some((step: { path: string }) => step.path === "helper.py"));
    assert(moduleReport.syntaxAnalysis.pythonProject.imports.some((edge: { module: string }) => edge.module === "helper"));
    const excludedModule = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--exclude", "helper.py", "--format", "json");
    assert.equal(excludedModule.status, 0, excludedModule.stderr);
    assert(!JSON.parse(excludedModule.stdout).inventory.some((item: { locations: { dataFlow?: unknown }[] }) => item.locations.some(location => location.dataFlow)));
    writeFileSync(path.join(project, "app.py"), 'import importlib as il\nimport hashlib as h\nmodule=il.import_module("helper")\nh.new(module.choose())\n');
    const dynamic = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(dynamic.status, 1, dynamic.stderr);
    const dynamicReport = JSON.parse(dynamic.stdout);
    assert(dynamicReport.syntaxAnalysis.pythonProject.dynamicImports.some((item: { module: string; status: string }) => item.module === "helper" && item.status === "resolved"));
    assert(dynamicReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0].dataFlow.evidence.some((step: { kind: string }) => step.kind === "dynamic-import"));
    writeFileSync(path.join(project, "app.py"), 'from importlib import import_module\nimport_module(input())\n');
    const unresolvedDynamic = run(project, "--python-syntax", process.env.QS_TEST_PYTHON);
    assert.equal(unresolvedDynamic.status, 0, unresolvedDynamic.stderr);
    assert(unresolvedDynamic.stdout.includes("unknown-module-name"));
    writeFileSync(path.join(project, "app.py"), 'from importlib import import_module\n' + 'import_module(input())\n'.repeat(260));
    const dynamicLimit = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json");
    assert.equal(dynamicLimit.status, 2, dynamicLimit.stderr);
    assert.equal(JSON.parse(dynamicLimit.stdout).syntaxAnalysis.pythonProject.dynamicImports.length, 256);
    writeFileSync(path.join(project, "app.py"), 'import helper\nimport hashlib as h\nh.new(getattr(helper,"choose")())\n');
    const dispatch = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(dispatch.status, 1, dispatch.stderr);
    const dispatchReport = JSON.parse(dispatch.stdout);
    assert(dispatchReport.syntaxAnalysis.pythonProject.dynamicDispatch.some((item: { attribute: string; status: string }) => item.attribute === "choose" && item.status === "resolved"));
    assert(dispatchReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0].dataFlow.evidence.some((step: { kind: string }) => step.kind === "getattr-dispatch"));
    writeFileSync(path.join(project, "app.py"), 'getattr(obj,input())\n');
    const unknownDispatch = run(project, "--python-syntax", process.env.QS_TEST_PYTHON);
    assert.equal(unknownDispatch.status, 0, unknownDispatch.stderr);
    assert(unknownDispatch.stdout.includes("unknown-attribute-name"));
    writeFileSync(path.join(project, "app.py"), 'getattr(obj,input())\n'.repeat(260));
    const dispatchLimit = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json");
    assert.equal(dispatchLimit.status, 2, dispatchLimit.stderr);
    assert.equal(JSON.parse(dispatchLimit.stdout).syntaxAnalysis.pythonProject.dynamicDispatch.length, 256);
    writeFileSync(path.join(project, "helper.py"), 'import hashlib as h\nclass Hasher:\n def __init__(self,kind):\n  self.kind=kind\n def digest(self):\n  return h.new(self.kind)\n');
    writeFileSync(path.join(project, "app.py"), 'from helper import Hasher\nHasher("m"+"d5").digest()\n');
    const classes = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(classes.status, 1, classes.stderr);
    const classReport = JSON.parse(classes.stdout);
    const classLocation = classReport.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5").locations[0];
    assert.equal(classLocation.path, "helper.py");
    assert.equal(classLocation.line, 6);
    assert(classLocation.dataFlow.evidence.some((step: { kind: string }) => step.kind === "field-initialization"));
    assert(classReport.syntaxAnalysis.pythonProject.methodResolution.some((item: { className: string; attribute: string; status: string }) => item.className === "Hasher" && item.attribute === "digest" && item.status === "resolved"));
    writeFileSync(path.join(project, "app.py"), 'from helper import Hasher\nclass Child(Hasher):\n def __init__(self,kind):\n  super().__init__(kind)\nChild("m"+"d5").digest()\n');
    const inheritance = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json", "--fail-on", "high");
    assert.equal(inheritance.status, 1, inheritance.stderr);
    const inheritanceReport = JSON.parse(inheritance.stdout);
    assert(inheritanceReport.syntaxAnalysis.pythonProject.superResolution.some((item: { status: string; anchor: { name: string } }) => item.status === "resolved" && item.anchor.name === "Child"));
    assert.deepEqual(inheritanceReport.syntaxAnalysis.pythonProject.classDefinitions.find((item: { name: string }) => item.name === "Child").mro.map((item: { name: string }) => item.name), ["Child", "Hasher", "builtins.object"]);
    writeFileSync(path.join(project, "app.py"), 'super()\n'.repeat(260));
    const superLimit = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json");
    assert.equal(superLimit.status, 2, superLimit.stderr);
    assert.equal(JSON.parse(superLimit.stdout).syntaxAnalysis.pythonProject.superResolution.length, 256);
    rmSync(path.join(project, "helper.py"));
    writeFileSync(path.join(project, "app.py"), 'class Empty: pass\n' + 'Empty()\n'.repeat(260));
    const classLimit = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json");
    assert.equal(classLimit.status, 2, classLimit.stderr);
    assert.equal(JSON.parse(classLimit.stdout).summary.incomplete, true);
    writeFileSync(path.join(project, "app.py"), 'def choose(value):\n return value\n' + 'choose("md5")\n'.repeat(140));
    const bounded = run(project, "--python-syntax", process.env.QS_TEST_PYTHON, "--format", "json");
    assert.equal(bounded.status, 2, bounded.stderr);
    assert.equal(JSON.parse(bounded.stdout).summary.incomplete, true);
    assert.equal(run(project, "--python-syntax", "missing-qs-python").status, 2);
    writeFileSync(path.join(project, "app.py"), '# MD5\nvalue = (');
    assert.equal(run(project, "--python-syntax", process.env.QS_TEST_PYTHON).status, 2);
    rmSync(path.join(project, "app.ts"));
    writeFileSync(path.join(project, "app.py"), "import hashlib\nhashlib.md5(data)\n");
  }
  assert.equal(run(project, "--exclude", "app.py").status, 2);
  assert.equal(run(project, "--max-file-mb", "NaN").status, 2);
  assert.equal(run(path.join(fixture, "missing")).status, 2);
  const endingsRoot = path.join(fixture, "line-endings");
  mkdirSync(endingsRoot);
  for (const length of [1999, 2000, 2001]) {
    for (const ending of ["", "\n", "\r\n"]) {
      const content = ('const x = "😀"; ').padEnd(length - 4) + "MD5;";
      assert.equal(content.length, length); // UTF-16 code units, including both units of the emoji.
      writeFileSync(path.join(endingsRoot, "case.py"), content + ending);
      const scan = run(endingsRoot, "--format", "json");
      assert.equal(scan.status, length > 2000 ? 2 : 0, scan.stderr + scan.stdout);
      const parsed = JSON.parse(scan.stdout);
      assert.equal(parsed.summary.incomplete, length > 2000);
      assert.equal(parsed.coverage.longLines[0]?.count ?? 0, length > 2000 ? 1 : 0);
      const hits = parsed.inventory.find((item: { algorithm: string }) => item.algorithm === "MD5")?.locations ?? [];
      assert.equal(hits.length, length > 2000 ? 0 : 1);
      if (hits.length) assert.deepEqual([hits[0].line, hits[0].column], [1, length - 3]);
    }
  }
  const omittedRoot = path.join(fixture, "omitted-grammar");
  mkdirSync(omittedRoot);
  writeFileSync(path.join(omittedRoot, "case.js"), "const first = 1;\u2028const second = 2;");
  const mismatch = run(omittedRoot, "--format", "json");
  assert.equal(mismatch.status, 2, mismatch.stderr);
  assert.deepEqual(JSON.parse(mismatch.stdout).syntaxAnalysis.files,
    [{ path: "file-0001", status: "syntax-line-break-mismatch" }]);
  assert(!mismatch.stdout.includes("case.js"));
  writeFileSync(path.join(omittedRoot, "case.js"),
    '// https://omitted-canary.invalid/ ML-KEM-768 ' + 'x'.repeat(2001) + "\nconst value = 1;");
  const omittedProbe = run(omittedRoot, "--format", "json");
  assert.equal(omittedProbe.status, 2, omittedProbe.stderr);
  const omittedReport = JSON.parse(omittedProbe.stdout);
  assert.deepEqual(omittedReport.syntaxAnalysis.files, [{ path: "file-0001", status: "line-length-limit" }]);
  assert(!omittedProbe.stdout.includes("case.js"));
  assert.equal(omittedReport.coverage.longLines[0].count, 1);
  assert.equal(omittedReport.connectionMap.references.length, 0);
  assert.equal(omittedReport.pqcSignals.length, 0);
  assert(!omittedProbe.stdout.includes("omitted-canary.invalid"));

  writeFileSync(path.join(project, "long.js"), "a".repeat(2001));
  assert.equal(run(project).status, 2);
  writeFileSync(path.join(project, "binary.py"), Buffer.from([0, 1, 2]));
  const output = path.join(fixture, "inventory.json");
  const saved = run(project, "--format", "json", "--output", output);
  assert.equal(saved.status, 2, saved.stderr);
  assert.doesNotMatch(saved.stderr, /Private artifact write refused/);
  assert.equal(saved.stdout, "");
  const partial = JSON.parse(readFileSync(output, "utf8"));
  assert.equal(partial.summary.incomplete, true);
  assert.equal(partial.coverage.longLines[0].count, 1);
  assert(partial.coverage.skipped.some((item: { reason: string }) => item.reason === "Binary or UTF-16 input"));
  assert.equal(run(project, "--format", "json", "--output", output).status, 2);
  rmSync(path.join(project, "long.js"));
  rmSync(path.join(project, "binary.py"));
  writeFileSync(path.join(project, "app.py"), 'sha256(data)\nurl = "http://127.0.0.1:5000"\n');
  mkdirSync(path.join(project, ".pytest_cache"));
  writeFileSync(path.join(project, ".pytest_cache", "noise.py"), "MD4");
  const contextual = run(project, "--format", "json", "--fail-on", "high");
  assert.equal(contextual.status, 0, contextual.stderr);
  const contextualReport = JSON.parse(contextual.stdout);
  assert.equal(contextualReport.summary.reviewRequired, 0);
  assert.equal(contextualReport.summary.inventoryOnly, 2);
  const reviewPath = path.join(fixture, "reviews.json");
  writeFileSync(path.join(project, "app.py"), 'url = "http://public.example.com"\n');
  const seeded = run(project, "--format", "json", "--export-reviews", reviewPath);
  assert.equal(seeded.status, 0, seeded.stderr);
  const seededReport = JSON.parse(seeded.stdout);
  const location = seededReport.inventory[0].locations[0];
  assert.match(location.id, /^qs1-[a-f0-9]{64}$/);
  assert.equal(seededReport.provenance.gitBefore.status, "unknown");
  const store = JSON.parse(readFileSync(reviewPath, "utf8"));
  Object.assign(store.records[0], { decision: "dismissed", reviewer: "Fixture reviewer", reason: "Controlled fixture", reviewedAt: new Date().toISOString() });
  writeFileSync(reviewPath, JSON.stringify(store));
  const reviewed = run(project, "--format", "json", "--reviews", reviewPath, "--fail-on", "high");
  assert.equal(reviewed.status, 0, reviewed.stderr);
  assert.equal(JSON.parse(reviewed.stdout).summary.reviewRequired, 0);
  writeFileSync(path.join(project, "app.py"), '\nurl = "http://public.example.com"\n');
  const changed = run(project, "--format", "json", "--reviews", reviewPath, "--fail-on", "high");
  assert.equal(changed.status, 1, changed.stderr);
  const changedReport = JSON.parse(changed.stdout);
  assert.equal(changedReport.inventory[0].locations[0].id, location.id);
  assert.equal(changedReport.summary.staleReviews, 1);
  assert.equal(run(project, "--export-reviews", reviewPath).status, 2);
  store.records.push(store.records[0]);
  writeFileSync(reviewPath, JSON.stringify(store));
  assert.equal(run(project, "--reviews", reviewPath).status, 2);
  const snapshotPath = path.join(fixture, "python-snapshot.json");
  writeFileSync(snapshotPath, JSON.stringify({ schemaVersion: "1.0", collectedAt: new Date().toISOString(),
    environmentId: "local-fixture", origin: "local", imageDigest: null, pythonVersion: "3.12.0",
    opensslVersion: "OpenSSL fixture", packages: [{ name: "Flask", version: "3.1.0" }], errors: [] }));
  writeFileSync(path.join(project, "requirements.txt"), "flask>=3.0\n");
  const imported = run(project, "--format", "json", "--python-snapshot", snapshotPath);
  assert.equal(imported.status, 0, imported.stderr);
  const pythonReport = JSON.parse(imported.stdout).python;
  assert.equal(pythonReport.dependencies.declarations[0].constraint, ">=3.0");
  assert.equal(pythonReport.runtime.snapshot.packages[0].version, "3.1.0");
  assert.equal(pythonReport.deployedRuntimeStatus, "unknown");
  assert.equal(run(project, "--python", "missing-qs-python", "--environment-id", "missing").status, 2);
  writeFileSync(snapshotPath, "{}");
  assert.equal(run(project, "--python-snapshot", snapshotPath).status, 2);
  assert.equal(run(project, "--tls", "http://localhost").status, 2);
  const unavailableTLS = run(project, "--format", "json", "--tls", "https://localhost:1", "--openssl", "missing-qs-openssl");
  assert.equal(unavailableTLS.status, 2);
  const tlsReport = JSON.parse(unavailableTLS.stdout);
  assert.equal(tlsReport.tlsProbes[0].baseline.outcome, "client-unavailable");
  assert.equal(tlsReport.tlsProbes[0].hybrid.verifiedHybridKeyExchange, false);
  assert.equal(tlsReport.connectionMap.publicEndpoints.length, 1);
  writeFileSync(path.join(project, "app.py"), 'sha256(data)\n');
  writeFileSync(path.join(project, "app.ts"), '// MD5 example\nimport "crypto/md5";\n');
  const annotated = run(project, "--format", "json", "--fail-on", "high");
  assert.equal(annotated.status, 0, annotated.stderr + annotated.stdout);
  const annotatedReport = JSON.parse(annotated.stdout);
  assert(annotatedReport.syntaxAnalysis.files.some((item: { path: string; status: string }) => item.path === "app.ts" && item.status === "parsed"));
  const annotationLocations = annotatedReport.inventory.flatMap((item: { locations: { path: string; assessment: string }[] }) => item.locations)
    .filter((item: { path: string }) => item.path === "app.ts");
  assert(annotationLocations.length > 0);
  assert(annotationLocations.every((item: { assessment: string }) => item.assessment === "inventory-only"));
  writeFileSync(path.join(project, "app.ts"), 'import { createHash } from "node:crypto";\ncreateHash("md5");\n');
  assert.equal(run(project, "--fail-on", "high").status, 1);
  console.log("CLI integration checks passed");
} finally {
  rmSync(fixture, { recursive: true, force: true });
}
