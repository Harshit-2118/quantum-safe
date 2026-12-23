import assert from "node:assert/strict";
import { annotatePython, annotatePythonProject } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";

// Each fixture is parsed as inert source; no provider import or crypto execution.
const executable = process.env.QS_TEST_PYTHON || "python";
const file = "reachability.py";
const prefix = "from hashlib import pbkdf2_hmac as derive";
const operation = 'derive("sha256", secret, salt, 500000)';
const cases: { name: string; code: string[]; sites: number[]; coverage?: "binding-join" | "unresolved-binding" | "unmodeled-exit" | "loop-state" | "iterator-target" }[] = [
  { name: "plain fall-through", code: [prefix, "def run():", "    pass", `    return ${operation}`], sites: [4] },
  { name: "one branch returns", code: [prefix, "def run(flag):", "    if flag:", "        return None", `    return ${operation}`], sites: [5] },
  { name: "both branches return", code: [prefix, "def run(flag):", "    if flag:", "        return None", "    else:", "        return None", `    return ${operation}`], sites: [] },
  { name: "conditional break", code: [prefix, "def run(items):", "    for item in items:", "        if item:", "            break", `    return ${operation}`], sites: [6] },
  { name: "conditional continue and fall-through within loop", code: [prefix, "def run(items):", "    for item in items:", "        if item:", "            continue", `        ${operation}`, `    return ${operation}`], sites: [6, 7] },
  { name: "unconditional continue ends only the loop body", code: [prefix, "def run(items):", "    for item in items:", "        continue", `        ${operation}`, `    return ${operation}`], sites: [6] },
  { name: "empty literal loop executes else but not body", code: [prefix, "def run():", "    for item in ():", `        ${operation}`, "    else:", `        ${operation}`, `    return ${operation}`], sites: [6, 7] },
  { name: "nested declaration return doesn't end outer path", code: [prefix, "def run(items):", "    for item in items:", "        def inner():", "            return None", `    return ${operation}`], sites: [6] },
  { name: "for body may return but iterator may be empty", code: [prefix, "def run(items):", "    for item in items:", "        return None", `    return ${operation}`], sites: [5] },
  { name: "loop else always exits normally exhausted paths; no break", code: [prefix, "def run(items):", "    for item in items:", "        continue", "    else:", "        return None", `    return ${operation}`], sites: [] },
  { name: "nested break does not bypass outer else", code: [prefix, "def run(items):", "    for item in items:", "        for child in items:", "            break", "    else:", "        return None", `    return ${operation}`], sites: [] },
  { name: "break bypasses returning else", code: [prefix, "def run(items):", "    for item in items:", "        break", "    else:", "        return None", `    return ${operation}`], sites: [7] },
  { name: "statically false while executes else", code: [prefix, "def run():", "    while False:", `        ${operation}`, "    else:", `        ${operation}`, `    return ${operation}`], sites: [6, 7] },
  { name: "while True with only continue cannot fall through", code: [prefix, "def run():", "    while True:", "        continue", `    return ${operation}`], sites: [] },
  { name: "shadowed provider", code: [prefix, "def run(derive, flag):", "    if flag:", "        return None", `    return ${operation}`], sites: [] },
  { name: "terminating branch binding cannot taint surviving binding", code: [prefix, "def run(flag):", "    fn = derive", "    if flag:", "        fn = unrelated", "        return None", '    return fn("sha256", secret, salt, 500000)'], sites: [7] },
  { name: "continuing disagreement remains unresolved and scoped", code: [prefix, "def run(flag):", "    fn = derive", "    if flag:", "        fn = unrelated", '    return fn("sha256", secret, salt, 500000)'], sites: [], coverage: "binding-join" },
  { name: "loop target shadows global provider", code: [prefix, "for derive in items:", `    ${operation}`, operation], sites: [], coverage: "binding-join" },
  { name: "code after definite raise is not reachable", code: [prefix, "def run():", "    raise RuntimeError()", `    return ${operation}`], sites: [] },
  { name: "partial return cannot supply a callable function summary", code: [prefix, "def choose(flag):", "    if flag:", "        return derive", "fn = choose(flag)", 'fn("sha256", secret, salt, 500000)'], sites: [], coverage: "binding-join" },
  { name: "unsupported cleanup transfer has scoped coverage", code: [prefix, "def run(flag):", "    try:", "        if flag:", "            return None", "    finally:", "        pass", `    return ${operation}`], sites: [], coverage: "unmodeled-exit" },
  { name: "benign class reassignment stays informational", code: ["class C:", "    pass", "if flag:", "    C = object"], sites: [], coverage: "unresolved-binding" },
  { name: "benign helper reassignment stays informational", code: ["def helper():", "    return 'text'", "if flag:", "    helper = no_op"], sites: [], coverage: "unresolved-binding" },
  { name: "singleton break carries body alias", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        fn = derive", "        break", '    return fn("sha256", p, s, 200000)'], sites: [6] },
  { name: "singleton exhaustion carries body alias", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        fn = derive", '    return fn("sha256", p, s, 200000)'], sites: [5] },
  { name: "mandatory while break carries body alias", code: [prefix, "def demo(p, s):", "    while True:", "        fn = derive", "        break", '    return fn("sha256", p, s, 200000)'], sites: [6] },
  { name: "singleton continue carries alias without executing dead suffix", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        fn = derive", "        continue", "        fn = unrelated", '    return fn("sha256", p, s, 200000)'], sites: [7] },
  { name: "loop else sees exhaustion alias", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        fn = derive", "    else:", '        fn("sha256", p, s, 200000)', '    return fn("sha256", p, s, 200000)'], sites: [6, 7] },
  { name: "zero iterations do not invent an alias", code: [prefix, "def demo(p, s):", "    for x in []:", "        fn = derive", '    return fn("sha256", p, s, 200000)'], sites: [] },
  { name: "possible empty iterator conflicts with established alias", code: [prefix, "def demo(items, p, s):", "    for x in items:", "        fn = derive", '    return fn("sha256", p, s, 200000)'], sites: [], coverage: "binding-join" },
  { name: "repeatable literal loop establishes common outgoing alias", code: [prefix, "def demo(p, s):", "    for x in [1, 2]:", "        fn = derive", '    return fn("sha256", p, s, 200000)'], sites: [5] },
  { name: "conflicting mandatory break states stay unresolved", code: [prefix, "def demo(flag, p, s):", "    while True:", "        if flag:", "            fn = derive", "            break", "        fn = unrelated", "        break", '    return fn("sha256", p, s, 200000)'], sites: [], coverage: "binding-join" },
  { name: "agreeing mandatory break states retain alias", code: [prefix, "def demo(flag, p, s):", "    while True:", "        if flag:", "            fn = derive", "            break", "        fn = derive", "        break", '    return fn("sha256", p, s, 200000)'], sites: [9] },
  { name: "nested break binds alias only at its own exit", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        while True:", "            fn = derive", "            break", "        break", '    return fn("sha256", p, s, 200000)'], sites: [8] },
  { name: "break cannot collect an alias from a bypassed loop else", code: [prefix, "def demo(p, s):", "    for x in [1]:", "        break", "    else:", "        fn = derive", '    return fn("sha256", p, s, 200000)'], sites: [] },
  { name: "repeatable while loses a known loop-carried provider", code: [prefix, "def demo(p, s):", "    fn = derive", "    while True:", '        fn("sha256", p, s, 200000)', "        fn = unrelated", "        continue"], sites: [], coverage: "loop-state" },
  { name: "identical explicit returns keep a callable function summary", code: [prefix, "def choose(flag):", "    if flag:", "        return derive", "    return derive", "fn = choose(flag)", 'fn("sha256", secret, salt, 500000)'], sites: [7] },
  { name: "duplicate provider list binds one site", code: [prefix, "def f(p, s):", "    for fn in [derive, derive]:", '        fn("sha256", p, s, 200000)'], sites: [4] },
  { name: "homogeneous tuple with provider element alias", code: [prefix, "def f(p, s):", "    alias = derive", "    for fn in (alias, derive):", '        fn("sha256", p, s, 200000)'], sites: [5] },
  { name: "named immutable tuple captures bindings at construction", code: [prefix, "def f(p, s):", "    alias = derive", "    targets = (alias, derive)", "    use = targets", "    alias = unrelated", "    for fn in use:", '        fn("sha256", p, s, 200000)'], sites: [8] },
  { name: "named mutable list with mutation is not reused as definite provider", code: [prefix, "def f(p, s):", "    targets = [derive, derive]", "    alias = targets", "    alias[0] = unrelated", "    for fn in targets:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "provider first and unknown second", code: [prefix, "def f(p, s):", "    for fn in [derive, other]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "unknown first and provider second", code: [prefix, "def f(p, s):", "    for fn in [other, derive]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "conflicting modeled providers cannot collapse", code: [prefix, "from hashlib import scrypt as another", "def f(p, s):", "    for fn in [derive, another]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "unknown-only loop remains complete", code: [prefix, "def f(p, s):", "    for fn in [other, fallback]:", '        fn("sha256", p, s, 200000)'], sites: [] },
  { name: "provider element captured before later named assignment", code: [prefix, "def f(p, s):", "    alias = derive", "    for fn in [alias, (alias := other)]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "shadowed provider spelling is not evidence", code: [prefix, "def f(derive, p, s):", "    for fn in [derive, derive]:", '        fn("sha256", p, s, 200000)'], sites: [] },
  { name: "empty literal never changes previous target binding", code: [prefix, "def f(p, s):", "    fn = derive", "    for fn in []:", "        fn = other", '    fn("sha256", p, s, 200000)'], sites: [6] },
  { name: "provider expansion stays unresolved with coverage reason", code: [prefix, "def f(p, s):", "    for fn in [*(derive, derive)]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "provider comprehension remains unsupported", code: [prefix, "def f(p, s):", "    for fn in [derive for item in items]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "comprehension forwarding modeled element stays incomplete", code: [prefix, "def f(p, s):", "    for fn in [alias for alias in [derive, derive]]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "provider added by named list append remains scope evidence only", code: [prefix, "def f(p, s):", "    targets = []", "    targets.append(derive)", "    for fn in targets:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "provider assigned to named list slot stays scope evidence only", code: [prefix, "def f(p, s):", "    targets = [unknown]", "    targets[0] = derive", "    for fn in targets:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "comprehension target shadows outer provider", code: [prefix, "def f(p, s):", "    for fn in [derive for derive in items]:", '        fn("sha256", p, s, 200000)'], sites: [] },
  { name: "destructuring preserves provider-loss coverage", code: [prefix, "def f(p, s):", "    for fn, marker in [(derive, 1), (derive, 2)]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "nested provider loop has one static site", code: [prefix, "def f(p, s):", "    for other in [1, 2]:", "        for fn in [derive, derive]:", '            fn("sha256", p, s, 200000)'], sites: [5] },
  { name: "provider continue exhausts into else through stored binding", code: [prefix, "def f(p, s):", "    for fn in [derive, derive]:", "        continue", "        fn = other", "    else:", '        fn("sha256", p, s, 200000)'], sites: [7] },
  { name: "bound target break bypasses else and survives after loop", code: [prefix, "def f(p, s):", "    for fn in [derive, derive]:", "        break", "    else:", "        fn = other", '    fn("sha256", p, s, 200000)'], sites: [7] },
  { name: "provider loop return visits only reachable call", code: [prefix, "def f(p, s):", "    for fn in [derive, derive]:", '        return fn("sha256", p, s, 200000)', '    fn("sha256", p, s, 200000)'], sites: [4] },
  { name: "provider loop raise has no dead-suffix call", code: [prefix, "def f(p, s):", "    for fn in [derive, derive]:", "        raise ValueError()", '        fn("sha256", p, s, 200000)', '    fn("sha256", p, s, 200000)'], sites: [] },
  { name: "provider past bounded shape remains coverage loss", code: [prefix, "def f(p, s):", "    for fn in [" + Array(33).fill("other").join(", ") + ", derive]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "ordinary list past bounded shape is not a provider gap", code: [prefix, "def f(p, s):", "    for fn in [" + Array(40).fill("other").join(", ") + "]:", '        fn("sha256", p, s, 200000)'], sites: [] },
  { name: "augmented list mutation reaches aliases as scope evidence only", code: [prefix, "def f(p, s):", "    opts = []", "    alias = opts", "    opts += [derive]", "    for fn in alias:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "unpacked provider sequence makes modeled loss explicit", code: [prefix, "def f(p, s):", "    opts, = ((derive, derive),)", "    for fn in opts:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "iterator-target" },
  { name: "starred loop target never reuses pre-loop provider", code: [prefix, "def f(p, s):", "    fn = derive", "    for (*fn,) in [(other,)]:", '        fn("sha256", p, s, 200000)'], sites: [], coverage: "binding-join" },
  { name: "starred assignment never reuses pre-assignment provider", code: [prefix, "def f(p, s):", "    fn = derive", "    *fn, = (other,)", '    fn("sha256", p, s, 200000)'], sites: [] },
  { name: "false primitive while has no reachable provider body", code: [prefix, "def f(p, s):", "    while 0:", '        derive("sha256", p, s, 200000)'], sites: [] },
  { name: "false constant break cannot make looping suffix reachable", code: [prefix, "def f(p, s):", "    while True:", "        if False:", "            break", "        continue", '    derive("sha256", p, s, 200000)'], sites: [] },
];

function validate(label: string, expectations: typeof cases[number], analyzed: Awaited<ReturnType<typeof annotatePython>>) {
  assert.equal(analyzed.status, "parsed", label);
  const sites = analyzed.findings.filter(finding => finding.rule.name === "PBKDF2 API" &&
    finding.dataFlow?.resolvedCallee === "hashlib.pbkdf2_hmac" &&
    finding.dataFlow.operation === "key-derivation");
  assert.deepEqual(sites.map(finding => finding.line), expectations.sites, label);
  if (expectations.sites.length && expectations.code[1]?.startsWith("def ") &&
      !expectations.code.some(line => line.startsWith("fn ="))) {
    assert(sites.every(finding => finding.dataFlow?.conditional), label + ": function/branch evidence stays conditional");
  }
  const coverageReasons = Object.keys(analyzed.flowSummary?.skippedCalls ?? {}).filter(reason => reason.startsWith("control-flow-"));
  assert.deepEqual(coverageReasons, expectations.coverage ? ["control-flow-" + expectations.coverage] : [], label + ": expected scoped coverage");
  assert.equal(analyzed.flowSummary?.limitReached, false, label + ": unexhausted analysis budget");
}

async function main() {
  let failures = 0;
  for (const test of cases) {
    const source = test.code.join("\n") + "\n";
    const findings = scanText(source, file);
    for (const mode of ["file", "project"] as const) {
      const label = mode + " " + test.name;
      try {
        const result = mode === "file" ? await annotatePython(source, executable, findings, file) :
          (await annotatePythonProject([{ path: file, source, findings }], executable)).files[0];
        validate(label, test, result);
        console.log("PASS", label);
      } catch (error) {
        failures++;
        console.error("FAIL", label, error instanceof Error ? error.message : String(error));
      }
    }
  }
  const crossModule = [
    { name: "cross-module provider alias retained across terminating branch",
      code: ["from config import derive", "def run(flag):", "    fn = derive", "    if flag:", "        fn = no_op", "        return None",
        '    return fn("sha256", secret, salt, 500000)'], sites: [7] },
    { name: "cross-module provider alias lost on two continuing paths",
      code: ["from config import derive", "def run(flag):", "    fn = derive", "    if flag:", "        fn = no_op",
        '    return fn("sha256", secret, salt, 500000)'], sites: [], coverage: "binding-join" as const },
  ];
  for (const test of crossModule) {
    const config = prefix + "\n";
    const source = test.code.join("\n") + "\n";
    const result = await annotatePythonProject([
      { path: "config.py", source: config, findings: scanText(config, "config.py") },
      { path: file, source, findings: scanText(source, file) },
    ], executable);
    try {
      const analyzed = result.files.find(item => item.path === file);
      assert(analyzed, test.name);
      validate(test.name, test, analyzed);
      console.log("PASS", test.name);
    } catch (error) {
      failures++;
      console.error("FAIL", test.name, error instanceof Error ? error.message : String(error));
    }
  }
  const methodSource = [
    "from nacl.signing import SigningKey", "def f(message):", "    key = SigningKey.generate()",
    "    for sign in [key.sign, key.sign]:", "        sign(message)",
  ].join("\n") + "\n";
  for (const mode of ["file", "project"] as const) {
    const label = mode + " homogeneous method maintains one conditional provider site";
    try {
      const findings = scanText(methodSource, file);
      const analyzed = mode === "file" ? await annotatePython(methodSource, executable, findings, file) :
        (await annotatePythonProject([{ path: file, source: methodSource, findings }], executable)).files[0];
      assert.equal(analyzed.status, "parsed");
      const signing = analyzed.findings.filter(item => item.dataFlow?.operation === "signing");
      assert.deepEqual(signing.map(item => [item.line, item.dataFlow?.resolvedCallee, item.dataFlow?.conditional]),
        [[5, "nacl.signing.SigningKey.sign", true]]);
      assert(signing[0].dataFlow?.evidence.some(item => item.kind === "bounded-iterator-target"));
      assert.equal(analyzed.flowSummary?.skippedCalls["control-flow-iterator-target"], undefined);
      console.log("PASS", label);
    } catch (error) {
      failures++;
      console.error("FAIL", label, error instanceof Error ? error.message : String(error));
    }
  }
  console.log(`Python reachability checks: ${cases.length * 2 + crossModule.length + 2 - failures} passed, ${failures} failed`);

  if (failures) process.exitCode = 1;
}
void main().catch(error => { console.error(error); process.exitCode = 1; });
