import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { DETECTION_RULES, type Finding } from "./crypto-rules";
import {analyzeKdf,type KdfInput} from "./kdf-parameters";
import { isInventoryRule, API_REVIEW_REASON } from "./crypto-api";

import {analyzePassword, type PasswordParameters} from "./password-parameters";
export const PYTHON_CONTEXT_VERSION = "python-crypto-providers-26";
export type PythonDynamicImport = { path: string; line: number; column: number; importer: string;
  module: string; status: "resolved" | "unresolved"; reason: string };
export type PythonDynamicDispatch = { path: string; line: number; column: number; dispatcher: string;
  target: string; attribute: string; status: "resolved" | "unresolved"; reason: string; resolvedKind: string; hasDefault: boolean };
export type PythonClassReference = { path: string; line: number; name: string; builtin: boolean };
export type PythonClassDefinition = { path: string; line: number; name: string; supported: boolean; reason: string;
  bases: PythonClassReference[]; mro: PythonClassReference[] };
export type PythonMethodResolution = { path: string; line: number; column: number; classPath: string; classLine: number;
  className: string; attribute: string; receiverKind: string; status: "resolved" | "unresolved"; reason: string;
  definingClass: PythonClassReference };
export type PythonSuperResolution = { path: string; line: number; column: number; status: "resolved" | "unresolved";
  reason: string; anchor: PythonClassReference | null; receiver: PythonClassReference | null; receiverKind: string };
export type PythonFlowSummary = { resolvedCalls: number; unresolvedCalls: number;
  interproceduralCalls: number; skippedCalls: Record<string, number>; limitReached: boolean;
  dynamicImports: PythonDynamicImport[]; dynamicDispatch: PythonDynamicDispatch[];
  classDefinitions: PythonClassDefinition[]; methodResolution: PythonMethodResolution[]; superResolution: PythonSuperResolution[] };
type ResolvedCall = { nacl?:NonNullable<Finding["dataFlow"]>["nacl"]; passwordParameters?:PasswordParameters; jwt?:NonNullable<Finding["dataFlow"]>["jwt"]; kdfParameters?:KdfInput; path?: string; algorithm: string; resolvedCallee: string; matchedText: string;
  operation?:NonNullable<Finding["dataFlow"]>["operation"];algorithmStatus?:"known-family"|"unresolved-key-type";
  keySizeStatus?:"unverified"|"literal-configuration";keySizeBits?:number;
  start: { line: number; column: number }; end: { line: number; column: number };
  evidence: { path?: string; line: number; kind: string }[]; conditional: boolean;
  callChains: { path?: string; functionPath?: string; line: number; functionLine: number }[][] };
type FlowResult = Omit<PythonFlowSummary, "resolvedCalls"> & { calls: ResolvedCall[] };
export type PythonProjectSummary = PythonFlowSummary & { status: string; modules: number; projectHash: string;
  imports: { path: string; module: string }[]; issues: { path: string; reason: string; module: string }[] };
const ANALYZER = [
  "import ast, io, json, sys, tokenize",
  "request = json.load(sys.stdin)",
  "text = request['source']",
  "result = dict(status='parse-error', parserVersion=sys.version.split()[0], kinds=[])",
  "try:",
  " tree = ast.parse(text)",
  " lines = text.split('\\n')",
  " offsets = [0]",
  " for line in lines: offsets.append(offsets[-1] + len(line) + 1)",
  " def point(line, column): return offsets[line-1] + column",
  " def node_span(node):",
  "  start = len(lines[node.lineno-1].encode('utf-8')[:node.col_offset].decode('utf-8'))",
  "  end = len(lines[node.end_lineno-1].encode('utf-8')[:node.end_col_offset].decode('utf-8'))",
  "  return (point(node.lineno, start), point(node.end_lineno, end))",
  " spans = dict(comment=[], docstring=[], imported=[], aliased=[], call=[], argument=[], reference=[], string=[])",
  " for token in tokenize.generate_tokens(io.StringIO(text).readline):",
  "  if token.type in (tokenize.COMMENT, tokenize.STRING):",
  "   kind = 'comment' if token.type == tokenize.COMMENT else 'string'",
  "   spans[kind].append((point(*token.start), point(*token.end)))",
  " parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}",
  " for node in ast.walk(tree):",
  "  if isinstance(node, (ast.Import, ast.ImportFrom)):",
  "   key = 'aliased' if any(alias.asname for alias in node.names) else 'imported'",
  "   spans[key].append(node_span(node))",
  "  if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:",
  "   first = node.body[0]",
  "   if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):",
  "    spans['docstring'].append(node_span(first.value))",
  "  if isinstance(node, ast.Call):",
  "   spans['call'].append(node_span(node.func))",
  "   for arg in list(node.args) + [kw.value for kw in node.keywords]:",
  "    if isinstance(arg, ast.Constant) and isinstance(arg.value, str): spans['argument'].append(node_span(arg))",
  "  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'isinstance' and len(node.args) == 2:",
  "   spans['reference'].append(node_span(node.args[1]))",
  "  if isinstance(node, ast.Constant) and isinstance(node.value, str):",
  "   parent = parents.get(node)",
  "   if node.value == 'DSA' and isinstance(parent, ast.Tuple) and isinstance(parents.get(parent), ast.Return): spans['reference'].append(node_span(node))",
  "   if node.value in ('ssh-rsa', 'ssh-rsa-cert-v01@openssh.com'):",
  "    if isinstance(parent, ast.keyword) and parent.arg == 'cert_type': spans['reference'].append(node_span(node))",
  "    if isinstance(parent, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'name' for t in parent.targets): spans['reference'].append(node_span(node))",
  "    if isinstance(parent, ast.List) and isinstance(parents.get(parent), (ast.Return, ast.BinOp)): spans['reference'].append(node_span(node))",
  "   if node.value.endswith(('.txt', '.der', '.pem')): spans['reference'].append(node_span(node))",
  "  if isinstance(node, ast.keyword) and node.arg == 'skip_message' and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):",
  "   spans['reference'].append(node_span(node.value))",
  " for item in request['positions']:",
  "  line = lines[item['line']-1]",
  "  column = len(line.encode('utf-16-le')[:(item['column']-1)*2].decode('utf-16-le'))",
  "  position = point(item['line'], column)",
  "  kind = 'code'",
  "  for key, label in [('comment','comment'),('docstring','docstring'),('aliased','import-alias'),('imported','import'),('reference','reference'),('call','call'),('argument','call-argument'),('string','string')]:",
  "   if any(start <= position < end for start,end in spans[key]):",
  "    kind = label",
  "    break",
  "  result['kinds'].append(kind)",
  " result['flow'] = request.get('flow') or analyze_flow(tree, text, request.get('filename', ''))",
  " result['status'] = 'parsed'",
  "except Exception: pass",
  "print(json.dumps(result))",
].join("\n");

// Only the scanner-owned program is compiled. Scanned code stays in request data.
const BOOTSTRAP = 'import io,json,sys\npayload=json.load(sys.stdin)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\nexec(compile(payload["program"], "<quantum-safe-worker>", "exec"))';
async function runWorker<T>(executable: string, program: string, request: unknown, timeout: number, maxBuffer: number): Promise<T> {
  const command = /[\\/]/.test(executable) ? path.resolve(executable) : executable;
  return new Promise<T>((resolve, reject) => {
    const child = execFile(command, ["-I", "-S", "-c", BOOTSTRAP], {
      cwd: tmpdir(), windowsHide: true, timeout, maxBuffer,
    }, (error, stdout) => {
      if (error) { reject(error); return; }
      try { resolve(JSON.parse(stdout)); } catch (error) { reject(error); }
    });
    child.stdin?.on("error", () => {});
    child.stdin?.end(JSON.stringify({ program, request }));
  });
}

export async function annotatePython(source: string, executable: string, findings: Finding[], fileName = findings[0]?.file ?? "Python Source",
  project?: { flow: FlowResult; hash: string }) {
  if (Buffer.byteLength(source, "utf8") > 1024 * 1024) return { status: "size-limit", findings };
  let program: string;
  try { program = await readFile(path.join(__dirname, "python-flow.py"), "utf8"); }
  catch { return { status: "parser-unavailable", findings }; }
  type Result = { status: string; parserVersion?: string; kinds?: string[]; flow?: FlowResult };
  const result = await runWorker<Result>(executable, program + "\n" + ANALYZER,
    { source, filename: fileName, flow: project?.flow, positions: findings.map(item => ({ line: item.line, column: item.column ?? 1 })) },
    5000, 4 * 1024 * 1024).catch((): Result => ({ status: "parser-unavailable" }));
  if (result.status !== "parsed" || result.kinds?.length !== findings.length || typeof result.parserVersion !== "string") {
    return { status: result.status === "parser-unavailable" ? "parser-unavailable" : "parse-error", findings };
  }
  const allowedKinds = new Set(["comment", "docstring", "import", "import-alias", "call", "call-argument", "string", "code", "reference"]);
  if (!result.kinds.every(kind => allowedKinds.has(kind))) return { status: "parse-error", findings };
  const annotated: Finding[] = findings.map((finding, index) => {
    const kind = result.kinds![index];
    const sourceContext = { kind, analyzerVersion: PYTHON_CONTEXT_VERSION, parserVersion: result.parserVersion! };
    if (["comment", "docstring", "import", "reference"].includes(kind)) {
      return { ...finding, sourceContext, assessment: "inventory-only" as const,
        assessmentReason: "This occurrence is in a parsed Python " + kind + ". Review cryptographic operations at their active call sites." };
    }
    return { ...finding, sourceContext };
  });
  if (!result.flow || !Array.isArray(result.flow.calls)) return { status: "parse-error", findings };
  for (const call of result.flow.calls) {
    const rule = DETECTION_RULES.find(item => item.name === call.algorithm);
    if (!rule || typeof call.matchedText !== "string") continue;
    const declaredBody = call.evidence.some(step => step.kind === "declared-body-only");
    const dataFlow = {
      ...(call.nacl ? {nacl:call.nacl} : {}),
      ...(call.passwordParameters && call.operation ? {password:analyzePassword(call.passwordParameters, call.operation, call.resolvedCallee)} : {}),
      ...(call.jwt ? {jwt:call.jwt} : {}), ...(call.operation==="key-derivation"?{kdf:analyzeKdf(call.algorithm,call.kdfParameters||{})}:{}),resolvedCallee: call.resolvedCallee, algorithm: call.algorithm, evidence: call.evidence,
      ...(call.operation?{operation:call.operation,algorithmStatus:call.algorithmStatus,keySizeStatus:call.keySizeStatus,
        ...(call.keySizeBits!==undefined?{keySizeBits:call.keySizeBits}:{})}:{}),
      conditional: call.conditional, callChains: call.callChains, projectHash: project?.hash, method: declaredBody ? "python-declared-body-inventory" : "bounded-python-static-flow" };
    const inCall = (finding: Finding) => {
      const column = finding.column ?? 1;
      return (finding.line > call.start.line || (finding.line === call.start.line && column >= call.start.column)) &&
        (finding.line < call.end.line || (finding.line === call.end.line && column < call.end.column));
    };
    // A nested gensalt and its enclosing hashpw share a rule but have distinct sites.
    const existing = annotated.find(item => !item.dataFlow && item.rule.name === rule.name && inCall(item)&&!["comment","docstring","import"].includes(item.sourceContext?.kind||""));
    if (existing) { existing.dataFlow = dataFlow;
      if(call.operation){existing.assessment=isInventoryRule(rule.name)?"inventory-only":"needs-review";existing.assessmentReason=API_REVIEW_REASON;}
      continue; }
    annotated.push({ id: "flow-" + call.start.line + "-" + call.start.column + "-" + rule.name, file: fileName, line: call.start.line, column: call.start.column,
      matchedText: call.matchedText, rule, explanation: "Static import and value tracking resolves this call to " + call.resolvedCallee + ". Review its actual use.",
      assessment: isInventoryRule(rule.name) ? "inventory-only" : "needs-review",
      assessmentReason: call.operation?API_REVIEW_REASON:"Bounded static evidence identifies " + call.algorithm + " at this call. Runtime execution and provider identity require verification.",
      sourceContext: { kind: "resolved-call", analyzerVersion: PYTHON_CONTEXT_VERSION, parserVersion: result.parserVersion }, dataFlow });
  }
  for (const finding of annotated) if (finding.dataFlow?.method === "python-declared-body-inventory") {
    finding.assessment = "inventory-only";
    finding.assessmentReason = "Lexical inventory of a declared method body in an unsupported class. Decorators may replace or alter execution; runtime dispatch, parameter validity and protection are unverified.";
  }
  annotated.sort((left, right) => left.line - right.line || (left.column ?? 1) - (right.column ?? 1) || left.rule.name.localeCompare(right.rule.name));
  return { status: "parsed", findings: annotated,
    flowSummary: { resolvedCalls: result.flow.calls.length, unresolvedCalls: result.flow.unresolvedCalls,
      interproceduralCalls: result.flow.interproceduralCalls, skippedCalls: result.flow.skippedCalls,
      limitReached: result.flow.limitReached, dynamicImports: result.flow.dynamicImports, dynamicDispatch: result.flow.dynamicDispatch,
      classDefinitions: result.flow.classDefinitions, methodResolution: result.flow.methodResolution,
      superResolution: result.flow.superResolution } };
}

export async function annotatePythonProject(files: { path: string; source: string; findings: Finding[] }[], executable: string, sizeLimitReached = false) {
  const sources = Object.fromEntries([...files].sort((a, b) => a.path.localeCompare(b.path, "en")).map(file => [file.path, file.source]));
  const projectHash = createHash("sha256").update(JSON.stringify(Object.entries(sources).map(([name, source]) =>
    [name, source.replace(/\r\n/g, "\n")]))).digest("hex");
  const summary: PythonProjectSummary = { status: "parsed", projectHash, modules: 0,
    resolvedCalls: 0, unresolvedCalls: 0, interproceduralCalls: 0, skippedCalls: {}, limitReached: false,
    dynamicImports: [], dynamicDispatch: [], classDefinitions: [], methodResolution: [], superResolution: [], imports: [], issues: [] };
  let flows: Record<string, FlowResult> | undefined;
  const invalidPath = files.some(file => file.path.includes("\\") || file.path.startsWith("/") ||
    file.path.split("/").some(part => !part || part === "." || part === ".." || part.includes(":")) || !file.path.endsWith(".py"));
  if (invalidPath || Object.keys(sources).length !== files.length) summary.status = "invalid-module-path";
  else if (sizeLimitReached || files.length > 128 || files.some(file => Buffer.byteLength(file.source) > 1024 * 1024) ||
    Buffer.byteLength(JSON.stringify(sources)) > 4 * 1024 * 1024) summary.status = "project-size-limit";
  else if (files.length) {
    try {
      const program = await readFile(path.join(__dirname, "python-flow.py"), "utf8");
      const result = await runWorker<FlowResult & { modules: number; files: Record<string, FlowResult>;
        imports: PythonProjectSummary["imports"]; issues: PythonProjectSummary["issues"] }>(executable, program +
        '\nimport json, sys\nprint(json.dumps(ProjectFlow(json.load(sys.stdin)).analyze()))', sources, 10000, 8 * 1024 * 1024);
      if (!result.files || !Array.isArray(result.calls)) throw new Error("Invalid project flow result");
      flows = result.files;
      Object.assign(summary, { modules: result.modules, resolvedCalls: result.calls.length, unresolvedCalls: result.unresolvedCalls,
        interproceduralCalls: result.interproceduralCalls, skippedCalls: result.skippedCalls, limitReached: result.limitReached,
        dynamicImports: result.dynamicImports, dynamicDispatch: result.dynamicDispatch, classDefinitions: result.classDefinitions,
        methodResolution: result.methodResolution, superResolution: result.superResolution, imports: result.imports, issues: result.issues });
    } catch { summary.status = "project-parser-unavailable"; }
  }
  const results: { path: string; source: string; status: string; findings: Finding[]; flowSummary?: PythonFlowSummary }[] = [];
  for (const file of files) {
    const result = await annotatePython(file.source, executable, file.findings, file.path,
      flows?.[file.path] ? { flow: flows[file.path], hash: projectHash } : undefined);
    results.push({ path: file.path, source: file.source, ...result });
  }
  return { summary, files: results };
}
