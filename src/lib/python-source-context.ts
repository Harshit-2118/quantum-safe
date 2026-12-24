import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { AES_API_RULE, SHA384_API_RULE, HMAC_SHA256_API_RULE, HMAC_SHA512_API_RULE, DETECTION_RULES, type Finding } from "./crypto-rules";
import {analyzeKdf,type KdfInput} from "./kdf-parameters";
import { AES_ARGUMENT_TRACE_KINDS, AES_TRACE_KINDS, aesReviewReason, hasPotentialPythonAes, readAesEvidence } from "./aes-evidence";
import { isInventoryRule, API_REVIEW_REASON } from "./crypto-api";
import {applyFieldPurpose} from "./field-purpose";

import {analyzePassword, type PasswordParameters} from "./password-parameters";
export const PYTHON_CONTEXT_VERSION = "python-crypto-providers-29";
export const PYTHON_AES_CONTEXT_VERSION = "python-aes-evidence-1";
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
type ResolvedCall = { aes?:unknown; nacl?:NonNullable<Finding["dataFlow"]>["nacl"]; passwordParameters?:PasswordParameters; jwt?:NonNullable<Finding["dataFlow"]>["jwt"]; kdfParameters?:KdfInput; path?: string; algorithm: string; resolvedCallee: string; matchedText: string;
  operation?:NonNullable<Finding["dataFlow"]>["operation"];algorithmStatus?:"known-family"|"unresolved-key-type";
  keySizeStatus?:"unverified"|"literal-configuration";keySizeBits?:number;
  start: { line: number; column: number }; end: { line: number; column: number };
  displaySpan?: { start: { line: number; column: number }; end: { line: number; column: number } };
  evidence: { path?: string; line: number; column?: number; kind: string }[]; conditional: boolean;
  callChains: { path?: string; functionPath?: string; line: number; functionLine: number }[][] };
const expectsAesEvidence = (call: ResolvedCall) => Object.hasOwn(call, "aes") || call.algorithm === "AES API";
const readProjectedAes = (call: ResolvedCall) => readAesEvidence(call.aes, call.resolvedCallee, call.algorithm, call.operation);
const aesTraceKinds = new Set<string>(AES_TRACE_KINDS);
const aesArgumentTraceKinds = new Set<string>(AES_ARGUMENT_TRACE_KINDS);
type FlowResult = Omit<PythonFlowSummary, "resolvedCalls"> & { calls: ResolvedCall[] };
export type PythonProjectSummary = PythonFlowSummary & { status: string; modules: number; projectHash: string | null;
  imports: { path: string; module: string }[]; issues: { path: string; reason: string; module: string }[] };
type ContextResult = { status: string; parserVersion?: string; kinds?: string[]; flow?: FlowResult };
const ANALYZER_BODY = [
  "import ast, io, json, sys, tokenize",
  "text = request['source']",
  "leading_bom = text.startswith(chr(0xfeff))",
  "span_text = text[1:] if leading_bom else text",
  "result = dict(status='annotation-error', parserVersion=sys.version.split()[0], kinds=[])",
  "try:",
  " tree = ast.parse(text.encode('utf-8') if leading_bom else text)",
  "except (SyntaxError, ValueError, UnicodeError):",
  " return dict(result, status='parse-error')",
  "except (RecursionError, MemoryError):",
  " return result",
  "try:",
  " lines = span_text.split('\\n')",
  " offsets = [0]",
  " for line in lines: offsets.append(offsets[-1] + len(line) + 1)",
  " def point(line, column): return offsets[line-1] + column",
  " def node_span(node):",
  "  start = len(lines[node.lineno-1].encode('utf-8')[:node.col_offset].decode('utf-8'))",
  "  end = len(lines[node.end_lineno-1].encode('utf-8')[:node.end_col_offset].decode('utf-8'))",
  "  return (point(node.lineno, start), point(node.end_lineno, end))",
  " spans = dict(comment=[], docstring=[], imported=[], aliased=[], call=[], argument=[], reference=[], string=[])",
  " for token in tokenize.generate_tokens(io.StringIO(span_text).readline):",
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
  "  utf16_column = item['column'] - 1 - int(leading_bom and item['line'] == 1)",
  "  if utf16_column < 0: return result",
  "  column = len(line.encode('utf-16-le')[:utf16_column*2].decode('utf-16-le'))",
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
  "return result",
].map(line=>" "+line).join("\n");
const ANALYZER = "def annotate_context(request):\n" + ANALYZER_BODY;
const SINGLE_CONTEXT = ANALYZER + "\nimport json,sys\nprint(json.dumps(annotate_context(json.load(sys.stdin))))";
// Batch transport is private and versioned. The ordinal preserves requested
// order; source and complete serialized request digests prevent an otherwise
// valid-looking sibling response from being joined to the wrong finding list.
const BATCH_CONTEXT = ANALYZER + "\n" + [
  "import hashlib,json,sys",
  "payload=json.load(sys.stdin)",
  "if type(payload) is not dict or set(payload)!={'version','items'} or type(payload['version']) is not int or payload['version']!=1 or type(payload['items']) is not list or not 0<len(payload['items'])<=128: raise ValueError('invalid context batch')",
  "items=[]",
  "for i,row in enumerate(payload['items'],1):",
  " if type(row) is not dict or set(row)!={'ordinal','sourceSha256','requestSha256','requestJson'} or type(row['ordinal']) is not int or row['ordinal']!=i or type(row['requestJson']) is not str: raise ValueError('invalid context item')",
  " encoded=row['requestJson'].encode('utf-8')",
  " request=json.loads(row['requestJson'])",
  " if hashlib.sha256(encoded).hexdigest()!=row['requestSha256'] or hashlib.sha256(request['source'].encode('utf-8')).hexdigest()!=row['sourceSha256']: raise ValueError('context identity mismatch')",
  " items.append(dict(ordinal=i,sourceSha256=row['sourceSha256'],requestSha256=row['requestSha256'],result=annotate_context(request)))",
  "print(json.dumps(dict(version=1,items=items)))",
].join("\n");
type BatchContextRequest = { ordinal: number; sourceSha256: string; requestSha256: string; requestJson: string };
const contextDigest=(value:string)=>createHash("sha256").update(value,"utf8").digest("hex");
function checkedBatchContexts(value: unknown, requests: readonly BatchContextRequest[]): ContextResult[] {
  const object=(x:unknown):x is Record<string,unknown>=>!!x && typeof x==="object" && !Array.isArray(x);
  const exact=(x:unknown,keys:string[]):x is Record<string,unknown>=>object(x) && Object.keys(x).length===keys.length && keys.every(k=>Object.hasOwn(x,k));
  if(!exact(value,["version","items"]) || value.version!==1 || !Array.isArray(value.items) ||
    value.items.length!==requests.length) throw Error("Invalid context batch response");
  const byOrdinal=new Map<number,ContextResult>();
  for(const row of value.items) {
    if(!exact(row,["ordinal","sourceSha256","requestSha256","result"]) ||
      typeof row.ordinal!=="number" || !Number.isSafeInteger(row.ordinal) || row.ordinal<1 || row.ordinal>requests.length ||
      byOrdinal.has(row.ordinal)) throw Error("Invalid context batch membership");
    const expected=requests[row.ordinal-1];
    if(row.sourceSha256!==expected.sourceSha256 || row.requestSha256!==expected.requestSha256 ||
      !object(row.result) || typeof row.result.status!=="string") throw Error("Invalid context batch identity");
    // annotatePythonResult performs the existing detailed per-file validation.
    byOrdinal.set(row.ordinal,row.result as ContextResult);
  }
  return requests.map(row=>byOrdinal.get(row.ordinal)!);
}
const contextRequest=(source:string,filename:string,findings:Finding[],flow?:FlowResult)=>({
  source,filename,flow,positions:findings.map(item=>({line:item.line,column:item.column??1})),
});

// Only the scanner-owned program is compiled. Scanned code stays in request data.
const BOOTSTRAP = 'import io,json,sys\npayload=json.load(sys.stdin.buffer)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\nexec(compile(payload["program"], "<quantum-safe-worker>", "exec"))';
async function runWorker<T>(executable: string, program: string, request: unknown, timeout: number, maxBuffer: number): Promise<T> {
  const command = /[\\/]/.test(executable) ? path.resolve(executable) : executable;
  return new Promise<T>((resolve, reject) => {
    const child = execFile(command, ["-I", "-S", "-c", BOOTSTRAP], {
      cwd: tmpdir(), windowsHide: true, timeout, maxBuffer, encoding: "buffer",
    }, (error, stdout) => {
      if (error) { reject(error); return; }
      // Invalid UTF-8 must not be silently replaced inside a valid-looking response.
      try { resolve(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(stdout))); } catch (error) { reject(error); }
    });
    child.stdin?.on("error", () => {});
    child.stdin?.end(JSON.stringify({ program, request }));
  });
}

export async function annotatePython(source: string, executable: string, findings: Finding[], fileName = findings[0]?.file ?? "Python Source",
  project?: { flow: FlowResult; hash: string | null }): Promise<{status:string; findings:Finding[]; flowSummary?:PythonFlowSummary;boundSourceSites?:{ordinal:number;line:number;column:number}[]}> {
  if (Buffer.byteLength(source, "utf8") > 1024 * 1024) return { status: "size-limit", findings };
  let program: string;
  try { program = await readFile(path.join(__dirname, "python-flow.py"), "utf8"); }
  catch { return { status: "parser-unavailable", findings }; }
  const result = await runWorker<ContextResult>(executable, program + "\n" + SINGLE_CONTEXT,
    contextRequest(source,fileName,findings,project?.flow),5000,4*1024*1024)
    .catch(():ContextResult=>({status:"parser-unavailable"}));
  return annotatePythonResult(result,findings,fileName,project);
}

function annotatePythonResult(result:ContextResult,findings:Finding[],fileName:string,project?:{flow:FlowResult;hash:string|null},preciseFailures=false) {
  if (result.status !== "parsed" || result.kinds?.length !== findings.length || typeof result.parserVersion !== "string") {
    return {status:result.status==="parser-unavailable" || result.status==="parse-error" ? result.status :
      (preciseFailures ? "annotation-error" : "parse-error"),findings};
  }
  const allowedKinds = new Set(["comment", "docstring", "import", "import-alias", "call", "call-argument", "string", "code", "reference"]);
  if (!result.kinds.every(kind => allowedKinds.has(kind))) return { status: preciseFailures ? "annotation-error" : "parse-error", findings };
  const annotated: Finding[] = findings.map((finding, index) => {
    const kind = result.kinds![index];
    const sourceContext = { kind, analyzerVersion: PYTHON_CONTEXT_VERSION, parserVersion: result.parserVersion! };
    if (["comment", "docstring", "import", "reference"].includes(kind)) {
      return { ...finding, sourceContext, assessment: "inventory-only" as const,
        assessmentReason: "This occurrence is in a parsed Python " + kind + ". Review cryptographic operations at their active call sites." };
    }
    return { ...finding, sourceContext };
  });
  if (!result.flow || !Array.isArray(result.flow.calls)) return { status: preciseFailures ? "annotation-error" : "parse-error", findings };
  const skippedCalls = { ...result.flow.skippedCalls };
  // Keep analyzer call starts separate from legacy displayed regex coordinates.
  // No second parse, raw snippets, or changes to legacy finding identity.
  const sourceSites=new WeakMap<Finding,{line:number;column:number}>();
  let droppedAes = 0;
  for (const call of result.flow.calls) {
    const expectsAes = expectsAesEvidence(call);
    const aes = expectsAes ? readProjectedAes(call) : undefined;
    if (expectsAes && !aes) {
      droppedAes++;
      skippedCalls["aes-evidence-invalid"] = (skippedCalls["aes-evidence-invalid"] ?? 0) + 1;
      continue;
    }
    const typedRule = call.algorithm===SHA384_API_RULE.name && /^hashlib\.(?:sha384|new|file_digest)$/.test(call.resolvedCallee) ? SHA384_API_RULE :
      call.algorithm===HMAC_SHA256_API_RULE.name && ["hmac.new","hmac.digest"].includes(call.resolvedCallee) ? HMAC_SHA256_API_RULE :
      call.algorithm===HMAC_SHA512_API_RULE.name && ["hmac.new","hmac.digest"].includes(call.resolvedCallee) ? HMAC_SHA512_API_RULE : undefined;
    const rule = aes ? { ...AES_API_RULE, name: call.algorithm } : typedRule ?? DETECTION_RULES.find(item => item.name === call.algorithm);
    if (!rule || typeof call.matchedText !== "string") continue;
    const declaredBody = call.evidence.some(step => step.kind === "declared-body-only");
    const dataFlow = {
      ...(aes ? { aes } : {}),
      ...(!aes && call.nacl ? {nacl:call.nacl} : {}),
      ...(!aes && call.passwordParameters && call.operation ? {password:analyzePassword(call.passwordParameters, call.operation, call.resolvedCallee)} : {}),
      ...(!aes && call.jwt ? {jwt:call.jwt} : {}), ...(!aes && call.operation==="key-derivation"?{kdf:analyzeKdf(call.algorithm,call.kdfParameters||{})}:{}),resolvedCallee: call.resolvedCallee, algorithm: call.algorithm, evidence: aes ? call.evidence.map(({path, line, column, kind}) => ({
        ...(path ? {path} : {}), line,
        ...(aesArgumentTraceKinds.has(kind) && typeof column === "number" && Number.isSafeInteger(column) && column > 0 ? {column} : {}),
        kind: aesTraceKinds.has(kind) ? kind : "aes-source-position",
      })) : call.evidence,
      ...(call.operation ? { operation: call.operation,
        algorithmStatus: aes ? "known-family" as const : call.algorithmStatus,
        keySizeStatus: aes ? "unverified" as const : call.keySizeStatus,
        ...(!aes && call.keySizeBits !== undefined ? { keySizeBits: call.keySizeBits } : {}),
      } : {}),
      conditional: call.conditional, callChains: aes ? call.callChains.map(chain => chain.map(({path, functionPath, line, functionLine}) =>
        ({ ...(path ? {path} : {}), ...(functionPath ? {functionPath} : {}), line, functionLine }))) : call.callChains,
      ...(!aes && project?.hash ? { projectHash: project.hash } : {}), method: declaredBody ? "python-declared-body-inventory" : "bounded-python-static-flow" };
    const inCall = (finding: Finding) => {
      const column = finding.column ?? 1;
      // Digest constructors re-use only the callable or explicit algorithm
      // selector token. Unrelated data or nested lookalikes stay text findings.
      const {start,end}=call.displaySpan??call;
      return (finding.line > start.line || (finding.line === start.line && column >= start.column)) &&
        (finding.line < end.line || (finding.line === end.line && column < end.column));
    };
    // A nested gensalt and its enclosing hashpw share a rule but have distinct sites.
    const existing = annotated.find(item => !item.dataFlow && item.rule.name === rule.name && inCall(item)&&!["comment","docstring","import"].includes(item.sourceContext?.kind||""));
    const assessmentReason = aes ? aesReviewReason(aes) : call.operation ? API_REVIEW_REASON :
      "Bounded static evidence identifies " + call.algorithm + " at this call. Runtime execution and provider identity require verification.";
    const assessment = aes ? ((aes.reasons.length || aes.authenticationOrder === "before-check") ? "needs-review" : "inventory-only") : typedRule || isInventoryRule(rule.name) ? "inventory-only" : "needs-review";
    if (existing) { existing.dataFlow = dataFlow;
      sourceSites.set(existing,{line:call.start.line,column:call.start.column});
      if (aes) {
        existing.matchedText = call.resolvedCallee;
        existing.explanation = assessmentReason;
        existing.sourceContext = { kind: "resolved-call", analyzerVersion: PYTHON_AES_CONTEXT_VERSION, parserVersion: result.parserVersion };
      }
      if (call.operation) { existing.assessment = assessment; existing.assessmentReason = assessmentReason; }
      continue; }
    annotated.push({ id: "flow-" + call.start.line + "-" + call.start.column + "-" + rule.name, file: fileName, line: call.start.line, column: call.start.column,
      matchedText: aes ? call.resolvedCallee : call.matchedText, rule, explanation: aes ? assessmentReason : "Static import and value tracking resolves this call to " + call.resolvedCallee + ". Review its actual use.",
      assessment, assessmentReason,
      sourceContext: { kind: "resolved-call", analyzerVersion: aes ? PYTHON_AES_CONTEXT_VERSION : PYTHON_CONTEXT_VERSION, parserVersion: result.parserVersion }, dataFlow });
    sourceSites.set(annotated[annotated.length-1],{line:call.start.line,column:call.start.column});
  }
  for (const finding of annotated) if (finding.dataFlow?.method === "python-declared-body-inventory") {
    finding.assessment = "inventory-only";
    finding.assessmentReason = "Lexical inventory of a declared function or method body. Dispatch, execution, parameter validity and protection are unverified.";
  }
  annotated.sort((left, right) => left.line - right.line || (left.column ?? 1) - (right.column ?? 1) || left.rule.name.localeCompare(right.rule.name));
  return { status: "parsed", findings: annotated.map(applyFieldPurpose),
    boundSourceSites:annotated.flatMap((finding,i)=>{const site=sourceSites.get(finding);return site?[{ordinal:i+1,...site}]:[];}),
    flowSummary: { resolvedCalls: result.flow.calls.length - droppedAes, unresolvedCalls: result.flow.unresolvedCalls,
      interproceduralCalls: result.flow.interproceduralCalls, skippedCalls,
      limitReached: result.flow.limitReached, dynamicImports: result.flow.dynamicImports, dynamicDispatch: result.flow.dynamicDispatch,
      classDefinitions: result.flow.classDefinitions, methodResolution: result.flow.methodResolution,
      superResolution: result.flow.superResolution } };
}

export async function annotatePythonProject(files: { path: string; source: string; findings: Finding[] }[], executable: string, sizeLimitReached = false, boundedBatch = false, contextMode: "auto" | "legacy-sequential" = "auto") {
  const sources = Object.fromEntries([...files].sort((a, b) => a.path.localeCompare(b.path, "en")).map(file => [file.path, file.source]));
  let potentialAes = files.some(file => hasPotentialPythonAes(file.source));
  const summary: PythonProjectSummary = { status: "parsed", projectHash: null, modules: 0,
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
      potentialAes ||= result.calls.some(call => expectsAesEvidence(call) || call.algorithm === "AES-GCM");
      const droppedAes = result.calls.filter(call => expectsAesEvidence(call) && !readProjectedAes(call)).length;
      const skippedCalls = { ...result.skippedCalls };
      if (droppedAes) skippedCalls["aes-evidence-invalid"] = (skippedCalls["aes-evidence-invalid"] ?? 0) + droppedAes;
      Object.assign(summary, { modules: result.modules, resolvedCalls: result.calls.length - droppedAes, unresolvedCalls: result.unresolvedCalls,
        interproceduralCalls: result.interproceduralCalls, skippedCalls, limitReached: result.limitReached,
        dynamicImports: result.dynamicImports, dynamicDispatch: result.dynamicDispatch, classDefinitions: result.classDefinitions,
        methodResolution: result.methodResolution, superResolution: result.superResolution, imports: result.imports, issues: result.issues });
    } catch { summary.status = "project-parser-unavailable"; }
  }
  if (!potentialAes) summary.projectHash = createHash("sha256").update(JSON.stringify(Object.entries(sources).map(([name, source]) =>
    [name, source.replace(/\r\n/g, "\n")]))).digest("hex");
  const results: { path: string; source: string; status: string; findings: Finding[]; flowSummary?: PythonFlowSummary }[] = [];
  if (files.length && (boundedBatch || contextMode === "auto" && files.length > 1 && files.every(file=>Buffer.byteLength(file.source,"utf8")<=1024*1024))) {
    // The strict opt-in TLS lane remains fail-closed on a rejected batch. In the
    // ordinary source inventory lane, batch only the already admitted syntax set;
    // retain identical per-file legacy recovery for invalid/missing responses.
    // Never alter project-flow admission, report identity, or file ordering.
    let contexts:ContextResult[]|undefined;
    try {
      const requests: BatchContextRequest[]=files.map((file,index)=>{
        const requestJson=JSON.stringify(contextRequest(file.source,file.path,file.findings,flows?.[file.path]));
        return {ordinal:index+1,sourceSha256:contextDigest(file.source),requestSha256:contextDigest(requestJson),requestJson};
      });
      const envelope={version:1,items:requests};
      if (files.length>128 || Buffer.byteLength(JSON.stringify(envelope))>12*1024*1024)
        throw new Error("Context batch budget");
      const program=await readFile(path.join(__dirname,"python-flow.py"),"utf8");
      const response=await runWorker<unknown>(executable,program+"\n"+BATCH_CONTEXT,envelope,12000,12*1024*1024);
      contexts=checkedBatchContexts(response,requests);
    } catch {if(boundedBatch)summary.limitReached=true;}
    for(const [index,file] of files.entries()) {
      const flow=flows?.[file.path],project=flow ? {flow,hash:summary.projectHash} : undefined;
      let context=contexts?.[index];
      // The former per-file output cap was 4 MiB. A large batch must not
      // turn over-limit per-file evidence into a newly accepted claim.
      if(!boundedBatch && context) {
        // Python json.dumps defaults to ensure_ascii plus separator spaces.
        // Conservatively count escaped UTF-16 units and every separator,
        // even inside strings; a near-cap row returns to the exact old path.
        const serialized=JSON.stringify(context);
        const asciiUpper=serialized.replace(/[^\x00-\x7e]/g,"\\u0000");
        const upper=asciiUpper.length+(asciiUpper.match(/[:,]/g)?.length??0)+16;
        if(upper>4*1024*1024)context=undefined;
      }
      const useBatch=boundedBatch || context !== undefined;
      const result=useBatch ? annotatePythonResult(context??{status:"parser-unavailable"},file.findings,file.path,project,boundedBatch) :
        await annotatePython(file.source,executable,file.findings,file.path,project);
      // For a failed context row, recover with the same single-file native path
      // used before batching (but do not retry an ordinary source syntax error).
      const recovered=!boundedBatch && useBatch && result.status!=="parsed" && result.status!=="parse-error" ?
        await annotatePython(file.source,executable,file.findings,file.path,project) : result;
      results.push({path:file.path,source:file.source,...recovered});
    }
  } else for (const file of files) {
    const result = await annotatePython(file.source, executable, file.findings, file.path,
      flows?.[file.path] ? { flow: flows[file.path], hash: summary.projectHash } : undefined);
    results.push({ path: file.path, source: file.source, ...result });
  }
  return { summary, files: results };
}
