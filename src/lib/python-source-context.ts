import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Finding } from "./crypto-rules";

export const PYTHON_CONTEXT_VERSION = "python-ast-context-1";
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
  " spans = dict(comment=[], docstring=[], imported=[], aliased=[], call=[], argument=[], string=[])",
  " for token in tokenize.generate_tokens(io.StringIO(text).readline):",
  "  if token.type in (tokenize.COMMENT, tokenize.STRING):",
  "   kind = 'comment' if token.type == tokenize.COMMENT else 'string'",
  "   spans[kind].append((point(*token.start), point(*token.end)))",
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
  " for item in request['positions']:",
  "  line = lines[item['line']-1]",
  "  column = len(line.encode('utf-16-le')[:(item['column']-1)*2].decode('utf-16-le'))",
  "  position = point(item['line'], column)",
  "  kind = 'code'",
  "  for key, label in [('comment','comment'),('docstring','docstring'),('aliased','import-alias'),('imported','import'),('call','call'),('argument','call-argument'),('string','string')]:",
  "   if any(start <= position < end for start,end in spans[key]):",
  "    kind = label",
  "    break",
  "  result['kinds'].append(kind)",
  " result['status'] = 'parsed'",
  "except Exception: pass",
  "print(json.dumps(result))",
].join("\n");

export async function annotatePython(source: string, executable: string, findings: Finding[]) {
  if (Buffer.byteLength(source, "utf8") > 1024 * 1024) return { status: "size-limit", findings };
  const command = /[\\/]/.test(executable) ? path.resolve(executable) : executable;
  const result = await new Promise<{ status: string; parserVersion?: string; kinds?: string[] }>(resolve => {
    const child = execFile(command, ["-I", "-S", "-c", ANALYZER], {
      cwd: tmpdir(), windowsHide: true, timeout: 5000, maxBuffer: 4 * 1024 * 1024,
    }, (error, stdout) => {
      if (error) { resolve({ status: "parser-unavailable" }); return; }
      try { resolve(JSON.parse(stdout)); }
      catch { resolve({ status: "parse-error" }); }
    });
    child.stdin?.on("error", () => {});
    child.stdin?.end(JSON.stringify({ source, positions: findings.map(item => ({ line: item.line, column: item.column ?? 1 })) }));
  });
  if (result.status !== "parsed" || result.kinds?.length !== findings.length || typeof result.parserVersion !== "string") {
    return { status: result.status === "parser-unavailable" ? "parser-unavailable" : "parse-error", findings };
  }
  const allowedKinds = new Set(["comment", "docstring", "import", "import-alias", "call", "call-argument", "string", "code"]);
  if (!result.kinds.every(kind => allowedKinds.has(kind))) return { status: "parse-error", findings };
  return { status: "parsed", findings: findings.map((finding, index) => {
    const kind = result.kinds![index];
    const sourceContext = { kind, analyzerVersion: PYTHON_CONTEXT_VERSION, parserVersion: result.parserVersion! };
    if (["comment", "docstring", "import"].includes(kind)) {
      return { ...finding, sourceContext, assessment: "inventory-only" as const,
        assessmentReason: "This occurrence is in a parsed Python " + kind + ". Review cryptographic operations at their active call sites." };
    }
    return { ...finding, sourceContext };
  }) };
}
