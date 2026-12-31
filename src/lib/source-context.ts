import { invalidSyntax } from "./javascript-syntax.mjs";
import ts from "typescript";
import type { Finding } from "./crypto-rules";
import { analyzeJavaScript } from "./javascript-flow";
import {applyFieldPurpose} from "./field-purpose";

export const SOURCE_CONTEXT_VERSION = "typescript-kdf-commonjs-factories-17";
type Span = { start: number; end: number };
function contains(spans: Span[], position: number) {
  let lower = 0;
  let upper = spans.length - 1;
  while (lower <= upper) {
    const middle = (lower + upper) >>> 1;
    const span = spans[middle];
    if (position < span.start) upper = middle - 1;
    else if (position >= span.end) lower = middle + 1;
    else return true;
  }
  return false;
}

/** Add syntax evidence without executing the scanned project. */
function annotateSourceInternal(content: string, file: string, findings: Finding[], syntaxOnly: boolean,
  onParsed?: (source: ts.SourceFile) => void) {
  if (!/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file)) {
    return { status: "unsupported-language", findings };
  }
  if (Buffer.byteLength(content, "utf8") > 1024 * 1024) return { status: "size-limit", findings };
  try {
    const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true);
    if (invalidSyntax(ts, source)) return { status: "parse-error", findings };

    const comments = new Map<number, Span>();
    const imports: Span[] = [];
    const strings: Span[] = [];
    const callArguments: Span[] = [];
    const references: Span[] = [];
    const noteComments = (position: number) => {
      for (const range of [...(ts.getLeadingCommentRanges(content, position) ?? []),
        ...(ts.getTrailingCommentRanges(content, position) ?? [])]) {
        comments.set(range.pos, { start: range.pos, end: range.end });
      }
    };
    const visit = (node: ts.Node) => {
      noteComments(node.pos);
      noteComments(node.end);
      if (ts.isImportDeclaration(node) || ts.isImportEqualsDeclaration(node)) {
        imports.push({ start: node.getStart(source), end: node.end });
        return;
      }
      if (ts.isStringLiteralLike(node)) {
        const span = { start: node.getStart(source), end: node.end };
        strings.push(span);
        const parent=node.parent;
        if(ts.isCaseClause(parent) ||
          (ts.isNewExpression(parent) && ts.isIdentifier(parent.expression) && /(?:Error|NotSupported)$/.test(parent.expression.text)) ||
          (ts.isCallExpression(parent) && ts.isPropertyAccessExpression(parent.expression) &&
            ts.isIdentifier(parent.expression.expression) && parent.expression.expression.text==="console" &&
            ["log","info","warn","error","debug"].includes(parent.expression.name.text))) references.push(span);
        if (ts.isCallExpression(node.parent) && node.parent.arguments.includes(node as ts.Expression)) {
          callArguments.push(span);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    const commentSpans = [...comments.values()].sort((a, b) => a.start - b.start);
    imports.sort((a, b) => a.start - b.start);
    strings.sort((a, b) => a.start - b.start);
    references.sort((a,b)=>a.start-b.start);
    callArguments.sort((a, b) => a.start - b.start);
    const annotated: Finding[] = findings.map(finding => {
        const position = source.getPositionOfLineAndCharacter(finding.line - 1, (finding.column ?? 1) - 1);
        const kind = contains(commentSpans, position) ? "comment" : contains(imports, position) ? "import" :
          contains(references, position) ? "reference" : contains(callArguments, position) ? "call-argument" : contains(strings, position) ? "string" : "code";
        const context = { kind, analyzerVersion: SOURCE_CONTEXT_VERSION, parserVersion: ts.version };
        if (kind === "comment" || kind === "import" || kind === "reference") {
          return { ...finding, sourceContext: context, assessment: "inventory-only" as const,
            assessmentReason: kind === "reference" ? "Diagnostic text or switch label is a source reference; it does not establish an active crypto operation. Bound API findings elsewhere require review." : kind === "comment"
              ? "This occurrence is inside a parsed source comment. Active uses elsewhere require separate review."
              : "This occurrence is inside an import declaration. Confirm any cryptographic operations at their call sites." };
        }
        return { ...finding, sourceContext: context };
      });
    if(syntaxOnly) {
      const result={status:"parsed",findings:annotated.map(applyFieldPurpose)};
      onParsed?.(source);
      return result;
    }
    const flow = analyzeJavaScript(source, annotated, SOURCE_CONTEXT_VERSION);
    return { status: "parsed", findings: flow.findings.map(applyFieldPurpose), flowSummary: flow.summary, boundSourceSites: flow.boundSourceSites, boundCallerSites:flow.boundCallerSites };
  } catch {
    return { status: "parse-error", findings };
  }
}

/** Existing isolated/lexical annotation API. No parse tree escapes this call. */
export function annotateSource(content: string, file: string, findings: Finding[], syntaxOnly = false) {
  return annotateSourceInternal(content,file,findings,syntaxOnly);
}

/** Internal JS/TS project seam: return a successfully syntax-checked,
 * not-yet-bound tree, owned by one annotation pass and one project binder.
 * Neither the tree nor a cache is part of the annotation/report. */
export function annotateJavaScriptProjectSource(content: string, file: string, findings: Finding[]) {
  let source:ts.SourceFile|undefined;
  const annotation=annotateSourceInternal(content,file,findings,true,parsed=>{source=parsed;});
  return {annotation,source};
}
