// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import { DETECTION_RULES, type Finding } from "./crypto-rules";

export type JavaScriptFlowSummary = { resolvedCalls: number; unresolvedCalls: number;
  interproceduralCalls: number; skippedCalls: Record<string, number>; limitReached: boolean };
type Trace = { line: number; kind: string };
type Value = { kind: "namespace" | "callee" | "literal"; text: string; evidence: Trace[] };
const APIS = new Set(["createHash", "createHmac", "hash"]);
const HASHES: Record<string, string> = { md5: "MD5", sha1: "SHA-1", "sha-1": "SHA-1", sha224: "SHA-224", "sha-224": "SHA-224",
  sha256: "SHA-256", "sha-256": "SHA-256", sha512: "SHA-512", "sha-512": "SHA-512", "sha3-224": "SHA3-224",
  ripemd160: "RIPEMD-160", "ripemd-160": "RIPEMD-160" };
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
};

/** Single-file binding evidence only. Host never reads, imports or executes project files. */
export function analyzeJavaScript(source: ts.SourceFile, findings: Finding[], analyzerVersion: string) {
  const summary: JavaScriptFlowSummary = { resolvedCalls: 0, unresolvedCalls: 0,
    interproceduralCalls: 0, skippedCalls: {}, limitReached: false };
  const skip = (reason: string) => { summary.skippedCalls[reason] = (summary.skippedCalls[reason] || 0) + 1; };
  const host: ts.CompilerHost = {
    getSourceFile: name => name === source.fileName ? source : undefined,
    getDefaultLibFileName: () => "", writeFile: () => {}, getCurrentDirectory: () => "",
    getDirectories: () => [], fileExists: name => name === source.fileName,
    readFile: () => undefined, getCanonicalFileName: name => name, useCaseSensitiveFileNames: () => true,
    getNewLine: () => "\n",
  };
  const checker = ts.createProgram([source.fileName], { noLib: true, noResolve: true,
    allowJs: true, target: ts.ScriptTarget.Latest }, host).getTypeChecker();
  const symbol = (node: ts.Node) => ts.isIdentifier(node) && ts.isShorthandPropertyAssignment(node.parent)
    ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
  const nodes: ts.Node[] = [], pending: ts.Node[] = [source];
  while (pending.length) {
    const node = pending.pop()!;
    nodes.push(node);
    if (nodes.length > 50000) { summary.limitReached = true; skip("node-limit"); return { findings, summary }; }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  const writes = new Set<ts.Symbol>();
  const mutations: ts.Expression[] = [];
  const possible = new Map<ts.Symbol, ts.Expression[]>();
  let requireWritten = false, resolutions = 0;
  const noteWrite = (node: ts.Node, right?: ts.Expression) => {
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) { mutations.push(node.expression); return; }
    if (ts.isIdentifier(node)) {
      const binding = symbol(node);
      if (binding) {
        writes.add(binding);
        if (right) possible.set(binding, [...(possible.get(binding) || []), right]);
      }
      if (node.text === "require" && !binding?.declarations?.length) requireWritten = true;
    } else ts.forEachChild(node, child => noteWrite(child));
  };
  for (const node of nodes) {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) noteWrite(node.left, node.right);
    if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
      [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator)) noteWrite(node.operand);
    if ((ts.isForInStatement(node) || ts.isForOfStatement(node)) && !ts.isVariableDeclarationList(node.initializer)) noteWrite(node.initializer);
    if (ts.isDeleteExpression(node)) noteWrite(node.expression);
  }
  const trace = (node: ts.Node, kind: string): Trace => ({ line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1, kind });
  const moduleName = (node: ts.Node) => ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) &&
    ["crypto", "node:crypto"].includes(node.moduleSpecifier.text);
  const importValue = (declaration: ts.Declaration): Value | undefined => {
    if (ts.isImportSpecifier(declaration)) {
      const clause = declaration.parent.parent;
      const name = (declaration.propertyName || declaration.name).text;
      if (!declaration.isTypeOnly && !clause.isTypeOnly && moduleName(clause.parent) && APIS.has(name))
        return { kind: "callee", text: name, evidence: [trace(declaration, "import")] };
    }
    if (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
      const clause = ts.isNamespaceImport(declaration) ? declaration.parent : declaration;
      if (!clause.isTypeOnly && moduleName(clause.parent))
        return { kind: "namespace", text: "node:crypto", evidence: [trace(declaration, "import")] };
    }
  };
  const conditionalDeclaration = (node: ts.Node) => {
    for (let parent = node.parent; parent && !ts.isSourceFile(parent); parent = parent.parent) {
      if (ts.isIfStatement(parent) || ts.isSwitchStatement(parent) || ts.isIterationStatement(parent, false) ||
        ts.isTryStatement(parent) || ts.isConditionalExpression(parent)) return true;
    }
    return false;
  };
  const resolve = (expression: ts.Expression, depth = 0): Value | undefined => {
    if (++resolutions > 100000 || depth > 20) { summary.limitReached = true; return; }
    const node = unwrap(expression);
    if (ts.isStringLiteralLike(node)) return node.text.length <= 256
      ? { kind: "literal", text: node.text, evidence: [trace(node, "literal")] } : undefined;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require" &&
      !/\.(?:mjs|mts)$/i.test(source.fileName) &&
      !symbol(node.expression)?.declarations?.length && !requireWritten && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]) &&
      ["crypto", "node:crypto"].includes(node.arguments[0].text))
      return { kind: "namespace", text: "node:crypto", evidence: [trace(node, "require")] };
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const base = resolve(node.expression, depth + 1);
      const key = ts.isElementAccessExpression(node) && node.argumentExpression ? resolve(node.argumentExpression, depth + 1) : undefined;
      const property = ts.isPropertyAccessExpression(node) ? node.name.text :
        key?.kind === "literal" ? key.text : undefined;
      if (base?.kind === "namespace" && property && APIS.has(property))
        return { kind: "callee", text: property, evidence: [...base.evidence, trace(node, "member")] };
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = resolve(node.left, depth + 1), right = resolve(node.right, depth + 1);
      if (left?.kind === "literal" && right?.kind === "literal" && left.text.length + right.text.length <= 256)
        return { kind: "literal", text: left.text + right.text, evidence: [...left.evidence, ...right.evidence, trace(node, "concatenation")].slice(-12) };
    }
    if (!ts.isIdentifier(node)) return;
    const binding = symbol(node);
    if (!binding || writes.has(binding)) return;
    const declarations = binding.declarations || [];
    if (declarations.length !== 1) return;
    for (const declaration of declarations) {
      const imported = importValue(declaration);
      if (imported) return imported;
      if (conditionalDeclaration(declaration) || declaration.getStart(source) >= node.getStart(source)) continue;
      let value: Value | undefined;
      if (ts.isVariableDeclaration(declaration) && declaration.initializer)
        value = resolve(declaration.initializer, depth + 1);
      if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
        ts.isObjectBindingPattern(declaration.parent) && ts.isVariableDeclaration(declaration.parent.parent)) {
        const variable = declaration.parent.parent;
        const base = variable.initializer && resolve(variable.initializer, depth + 1);
        const key = declaration.propertyName || declaration.name;
        if (base?.kind === "namespace" && (ts.isIdentifier(key) || ts.isStringLiteral(key)) && APIS.has(key.text))
          value = { kind: "callee", text: key.text, evidence: base.evidence };
      }
      if (value) return { ...value, evidence: [...value.evidence, trace(declaration, "binding")].slice(-12) };
    }
  };
  // A potentially mutated/escaped provider invalidates provider evidence for the
  // entire file, including captured aliases. Pattern findings remain available.
  const namespaceBinding = (binding: ts.Symbol | undefined, seen: Set<ts.Symbol>, depth: number): boolean => {
    if (!binding || seen.has(binding)) return false;
    if (++resolutions > 100000 || depth > 20) { summary.limitReached = true; return false; }
    const next = new Set(seen).add(binding);
    return (binding.declarations || []).some(declaration => importValue(declaration)?.kind === "namespace" ||
      (ts.isVariableDeclaration(declaration) && Boolean(declaration.initializer && mayNamespace(declaration.initializer, next, depth + 1)))) ||
      (possible.get(binding) || []).some(candidate => mayNamespace(candidate, next, depth + 1));
  };
  const mayNamespace = (expression: ts.Expression, seen = new Set<ts.Symbol>(), depth = 0): boolean => {
    if (++resolutions > 100000 || depth > 20) { summary.limitReached = true; return false; }
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) return namespaceBinding(symbol(node), seen, depth);
    if (ts.isConditionalExpression(node)) return mayNamespace(node.whenTrue, seen, depth + 1) || mayNamespace(node.whenFalse, seen, depth + 1);
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken,
      ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.CommaToken].includes(node.operatorToken.kind))
      return mayNamespace(node.left, seen, depth + 1) || mayNamespace(node.right, seen, depth + 1);
    return ts.isCallExpression(node) && resolve(node)?.kind === "namespace";
  };
  let providerTainted = false;
  if (nodes.some(node => ts.isWithStatement(node) || (ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
    node.expression.text === "eval" && !symbol(node.expression)?.declarations?.length))) providerTainted = true;
  for (const receiver of mutations) if (mayNamespace(receiver)) providerTainted = true;
  for (const node of nodes) {
    if (ts.isCallExpression(node)) for (const arg of node.arguments) {
      if (mayNamespace(arg)) providerTainted = true;
    }
    if ((ts.isReturnStatement(node) && node.expression) || ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
      const value = ts.isReturnStatement(node) ? node.expression! : ts.isPropertyAssignment(node) ? node.initializer : node.name;
      if (mayNamespace(value)) providerTainted = true;
    }
    if (ts.isArrayLiteralExpression(node)) for (const element of node.elements)
      if (mayNamespace(element)) providerTainted = true;
    if (ts.isSpreadElement(node) && mayNamespace(node.expression)) providerTainted = true;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      !ts.isIdentifier(unwrap(node.left)) && mayNamespace(node.right)) providerTainted = true;
    if (ts.isVariableStatement(node) && node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword))
      for (const declaration of node.declarationList.declarations)
        if (declaration.initializer && mayNamespace(declaration.initializer)) providerTainted = true;
    if (ts.isExportSpecifier(node) && namespaceBinding(checker.getExportSpecifierLocalTargetSymbol(node), new Set(), 0)) providerTainted = true;
    if (ts.isExportAssignment(node) && mayNamespace(node.expression)) providerTainted = true;
  }
  const result = findings.map(finding => ({ ...finding }));
  let calls = 0;
  for (const node of nodes) {
    if (!ts.isCallExpression(node)) continue;
    if (++calls > 2000) { summary.limitReached = true; skip("call-limit"); break; }
    const callee = resolve(node.expression);
    if (callee?.kind !== "callee") { summary.unresolvedCalls++; continue; }
    if (providerTainted) { summary.unresolvedCalls++; skip("provider-mutation-or-escape"); continue; }
    const argument = node.arguments[0] && resolve(node.arguments[0]);
    const digest = argument?.kind === "literal" ? HASHES[argument.text.toLowerCase()] : undefined;
    const algorithm = callee.text === "createHmac" ? ({ MD5: "HMAC-MD5", "SHA-1": "HMAC-SHA1",
      "SHA-256": "SHA-256", "SHA-512": "SHA-512" } as Record<string, string>)[digest || ""] : digest;
    const rule = DETECTION_RULES.find(rule => rule.name === algorithm);
    if (!rule) { summary.unresolvedCalls++; skip(argument?.kind === "literal" ? "unsupported-algorithm" : "unknown-algorithm"); continue; }
    const position = source.getLineAndCharacterOfPosition(node.getStart(source));
    const dataFlow: NonNullable<Finding["dataFlow"]> = { resolvedCallee: "node:crypto." + callee.text,
      algorithm: rule.name, evidence: [...callee.evidence, ...argument!.evidence, trace(node, "call")].slice(-16),
      conditional: Boolean(node.questionDotToken ||
        ((ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression)) && node.expression.questionDotToken)),
      method: "bounded-javascript-static-bindings" };
    for (let parent: ts.Node | undefined = node.parent; parent; parent = parent.parent) {
      if (ts.isIfStatement(parent) || ts.isConditionalExpression(parent) || ts.isIterationStatement(parent, false) ||
        (ts.isBinaryExpression(parent) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken,
          ts.SyntaxKind.QuestionQuestionToken].includes(parent.operatorToken.kind))) dataFlow.conditional = true;
    }
    const existing = result.find(f => f.rule.name === rule.name &&
      source.getPositionOfLineAndCharacter(f.line - 1, (f.column || 1) - 1) >= node.getStart(source) &&
      source.getPositionOfLineAndCharacter(f.line - 1, (f.column || 1) - 1) < node.end);
    if (existing) existing.dataFlow = dataFlow;
    else result.push({ id: `js-flow-${position.line}-${position.character}-${rule.name}`, file: source.fileName,
      line: position.line + 1, column: position.character + 1, matchedText: source.text.slice(node.getStart(source), Math.min(node.end, node.getStart(source) + 512)), rule, dataFlow,
      sourceContext: { kind: "resolved-call", analyzerVersion, parserVersion: ts.version },
      assessment: ["SHA-256", "SHA-512"].includes(rule.name) ? "inventory-only" : "needs-review",
      assessmentReason: "Static bindings identify a digest call. Review purpose and runtime provider identity; no code was executed.",
      explanation: "Bounded source bindings resolve this call to " + dataFlow.resolvedCallee + "." });
    summary.resolvedCalls++;
  }
  if (summary.limitReached) { skip("partial-analysis-discarded"); summary.resolvedCalls = 0; return { findings, summary }; }
  return { findings: result, summary };
}
