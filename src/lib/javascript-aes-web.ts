// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import type { AesEvidence } from "./aes-evidence";
import type { CryptoOperation } from "./crypto-api";

type Method = "encrypt" | "decrypt" | "importKey" | "generateKey" | "digest" | "sign" | "verify";
type Binding = "external-global" | "browser" | "node-namespace" | "node" | "browser-subtle" | "node-subtle";
type Bytes = { source: AesEvidence["keySource"]; identity?: ts.Node; bytes?: number; bits?: number };
type Dict = Map<string, ts.Expression>;
type AesSkip = "limit" | "unsupported";
export type WebCryptoAesObservation = {
  node: ts.CallExpression;
  callee: string;
  operation: CryptoOperation;
  evidence: AesEvidence;
  conditional?: boolean;
};
export type WebCryptoDigestObservation = {
  node: ts.CallExpression; callee: string; digest: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512";
  operation?: CryptoOperation; hmac: boolean; keyNode?: ts.CallExpression; conditional?: boolean;
};
const methods = new Set<string>(["encrypt", "decrypt", "importKey", "generateKey", "digest", "sign", "verify"]);
const aesModes = new Map<string, AesEvidence["mode"]>([["AES-GCM", "GCM"], ["AES-CBC", "CBC"], ["AES-CTR", "CTR"]]);
const tagLengths = new Set([32, 64, 96, 104, 112, 120, 128]);
const keyLengths = new Set([128, 192, 256]);
const unwrap = (expression: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isTypeAssertionExpression(expression) ||
    ts.isNonNullExpression(expression) || ts.isSatisfiesExpression(expression)) expression = expression.expression;
  return expression;
};
const moduleName = (node: ts.Node | undefined) => node && ts.isStringLiteral(node) && (node.text === "crypto" || node.text === "node:crypto");
const propName = (node: ts.PropertyName): string | undefined =>
  ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node) ? node.text : undefined;
const member = (node: ts.Expression): { base: ts.Expression; member: string } | undefined =>
  ts.isPropertyAccessExpression(node) && !node.questionDotToken ? { base: node.expression, member: node.name.text } :
  ts.isElementAccessExpression(node) && !node.questionDotToken && ts.isStringLiteralLike(node.argumentExpression) ?
    { base: node.expression, member: node.argumentExpression.text } : undefined;
const wrappedUse = (node: ts.Node): ts.Node => {
  while (node.parent && (ts.isParenthesizedExpression(node.parent) || ts.isAsExpression(node.parent) ||
      ts.isTypeAssertionExpression(node.parent) || ts.isNonNullExpression(node.parent) || ts.isSatisfiesExpression(node.parent)) &&
      node.parent.expression === node) node = node.parent;
  return node;
};
const ancestor = (ancestor: ts.Node, child: ts.Node) => {
  for (let p: ts.Node | undefined = child; p; p = p.parent) if (p === ancestor) return true;
  return false;
};
const bodyScope = (node: ts.Node) => {
  for (let p = node.parent; p; p = p.parent) if (ts.isFunctionLike(p) || ts.isSourceFile(p)) return p;
  return node.getSourceFile();
};
const isConditional = (node: ts.Node) => {
  for (let p = node.parent; p && !ts.isSourceFile(p) && !ts.isFunctionLike(p); p = p.parent) {
    if (ts.isIfStatement(p) || ts.isConditionalExpression(p) || ts.isIterationStatement(p, false) || ts.isSwitchStatement(p) ||
      ts.isTryStatement(p) || ts.isBinaryExpression(p) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken,
        ts.SyntaxKind.QuestionQuestionToken].includes(p.operatorToken.kind)) return true;
  }
  return false;
};
const clear = (node: ts.CallExpression, argc: number) => !node.questionDotToken && node.arguments.length === argc &&
  !node.arguments.some(arg => ts.isSpreadElement(arg));
const safeNumber = (n: number | undefined, max: number): n is number => n !== undefined && Number.isSafeInteger(n) && n >= 0 && n <= max;

/** Proof of static binding and adapter arguments, not execution or successful authentication. */
export function analyzeWebCryptoAes(nodes: readonly ts.Node[], checker: ts.TypeChecker, writes: ReadonlySet<ts.Symbol>,
  skipped?: (reason: AesSkip) => void, isolationRisk?: (unsafe:boolean)=>void): (WebCryptoAesObservation | WebCryptoDigestObservation)[] {
  let remaining = Math.min(220_000, Math.max(4000, 12 * nodes.length)), limited = false;
  const step = (depth: number) => {
    if (--remaining < 0) { limited = true; return false; }
    return depth <= 18;
  };
  const symbol = (node: ts.Identifier) => ts.isShorthandPropertyAssignment(node.parent) ?
    checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
  const refs = new Map<ts.Symbol, ts.Identifier[]>();
  const escapes: ts.Expression[] = [];
  const propertyWrites: ts.Expression[] = [];
  const opaqueReceiverReads: ts.Expression[] = [];
  const potential: ts.CallExpression[] = [];
  const exported = new Set<ts.Symbol>();
  let requireWritten = false;
  const poisoned = new Set<Binding>();
  const mutatedBuiltins = new Set<string>();
  const fixedGlobals = new Set(["crypto", "window", "self", "globalThis"]);
  const scriptGlobalThis = new Set<ts.SourceFile>();
  const dynamicScopeFiles = new Set<ts.SourceFile>();
  // The no-lib TypeScript checker can return its synthetic globalThis symbol
  // (without declarations) for a script-scope value declaration of the same
  // name. Treat such a source's unbound globalThis references as unknown.
  // The effect is local to the admitted source, not unrelated project files.
  const hasScriptGlobalThisDeclaration = (node: ts.Identifier) => {
    if(node.text !== "globalThis" || ts.isExternalModule(node.getSourceFile())) return false;
    const binding = symbol(node);
    if(!binding || !(binding.flags & ts.SymbolFlags.Value)) return false;
    const d = binding.declarations?.find(d => (d as ts.NamedDeclaration).name === node);
    if(!d) return false;
    let owner: ts.Node = d;
    while(ts.isBindingElement(owner)) owner = owner.parent.parent;
    const blockScoped = ts.isVariableDeclaration(owner) && ts.isVariableDeclarationList(owner.parent) &&
      Boolean(owner.parent.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const));
    for(let p = owner.parent; p && !ts.isSourceFile(p); p = p.parent) {
      if(ts.isFunctionLike(p) || ts.isClassLike(p) || ts.isModuleBlock(p)) return false;
      if(blockScoped && (ts.isBlock(p) || ts.isCaseBlock(p) || ts.isForStatement(p) ||
        ts.isForInStatement(p) || ts.isForOfStatement(p))) return false;
    }
    return true;
  };
  const collectWrite = (node: ts.Node) => {
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      propertyWrites.push(node.expression);
      const written = member(node);
      const writtenOn = written && unwrap(written.base);
      if (written && (written.member === "Buffer" || written.member === "Uint8Array") && writtenOn &&
          ts.isIdentifier(writtenOn) && fixedGlobals.has(writtenOn.text) && !symbol(writtenOn)?.declarations?.length)
        mutatedBuiltins.add(written.member);
      return;
    }
    if (ts.isIdentifier(node)) {
      if (!symbol(node)?.declarations?.length) {
        if (fixedGlobals.has(node.text)) poisoned.add("browser");
        if (node.text === "Buffer" || node.text === "Uint8Array") mutatedBuiltins.add(node.text);
        if (node.text === "require") requireWritten = true;
      }
      return;
    }
    ts.forEachChild(node, collectWrite);
  };
  for (const node of nodes) {
    if (ts.isIdentifier(node)) {
      const binding = symbol(node);
      if(hasScriptGlobalThisDeclaration(node)) scriptGlobalThis.add(node.getSourceFile());
      // Even an extracted/indirect unshadowed eval can mutate provider globals.
      // A same-named local variable and a non-value property name are not eval.
      if(node.text === "eval" && !binding?.declarations?.length &&
        !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) &&
        !(ts.isPropertyAssignment(node.parent) && node.parent.name === node))
        dynamicScopeFiles.add(node.getSourceFile());
      if ((node.text === "Buffer" || node.text === "Uint8Array") && !binding?.declarations?.length) {
        const owner = wrappedUse(node).parent;
        if (!(node.text === "Buffer" && ts.isPropertyAccessExpression(owner) && owner.name.text === "from" &&
              unwrap(owner.expression) === node && ts.isCallExpression(owner.parent) && owner.parent.expression === owner) &&
            !(node.text === "Uint8Array" && ts.isNewExpression(owner) && unwrap(owner.expression) === node)) mutatedBuiltins.add(node.text);
      }
      if (binding) {
        const candidates = refs.get(binding);
        if (candidates) candidates.push(node); else refs.set(binding, [node]);
      }
    }
    if (ts.isExportSpecifier(node)) {
      const binding = checker.getExportSpecifierLocalTargetSymbol(node);
      if (binding) exported.add(binding);
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) collectWrite(node.left);
    if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
        (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) collectWrite(node.operand);
    if (ts.isDeleteExpression(node)) collectWrite(node.expression);
    if ((ts.isForOfStatement(node) || ts.isForInStatement(node)) && !ts.isVariableDeclarationList(node.initializer)) collectWrite(node.initializer);
    if (ts.isWithStatement(node)) dynamicScopeFiles.add(node.getSourceFile());
    if (ts.isReturnStatement(node) && node.expression || ts.isArrowFunction(node) && !ts.isBlock(node.body))
      escapes.push(ts.isReturnStatement(node) ? node.expression! : node.body as ts.Expression);
    if (ts.isYieldExpression(node) && node.expression) escapes.push(node.expression);
    // A thrown or awaited provider value can be aliased outside the modeled
    // lexical path (handler/thenable resolution); do not forward its authority.
    if (ts.isThrowStatement(node)) escapes.push(node.expression);
    if (ts.isAwaitExpression(node)) escapes.push(node.expression);
    if(ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)){
      const access=member(node);
      if(!access || access.member === "__proto__" || access.member === "constructor" || access.member === "prototype")
        opaqueReceiverReads.push(node.expression);
    }
    if (ts.isNewExpression(node)) for(const arg of node.arguments ?? []) escapes.push(ts.isSpreadElement(arg)?arg.expression:arg);
    if (ts.isTaggedTemplateExpression(node) && ts.isTemplateExpression(node.template))
      for(const span of node.template.templateSpans) escapes.push(span.expression);
    if (ts.isPropertyAssignment(node)) escapes.push(node.initializer);
    if (ts.isShorthandPropertyAssignment(node)) escapes.push(node.name);
    if (ts.isArrayLiteralExpression(node)) for (const element of node.elements) escapes.push(ts.isSpreadElement(element) ? element.expression : element);
    if (ts.isExportAssignment(node)) escapes.push(node.expression);
    if (ts.isVariableDeclaration(node) && node.initializer && (!ts.isVariableDeclarationList(node.parent) ||
        !(node.parent.flags & ts.NodeFlags.Const) || ts.isVariableStatement(node.parent.parent) &&
        node.parent.parent.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))) escapes.push(node.initializer);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) escapes.push(node.right);
    if (ts.isCallExpression(node)) {
      const target = unwrap(node.expression);
      const name = member(target)?.member;
      if (name && methods.has(name) || ts.isElementAccessExpression(target) && !ts.isStringLiteralLike(target.argumentExpression) ||
          ts.isPropertyAccessExpression(target) && target.questionDotToken && methods.has(target.name.text)) potential.push(node);
      // A native provider or global escaping by reference can be modified by the callee.
      for (const arg of node.arguments) escapes.push(ts.isSpreadElement(arg) ? arg.expression : arg);
    }
  }
  const directConst = (d: ts.Node): d is ts.VariableDeclaration => ts.isVariableDeclaration(d) &&
    ts.isVariableDeclarationList(d.parent) && Boolean(d.parent.flags & ts.NodeFlags.Const);
  const publicDeclaration = (node: ts.Node) => {
    let owner = node;
    if (ts.isBindingElement(owner)) owner = owner.parent.parent;
    if (ts.isVariableDeclaration(owner)) owner = owner.parent.parent;
    return ts.canHaveModifiers(owner) && Boolean(ts.getModifiers(owner)?.some(m => m.kind === ts.SyntaxKind.ExportKeyword));
  };
  const declaration = (node: ts.Identifier): ts.Declaration | undefined => {
    const binding = symbol(node);
    if (!binding || writes.has(binding) || exported.has(binding) || binding.declarations?.length !== 1) return;
    const d = binding.declarations[0];
    if (d.getSourceFile() !== node.getSourceFile() || publicDeclaration(d)) return;
    return d;
  };
  const earlier = (d: ts.Node, n: ts.Node) => {
    // Only lexical proofs; don't resolve a binding across another call/activation before its initializer.
    if (d.getEnd() > n.getStart()) return false;
    for (let p = d.parent; p; p = p.parent) {
      if (ts.isBlock(p) || ts.isSourceFile(p) || ts.isCaseBlock(p) || ts.isForStatement(p) || ts.isForOfStatement(p) || ts.isForInStatement(p))
        return ancestor(p, n);
    }
    return false;
  };
  function argument(parameter: ts.ParameterDeclaration, depth: number): ts.Expression | undefined {
    if (!step(depth) || parameter.dotDotDotToken || parameter.initializer || !ts.isIdentifier(parameter.name)) return;
    const fn = parameter.parent;
    const d = ts.isFunctionDeclaration(fn) ? fn : (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && directConst(fn.parent) ? fn.parent : undefined;
    if (!d?.name || !ts.isIdentifier(d.name) || publicDeclaration(d)) return;
    const binding = symbol(d.name);
    if (!binding || writes.has(binding) || exported.has(binding) || binding.declarations?.length !== 1) return;
    let only: ts.CallExpression | undefined;
    for (const ref of refs.get(binding) || []) {
      if (!step(depth) || ref === d.name) continue;
      const use = wrappedUse(ref), call = use.parent;
      if (!ts.isCallExpression(call) || call.expression !== use || call.questionDotToken ||
          call.arguments.some(ar => ts.isSpreadElement(ar)) || ancestor(fn, call) || only ||
          (ts.isVariableDeclaration(d) && !earlier(d, use))) return;
      only = call;
    }
    const index = fn.parameters.indexOf(parameter);
    return only && index >= 0 ? only.arguments[index] : undefined;
  }
  function fromProvider(base: Binding | undefined, name: string): Binding | undefined {
    if (base === "external-global" && name === "crypto") return "browser";
    if (base === "node-namespace" && name === "webcrypto") return "node";
    // Node exposes crypto.subtle as a public alias for crypto.webcrypto.subtle.
    // Use the same origin and mutation/escape category as the existing path.
    if (base === "node-namespace" && name === "subtle") return "node-subtle";
    if (base === "browser" && name === "subtle") return "browser-subtle";
    if (base === "node" && name === "subtle") return "node-subtle";
  }
  // A const object-binding pattern may navigate several documented provider
  // members. Defaults, rest elements, computed names, mutable/escaped roots
  // and non-object patterns cannot confer namespace authority.
  function bindingProvider(d:ts.BindingElement,use:ts.Node,depth:number): Binding|undefined {
    if(!step(depth)||d.dotDotDotToken||d.initializer||!ts.isObjectBindingPattern(d.parent))return;
    const owner=d.parent.parent;
    const name=d.propertyName?propName(d.propertyName):ts.isIdentifier(d.name)?d.name.text:undefined;
    if(!name)return;
    if(ts.isBindingElement(owner))return fromProvider(bindingProvider(owner,use,depth+1),name);
    if(directConst(owner)&&owner.initializer&&earlier(owner,use)&&!publicDeclaration(owner))
      return fromProvider(provider(owner.initializer,depth+1),name);
  }
  function provider(expression: ts.Expression, depth = 0): Binding | undefined {
    if (!step(depth)) return;
    const node = unwrap(expression);
    const access = member(node);
    if (access) return fromProvider(provider(access.base, depth + 1), access.member);
    if (ts.isCallExpression(node) && clear(node, 1) && !requireWritten && !/\.m[jt]s$/i.test(node.getSourceFile().fileName) && moduleName(node.arguments[0])) {
      const target = unwrap(node.expression);
      if (ts.isIdentifier(target) && target.text === "require" && !symbol(target)?.declarations?.length) return "node-namespace";
    }
    if (!ts.isIdentifier(node)) return;
    if (!symbol(node)?.declarations?.length && fixedGlobals.has(node.text)) {
      if(node.text === "globalThis" && scriptGlobalThis.has(node.getSourceFile())) return;
      return node.text === "crypto" ? "browser" : "external-global";
    }
    const d = declaration(node);
    if (!d) return;
    if (ts.isImportSpecifier(d) && !d.isTypeOnly && !d.parent.parent.isTypeOnly &&
        moduleName(d.parent.parent.parent.moduleSpecifier)){
      const imported=(d.propertyName ?? d.name).text;
      if(imported === "webcrypto") return "node";
      if(imported === "subtle") return "node-subtle";
    }
    if (ts.isNamespaceImport(d) || ts.isImportClause(d)) {
      const clause = ts.isNamespaceImport(d) ? d.parent : d;
      if (!clause.isTypeOnly && moduleName(clause.parent.moduleSpecifier)) return "node-namespace";
    }
    if (directConst(d) && d.initializer && earlier(d, node)) return provider(d.initializer, depth + 1);
    if(ts.isBindingElement(d))return bindingProvider(d,node,depth+1);
    // Passing the provider itself to an arbitrary consumer may mutate it; only data parameters are modeled.
  }
  function poison(receiver: ts.Expression, depth = 0) {
    if (!step(depth)) return;
    const node = unwrap(receiver);
    if (ts.isConditionalExpression(node)) { poison(node.whenTrue, depth + 1); poison(node.whenFalse, depth + 1); return; }
    if(ts.isBinaryExpression(node)){
      const op=node.operatorToken.kind;
      if(op===ts.SyntaxKind.CommaToken){poison(node.right,depth+1);return;}
      if(op===ts.SyntaxKind.AmpersandAmpersandToken || op===ts.SyntaxKind.BarBarToken || op===ts.SyntaxKind.QuestionQuestionToken){
        poison(node.left,depth+1);poison(node.right,depth+1);return;
      }
    }
    if(ts.isCommaListExpression(node) && node.elements.length){poison(node.elements[node.elements.length-1],depth+1);return;}
    const binding = provider(node);
    if (binding === "external-global" || binding === "browser" || binding === "browser-subtle") poisoned.add("browser");
    if (binding === "node-namespace" || binding === "node" || binding === "node-subtle") poisoned.add("node");
  }
  for (const receiver of propertyWrites) poison(receiver);
  for (const receiver of escapes) poison(receiver);
  // A dynamic member or prototype/constructor path on an admitted subtle
  // receiver may expose a mutable object outside the closed lexical model.
  // Do not resolve or evaluate that member. Ordinary known methods remain safe.
  for(const receiver of opaqueReceiverReads){
    const binding=provider(receiver);
    if(binding === "node-subtle" || binding === "browser-subtle") poison(receiver);
  }
  function method(node: ts.CallExpression): Method | undefined {
    if (node.questionDotToken || dynamicScopeFiles.has(node.getSourceFile())) return;
    const access = member(unwrap(node.expression));
    if (!access || !methods.has(access.member)) return;
    const binding = provider(access.base);
    if (binding === "browser-subtle" && !poisoned.has("browser") || binding === "node-subtle" && !poisoned.has("node"))
      return access.member as Method;
  }
  // Resolve only closed constant/dedicated-argument bindings. An escape or in-place write invalidates the classification.
  function safeBinding(d: ts.VariableDeclaration, depth: number): boolean {
    if (!step(depth) || !ts.isIdentifier(d.name)) return false;
    const binding = symbol(d.name);
    if (!binding || writes.has(binding) || exported.has(binding) || publicDeclaration(d)) return false;
    for (const ref of refs.get(binding) || []) {
      if (ref === d.name) continue;
      if (!step(depth) || !safeUse(ref, depth + 1)) return false;
    }
    return true;
  }
  function safeUse(node: ts.Node, depth: number): boolean {
    if (!step(depth)) return false;
    const use = wrappedUse(node), owner = use.parent;
    if (directConst(owner) && owner.initializer === use) return safeBinding(owner, depth + 1);
    if (ts.isPropertyAssignment(owner) && owner.initializer === use || ts.isShorthandPropertyAssignment(owner) && owner.name === use || ts.isSpreadAssignment(owner))
      return safeUse(owner.parent, depth + 1);
    if (ts.isCallExpression(owner) && owner.arguments.some(a => a === use)) {
      if (method(owner)) return true;
      const target = unwrap(owner.expression);
      const d = ts.isIdentifier(target) ? declaration(target) : undefined;
      const fn = d && ts.isFunctionDeclaration(d) ? d : d && directConst(d) ? d.initializer : undefined;
      if (fn && (ts.isFunctionDeclaration(fn) || ts.isFunctionExpression(fn) || ts.isArrowFunction(fn))) {
        const parameter = fn.parameters[owner.arguments.findIndex(a => a === use)];
        if (!parameter || argument(parameter, depth + 1) !== use || !ts.isIdentifier(parameter.name)) return false;
        const binding = symbol(parameter.name);
        return Boolean(binding && !writes.has(binding) && (refs.get(binding) || []).every(ref => ref === parameter.name || safeUse(ref, depth + 1)));
      }
    }
    return false;
  }
  function chase(node: ts.Identifier, depth: number): ts.Expression | undefined {
    if (!step(depth)) return;
    const d = declaration(node);
    if (d && directConst(d) && d.initializer && earlier(d, node) && safeBinding(d, depth + 1)) return d.initializer;
    if (d && ts.isParameter(d)) {
      const binding = symbol(node);
      if (binding && (refs.get(binding) || []).every(ref => ref === d.name || safeUse(ref, depth + 1))) return argument(d, depth + 1);
    }
  }
  function dictionary(expression: ts.Expression, depth = 0): Dict | undefined {
    if (!step(depth)) return;
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) {
      const input = chase(node, depth + 1);
      if (input) return dictionary(input, depth + 1);
    }
    if (!ts.isObjectLiteralExpression(node) || node.properties.length > 24) return;
    const map: Dict = new Map();
    for (const p of node.properties) {
      if (ts.isSpreadAssignment(p)) {
        const other = dictionary(p.expression, depth + 1);
        if (!other) return;
        for (const [name, value] of other) map.set(name, value);
      } else if (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) && !p.objectAssignmentInitializer) {
        const name = propName(p.name);
        if (!name || name === "__proto__") return;
        map.set(name, ts.isPropertyAssignment(p) ? p.initializer : p.name);
      } else return;
      if (map.size > 24) return;
    }
    return map;
  }
  function primitive(expression: ts.Expression | undefined, depth = 0): string | number | undefined {
    if (!expression || !step(depth)) return;
    const node = unwrap(expression);
    if (ts.isStringLiteralLike(node) && node.text.length <= 32) return node.text;
    if (ts.isNumericLiteral(node) && safeNumber(Number(node.text), 4096)) return Number(node.text);
    if (ts.isIdentifier(node)) {
      // Primitive constants cannot be changed by object escape. The checker still rejects written or shadowed bindings.
      const d = declaration(node);
      if (d && directConst(d) && d.initializer && earlier(d, node) && !ts.isObjectLiteralExpression(unwrap(d.initializer)))
        return primitive(d.initializer, depth + 1);
      if (d && ts.isParameter(d)) return primitive(argument(d, depth + 1), depth + 1);
    }
  }
  const undef = (expression: ts.Expression) => { const n = unwrap(expression); return ts.isIdentifier(n) && n.text === "undefined" && !symbol(n)?.declarations?.length; };
  function sizeOfArray(input: ts.Expression | undefined): number | undefined {
    if (!input) return;
    const n = unwrap(input);
    if (ts.isArrayLiteralExpression(n) && n.elements.length <= 256 && n.elements.every(e => ts.isNumericLiteral(e) && safeNumber(Number(e.text), 255)))
      return n.elements.length;
  }
  function byteInput(expression: ts.Expression | undefined, asKey: boolean, depth = 0): Bytes {
    const unknown: Bytes = { source: "unknown" };
    if (!expression || !step(depth)) return unknown;
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) {
      const d = declaration(node);
      const value = chase(node, depth + 1);
      if (value) {
        const resolved = byteInput(value, asKey, depth + 1);
        if (resolved.source !== "unknown" && !resolved.identity && d && directConst(d)) resolved.identity = d;
        return resolved;
      }
      // Mutable/local declarations may have escaped. Only unresolved or untouched parameter inputs are caller-supplied.
      if (!symbol(node)?.declarations?.length || d && ts.isParameter(d)) return { source: "caller-supplied" };
      return unknown;
    }
    if (ts.isAwaitExpression(node) && asKey) {
      const call = unwrap(node.expression);
      if (ts.isCallExpression(call)) {
        const op = method(call);
        if (op === "generateKey" && clear(call, 3) || op === "importKey" && clear(call, 5)) {
          const algorithm = call.arguments[op === "generateKey" ? 0 : 2];
          const opts = dictionary(algorithm);
          const name = primitive(opts?.get("name") ?? algorithm);
          if (typeof name !== "string" || !aesModes.has(name.toUpperCase())) return unknown;
          if (op === "generateKey") {
            const length = primitive(opts?.get("length"));
            return { source: "generated", ...(typeof length === "number" && keyLengths.has(length) ? { bits: length } : {}) };
          }
          return primitive(call.arguments[0]) === "raw" ? byteInput(call.arguments[1], false, depth + 1) : unknown;
        }
      }
      return unknown;
    }
    if (asKey) return unknown; // Web Crypto requires a CryptoKey, not raw bytes.
    if (ts.isNewExpression(node)) {
      const target = unwrap(node.expression);
      if (ts.isIdentifier(target) && target.text === "Uint8Array" && !symbol(target)?.declarations?.length && !mutatedBuiltins.has("Uint8Array") && node.arguments?.length === 1) {
        const input = node.arguments[0], size = sizeOfArray(input), count = primitive(input);
        if (size !== undefined) return { source: "literal", bytes: size };
        if (typeof count === "number" && safeNumber(count, 256)) return { source: "deterministic", bytes: count };
      }
    }
    if (ts.isCallExpression(node)) {
      const access = member(unwrap(node.expression));
      if (!access || !clear(node, 1)) return unknown;
      const origin = provider(access.base);
      if (access.member === "getRandomValues" && (origin === "browser" || origin === "node") && !poisoned.has(origin)) {
        // Fresh draws: only recognize the newly allocated inline buffer, not a mutation of a shared captured buffer.
        if (ts.isNewExpression(unwrap(node.arguments[0]))) {
          const target = byteInput(node.arguments[0], false, depth + 1);
          if (target.bytes !== undefined && target.bytes > 0) return { source: "random", bytes: target.bytes };
        }
      }
      if (access.member === "from") {
        const target = unwrap(access.base);
        if (ts.isIdentifier(target) && target.text === "Buffer" && !symbol(target)?.declarations?.length && !mutatedBuiltins.has("Buffer")) {
          const bytes = sizeOfArray(node.arguments[0]);
          if (bytes !== undefined) return { source: "literal", bytes };
        }
      }
    }
    return unknown;
  }
  const knownDigest = (expression: ts.Expression | undefined): "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | undefined => {
    if(!expression)return;
    const opts=dictionary(expression), value=primitive(opts?.get("name")??expression);
    if(typeof value!=="string")return;
    const upper=value.toUpperCase();
    return upper==="SHA-1"||upper==="SHA-256"||upper==="SHA-384"||upper==="SHA-512"?upper:undefined;
  };
  const hmacDigest = (expression:ts.Expression): "SHA-256" | "SHA-512" | undefined => {
    const opts=dictionary(expression);
    if(!opts||typeof primitive(opts.get("name"))!=="string"||String(primitive(opts.get("name"))).toUpperCase()!=="HMAC")return;
    const digest=knownDigest(opts.get("hash"));return digest==="SHA-256"||digest==="SHA-512"?digest:undefined;
  };
  const providerAt = (call:ts.CallExpression) => {
    const access=member(unwrap(call.expression));
    return access&&provider(access.base);
  };
  // Only a closed, earlier, unescaped constant alias chain and an explicitly
  // awaited provider-bound HMAC key generator can establish the key's digest.
  // A CryptoKey type, runtime value, unawaited promise, imported key or unknown
  // receiver alone is never sufficient authority.
  function hmacKey(expression:ts.Expression,depth=0): {digest:"SHA-256"|"SHA-512";keyNode:ts.CallExpression;origin:Binding}|undefined {
    if(!step(depth))return;
    const n=unwrap(expression);
    if(ts.isIdentifier(n)){
      const d=declaration(n);
      if(!d||!directConst(d)||!d.initializer||!earlier(d,n)||!safeBinding(d,depth+1))return;
      return hmacKey(d.initializer,depth+1);
    }
    if(!ts.isAwaitExpression(n))return;
    const call=unwrap(n.expression);
    if(!ts.isCallExpression(call)||method(call)!=="generateKey"||!clear(call,3))return;
    const digest=hmacDigest(call.arguments[0]),origin=providerAt(call);
    if(digest&&(origin==="node-subtle"||origin==="browser-subtle"))return {digest,keyNode:call,origin};
  }
  const observations: (WebCryptoAesObservation|WebCryptoDigestObservation)[] = [];
  const repeated = new Map<ts.Node, Map<ts.Node, Map<ts.Node, Map<string, WebCryptoAesObservation>>>>();
  for (const node of potential.sort((a,b) => a.pos - b.pos)) {
    if (!step(0)) break;
    const op = method(node);
    if (!op) {
      const target = unwrap(node.expression);
      if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
        const origin = provider(target.expression);
        if (origin === "browser-subtle" && !poisoned.has("browser") || origin === "node-subtle" && !poisoned.has("node")) skipped?.("unsupported");
      }
      continue;
    }
    const conditional=isConditional(node);
    if(op==="digest"){
      if(!clear(node,2)){skipped?.("unsupported");continue;}
      const digest=knownDigest(node.arguments[0]);
      if(!digest){skipped?.("unsupported");continue;}
      observations.push({node,callee:"webcrypto.subtle.digest",digest,hmac:false,...(conditional?{conditional:true}:{})});
      continue;
    }
    if(op==="sign"||op==="verify"){
      if(!clear(node,op==="sign"?3:4)){skipped?.("unsupported");continue;}
      const algorithm=node.arguments[0], opts=dictionary(algorithm), name=primitive(opts?.get("name")??algorithm);
      if(typeof name!=="string"||name.toUpperCase()!=="HMAC")continue;
      const key=hmacKey(node.arguments[1]);
      if(!key||key.origin!==providerAt(node)){skipped?.("unsupported");continue;}
      observations.push({node,callee:`webcrypto.subtle.${op}`,digest:key.digest,hmac:true,keyNode:key.keyNode,
        operation:op==="sign"?"signing":"verification",...(conditional?{conditional:true}:{})});
      continue;
    }
    if(op==="generateKey"&&clear(node,3)){
      const digest=hmacDigest(node.arguments[0]);
      if(digest){
        observations.push({node,callee:"webcrypto.subtle.generateKey",digest,hmac:true,operation:"symmetric-key-generation",...(conditional?{conditional:true}:{})});
        continue;
      }
    }
    if (!clear(node, op === "importKey" ? 5 : 3)) { skipped?.("unsupported"); continue; }
    const operationCall = op === "encrypt" || op === "decrypt";
    const algorithm = node.arguments[op === "importKey" ? 2 : 0];
    const opts = dictionary(algorithm);
    const algoName = primitive(opts?.get("name") ?? algorithm);
    if (typeof algoName !== "string") { skipped?.("unsupported"); continue; }
    const mode = aesModes.get(algoName.toUpperCase());
    if (!mode) { if (algoName.toUpperCase().startsWith("AES")) skipped?.("unsupported"); continue; }
    const direction = operationCall ? op : "unknown";
    const gcm = mode === "GCM", cbc = mode === "CBC", ctr = mode === "CTR";
    const role = operationCall ? op : op === "importKey" ? "key-import" : "key-generate";
    const key: Bytes = operationCall ? byteInput(node.arguments[1], true) : op === "generateKey" ? { source: "generated" } :
      primitive(node.arguments[0]) === "raw" ? byteInput(node.arguments[1], false) : { source: "unknown" };
    const inputName = ctr ? "counter" : "iv";
    const inputExpression = operationCall ? opts?.get(inputName) : undefined;
    const input = byteInput(inputExpression, false);
    const counterLength = operationCall && ctr ? primitive(opts?.get("length")) : undefined;
    const tagLength = operationCall && gcm && opts ? (opts.has("tagLength") ? primitive(opts.get("tagLength")) : 128) : undefined;
    const configLength = op === "generateKey" ? primitive(opts?.get("length")) : key.bits;
    const counterLengthBits = typeof counterLength === "number" && counterLength >= 1 && counterLength <= 128 ? counterLength : undefined;
    const tagLengthBits = typeof tagLength === "number" && tagLengths.has(tagLength) ? tagLength : undefined;
    const configuredKeyBits = typeof configLength === "number" && keyLengths.has(configLength) ? configLength : undefined;
    const supplied = !operationCall ? "not-applicable" : !opts ? "unknown" : !inputExpression || undef(inputExpression) ? "omitted" : "supplied";
    const invalidInput = (expr: ts.Expression) => {
      const n = unwrap(expr);
      return undef(n) || ts.isLiteralExpression(n) || n.kind === ts.SyntaxKind.NullKeyword ||
        n.kind === ts.SyntaxKind.TrueKeyword || n.kind === ts.SyntaxKind.FalseKeyword || ts.isArrayLiteralExpression(n);
    };
    const hasCombinedShape = gcm && operationCall && supplied === "supplied" && tagLengthBits !== undefined &&
      input.bytes !== 0 && inputExpression !== undefined && !invalidInput(inputExpression) && !invalidInput(node.arguments[1]);
    const aad = gcm && operationCall && opts ? opts.get("additionalData") : undefined;
    const evidence: AesEvidence = {
      version: "aes-static-1", provider: "web-crypto", mode, role, direction,
      keySource: key.source, ivSource: operationCall && cbc ? input.source : "not-applicable",
      nonceSource: operationCall && gcm ? input.source : "not-applicable", counterSource: operationCall && ctr ? input.source : "not-applicable",
      authentication: hasCombinedShape ? direction === "encrypt" ? "appended-tag" : "verify-attempt" : operationCall && gcm ? "unknown" : "not-applicable",
      tagFormat: hasCombinedShape ? "appended" : operationCall && gcm ? "unknown" : "not-applicable", reasons: [],
      ...(operationCall && cbc ? { ivArgument: supplied, ...(input.bytes !== undefined ? { ivBytes: input.bytes } : {}) } : {}),
      ...(operationCall && gcm ? { nonceArgument: supplied, ...(input.bytes !== undefined ? { nonceBytes: input.bytes } : {}) } : {}),
      ...(operationCall && ctr ? { counterArgument: supplied, counterKind: input.bytes === 16 ? "full-block" as const : "unknown" as const } : {}),
      ...(gcm && operationCall && opts ? { aadSupplied: Boolean(aad && !undef(aad)) } : {}),
      ...(tagLengthBits !== undefined ? { tagLengthBits } : {}), ...(counterLengthBits !== undefined ? { counterLengthBits } : {}),
      ...(configuredKeyBits !== undefined ? { configuredKeyBits } : {}),
      ...(key.bytes !== undefined ? { keyBytes: key.bytes } : {}),
    };
    if (key.source === "literal") evidence.reasons.push("literal-key");
    if (operationCall && !gcm) evidence.reasons.push("mode-review");
    if (op === "encrypt" && (supplied !== "supplied" || input.source !== "random" || ctr)) evidence.reasons.push("input-handling");
    if (op === "decrypt" && gcm && !hasCombinedShape) evidence.reasons.push("authentication-review");
    const observation: WebCryptoAesObservation = { node, callee: `webcrypto.subtle.${op}`,
      operation: op === "encrypt" ? "encryption" : op === "decrypt" ? "decryption" : op === "generateKey" ? "symmetric-key-generation" : "aead-configuration",
      evidence, ...(conditional ? { conditional: true } : {}) };
    observations.push(observation);
    const knownKey = key.source === "generated" ? configuredKeyBits !== undefined :
      key.bytes !== undefined && keyLengths.has(key.bytes * 8) && ["random", "literal", "deterministic"].includes(key.source);
    if (op === "encrypt" && !conditional && knownKey && key.identity && input.identity && supplied === "supplied" &&
        (gcm && hasCombinedShape && input.bytes !== undefined || cbc && input.bytes === 16 || ctr && input.bytes === 16 && counterLengthBits !== undefined)) {
      const scope = bodyScope(node);
      const keys = repeated.get(scope) ?? new Map(); repeated.set(scope, keys);
      const inputs = keys.get(key.identity) ?? new Map(); keys.set(key.identity, inputs);
      const modes = inputs.get(input.identity) ?? new Map(); inputs.set(input.identity, modes);
      const signature = `${mode}:${counterLengthBits ?? ""}`;
      const existing = modes.get(signature);
      if (existing) {
        if (!existing.evidence.reasons.includes("possible-reuse")) existing.evidence.reasons.push("possible-reuse");
        evidence.reasons.push("possible-reuse");
      } else modes.set(signature, observation);
    }
  }
  isolationRisk?.(limited || requireWritten || poisoned.size>0 || mutatedBuiltins.size>0);
  if (limited) { skipped?.("limit"); return []; }
  return observations;
}
