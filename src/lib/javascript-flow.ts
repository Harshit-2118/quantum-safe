// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import {analyzeKdf,type KdfInput} from "./kdf-parameters";
import type { JavaScriptGraph, ExportTarget, ModuleIssue } from "./javascript-project-graph";
import { AES_API_RULE, SHA384_API_RULE, HMAC_SHA256_API_RULE, HMAC_SHA384_API_RULE, HMAC_SHA512_API_RULE, DETECTION_RULES, type Finding } from "./crypto-rules";
import { classifyNodeApi, isNodeAdaptableCallback, nodeDigestParameterIndex, isInventoryRule, API_REVIEW_REASON, type CryptoOperation } from "./crypto-api";
import { AES_EVIDENCE_VERSION, AES_MAX_OBSERVED_BYTES, aesReviewReason, type AesEvidence } from "./aes-evidence";
import { analyzeWebCryptoAes } from "./javascript-aes-web";


export type BoundJavaScriptSourceSite = {ordinal:number;line:number;column:number};
export type BoundJavaScriptCallerSite = {ordinal:number;callers:{line:number;column:number;path?:string}[]};
export type JavaScriptFlowSummary = { resolvedCalls: number; unresolvedCalls: number;
  interproceduralCalls: number; skippedCalls: Record<string, number>; limitReached: boolean;
  project?: { hash: string; modules: number; issues: ModuleIssue[]; incomplete: boolean; countersScope: string; aggregate?: {resolvedCalls:number;unresolvedCalls:number;interproceduralCalls:number;skippedCalls:Record<string,number>;limitReached:boolean} } };
type Trace = { line: number; kind: string; path?: string; column?: number };
type Fn = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
type Edge = { line: number; functionLine: number; path?: string; functionPath?: string };
type Frame = { fn: Fn; env: Map<ts.Symbol, Value | undefined>; chain: Edge[]; history: Edge[][];
  parent?: Frame; callerCoordinates?: BoundJavaScriptCallerSite["callers"]; rooted:boolean; invalid: boolean; conditional: boolean };
type AesMaterial = { source: AesEvidence["keySource"]; bytes?: number; identity?: ts.Node };
type NodeAesContext = { at: ts.CallExpression; evidence: AesEvidence; key?: AesMaterial; input?: AesMaterial; traces: Trace[] };
type Value = { adaptedCallback?: boolean; aesContext?: NodeAesContext; options?: Map<string,(Value|undefined)[]>; record?: Map<string,Value|undefined>; kind: "readonly-record" | "aes-cipher" | "kdf-options" | "integer" | "promisifier" | "util-namespace" | "namespace" | "callee" | "literal" | "function" | "module"; text: string; evidence: Trace[];
  fn?: Fn; closure?: Frame; chains?: Edge[][]; conditional?: boolean };
const APIS = new Set(["pbkdf2","pbkdf2Sync","scrypt","scryptSync","hkdf","hkdfSync","createHash", "createHmac", "hash","generateKeyPair","generateKeyPairSync",
  "createCipheriv","createDecipheriv","randomBytes","createSign","createVerify","sign","verify"]);
// Signature callback overloads are a binder-local authority with their own
// exact arity guard. Keep the legacy shared callback classifier unchanged.
const isSignatureCallback = (callee:string) => callee==="sign" || callee==="verify";
const isReviewedNodeCallback = (callee:string) => isNodeAdaptableCallback(callee) || isSignatureCallback(callee);
const HASHES: Record<string, string> = { md5: "MD5", sha1: "SHA-1", "sha-1": "SHA-1", sha224: "SHA-224", "sha-224": "SHA-224",
  sha256: "SHA-256", "sha-256": "SHA-256", sha384:"SHA-384","sha-384":"SHA-384", sha512: "SHA-512", "sha-512": "SHA-512", "sha3-224": "SHA3-224",
  ripemd160: "RIPEMD-160", "ripemd-160": "RIPEMD-160" };
const typeScriptInstantiation = (node:ts.Node): node is ts.ExpressionWithTypeArguments =>
  ts.isExpressionWithTypeArguments(node)&&/\.(?:[cm]?ts|tsx)$/i.test(node.getSourceFile().fileName);
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) ||
    typeScriptInstantiation(node)) node = node.expression;
  return node;
};

/** Single-file binding evidence only. Host never reads, imports or executes project files. */
export function analyzeJavaScript(source: ts.SourceFile, findings: Finding[], analyzerVersion: string, project?: JavaScriptGraph, inspectScaleIsolation=false) {
  const summary: JavaScriptFlowSummary = { resolvedCalls: 0, unresolvedCalls: 0,
    interproceduralCalls: 0, skippedCalls: {}, limitReached: false };
  const perFile=new Map((project?.sources || [source]).map(file=>[file.fileName, {resolvedCalls:0,unresolvedCalls:0,interproceduralCalls:0,skippedCalls:{} as Record<string,number>,limitReached:false}]));
  let accountingFile=source.fileName;
  const count=(field:"unresolvedCalls"|"interproceduralCalls",node:ts.Node)=>{summary[field]++;perFile.get(node.getSourceFile().fileName)![field]++;};
  const scale = project ? Math.min(project.sources.length, 4) : 1;
  let moduleObjectsUnsafe = false;
  const skip = (reason: string) => {
    summary.skippedCalls[reason] = (summary.skippedCalls[reason] || 0) + 1;
    const local=perFile.get(accountingFile);if(local) local.skippedCalls[reason]=(local.skippedCalls[reason]||0)+1;
  };
  const host: ts.CompilerHost = {
    getSourceFile: name => name === source.fileName ? source : undefined,
    getDefaultLibFileName: () => "", writeFile: () => {}, getCurrentDirectory: () => "",
    getDirectories: () => [], fileExists: name => name === source.fileName,
    readFile: () => undefined, getCanonicalFileName: name => name, useCaseSensitiveFileNames: () => true,
    getNewLine: () => "\n",
  };
  const checker = project?.checker || ts.createProgram([source.fileName], { noLib: true, noResolve: true,
    allowJs: true, target: ts.ScriptTarget.Latest }, host).getTypeChecker();
  const symbol = (node: ts.Node) => ts.isIdentifier(node) && ts.isShorthandPropertyAssignment(node.parent)
    ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
  // Direct or comma-selected unbound eval can mutate global/provider state.
  // Do not mistake an ordinary lexical binding named eval for the builtin.
  const callsUnboundEval=(expression:ts.Expression):boolean=>{
    let node=unwrap(expression);
    for(let depth=0;depth<20;depth++){
      if(ts.isBinaryExpression(node)&&node.operatorToken.kind===ts.SyntaxKind.CommaToken)node=unwrap(node.right);
      else if(ts.isCommaListExpression(node)&&node.elements.length)node=unwrap(node.elements[node.elements.length-1]);
      else return ts.isIdentifier(node)&&node.text==="eval"&&!symbol(node)?.declarations?.length;
    }
    return false;
  };
  const nodes: ts.Node[] = [], pending: ts.Node[] = project ? [...project.sources] : [source];
  while (pending.length) {
    const node = pending.pop()!;
    nodes.push(node);
    if (nodes.length > 50000 * scale) { summary.limitReached = true; skip("node-limit"); return { findings, summary, boundSourceSites:[] as BoundJavaScriptSourceSite[], boundCallerSites:[] as BoundJavaScriptCallerSite[] }; }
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
  const runtimeDeclarations = (binding:ts.Symbol) => (binding.declarations||[]).filter(d=>!ts.isTypeAliasDeclaration(d)&&!ts.isInterfaceDeclaration(d));
  // TS external import-equals is runtime syntax, not an arbitrary require()
  // call. A competing value binding/assignment to require is conservatively
  // unsupported, even if that binding is nested.
  const requireShadowFiles=new Set<string>();
  for(const node of nodes) if(ts.isVariableDeclaration(node)||ts.isBindingElement(node)||ts.isParameter(node)||
    ts.isFunctionDeclaration(node)||ts.isClassDeclaration(node)||ts.isEnumDeclaration(node)||
    ts.isImportSpecifier(node)||ts.isImportClause(node)||ts.isNamespaceImport(node)||ts.isImportEqualsDeclaration(node)) {
    const name=node.name;
    if(name&&ts.isIdentifier(name)&&name.text==="require")requireShadowFiles.add(node.getSourceFile().fileName);
  }
  const trace = (node: ts.Node, kind: string): Trace => ({ line: node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1, kind,
    ...(project ? {path:node.getSourceFile().fileName} : {}) });
  const moduleName = (node: ts.Node) => ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) &&
    ["crypto", "node:crypto"].includes(node.moduleSpecifier.text);
  const utilModule = (node: ts.Node) => ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) &&
    ["util","node:util"].includes(node.moduleSpecifier.text);
  const commonJsImportEqualsCache=new WeakMap<ts.ImportEqualsDeclaration,string|null>();
  const localImportEquals=(declaration:ts.ImportEqualsDeclaration,name:string):Value|undefined=>{
    const file=declaration.getSourceFile();
    if(!project||file.isDeclarationFile||!/\.(?:[cm]?ts|tsx)$/.test(file.fileName)||!name.startsWith(".")||
       declaration.isTypeOnly||declaration.modifiers?.some(m=>m.kind===ts.SyntaxKind.DeclareKeyword))return;
    if(!commonJsImportEqualsCache.has(declaration)){
      commonJsImportEqualsCache.set(declaration,null);
      const target=project.resolve(declaration.getSourceFile().fileName,name),binding=symbol(declaration.name);
      if(!target||!project.commonJs(target)||!binding||binding.declarations?.length!==1)return;
      // A TS runtime import-equals is another consumer of the same CJS
      // module object as literal require. Even if a receiver cannot be used
      // for definite attribution, a proved escape must invalidate competing
      // consumers instead of silently treating the import as erased.
      const refs=literalReferences(binding);
      const exportedOrNested=!ts.isSourceFile(declaration.parent)||declaration.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword);
      let safe=!exportedOrNested&&!writes.has(binding)&&!literalMutatedBindings.has(binding)&&refs.length<=64&&!summary.limitReached;
      for(const ref of refs){
        if(!safe)break;
        if(++resolutions>100000*scale){summary.limitReached=true;safe=false;break;}
        if(ref===declaration.name)continue;
        if(!ts.isIdentifier(ref)){safe=false;break;}
        let use:ts.Node=ref;
        while(use.parent&&harmlessWrapper(use.parent,use))use=use.parent;
        const key=literalAccessKey(use.parent,use);
        const exported=key!==undefined&&!['__proto__','prototype','constructor'].includes(key)?project.exported(target,key):undefined;
        if(!exported||exported.unresolved){safe=false;break;}
      }
      if(!safe){moduleObjectsUnsafe=true;return;}
      commonJsImportEqualsCache.set(declaration,target);
    }
    const target=commonJsImportEqualsCache.get(declaration);
    if(target&&/\.cts$/.test(file.fileName)&&!requireWritten&&!requireShadowFiles.has(file.fileName)&&
       !moduleObjectsUnsafe&&!project.issues.length)
      return {kind:"module",text:target,evidence:[trace(declaration,"commonjs-module-import")]};
  };
  const importValue = (declaration: ts.Declaration): Value | undefined => {
    if(ts.isImportEqualsDeclaration(declaration) && !declaration.isTypeOnly &&
      ts.isSourceFile(declaration.parent) && /\.(?:ts|cts)$/i.test(declaration.getSourceFile().fileName) &&
      !declaration.getSourceFile().isDeclarationFile && !requireWritten && !requireShadowFiles.has(declaration.getSourceFile().fileName) &&
      !declaration.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword||m.kind===ts.SyntaxKind.DeclareKeyword) &&
      ts.isExternalModuleReference(declaration.moduleReference) && declaration.moduleReference.expression &&
      ts.isStringLiteral(declaration.moduleReference.expression)) {
      const name=declaration.moduleReference.expression.text;
      if(["crypto","node:crypto"].includes(name))return {kind:"namespace",text:"node:crypto",evidence:[trace(declaration,"import")]};
      return localImportEquals(declaration,name);
    }
    if (ts.isImportSpecifier(declaration)) {
      const clause = declaration.parent.parent;
      const name = (declaration.propertyName || declaration.name).text;
      if (!declaration.isTypeOnly && !clause.isTypeOnly && name === "promisify" &&
        ts.isStringLiteral(clause.parent.moduleSpecifier) && ["util","node:util"].includes(clause.parent.moduleSpecifier.text))
        return {kind:"promisifier",text:"node:util.promisify",evidence:[trace(declaration,"import")]};
      if (!declaration.isTypeOnly && !clause.isTypeOnly && moduleName(clause.parent) && APIS.has(name))
        return { kind: "callee", text: name, evidence: [trace(declaration, "import")] };
      if (!declaration.isTypeOnly && !clause.isTypeOnly && project && ts.isStringLiteral(clause.parent.moduleSpecifier)) {
        const file=project.resolve(declaration.getSourceFile().fileName,clause.parent.moduleSpecifier.text);
        const value=file && resolveTarget(project.exported(file,name));
        if(value) return {...value,evidence:[...value.evidence,trace(declaration,"module-import")].slice(-16)};
      }
    }
    if (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
      const clause = ts.isNamespaceImport(declaration) ? declaration.parent : declaration;
      if (!clause.isTypeOnly && utilModule(clause.parent))
        return {kind:"util-namespace",text:"node:util",evidence:[trace(declaration,"import")]};
      if (!clause.isTypeOnly && moduleName(clause.parent))
        return { kind: "namespace", text: "node:crypto", evidence: [trace(declaration, "import")] };
      if (!clause.isTypeOnly && project && ts.isStringLiteral(clause.parent.moduleSpecifier)) {
        const file=project.resolve(declaration.getSourceFile().fileName,clause.parent.moduleSpecifier.text);
        if(file && !moduleObjectsUnsafe) {
          const value=ts.isNamespaceImport(declaration) ? {kind:"module" as const,text:file,evidence:[] as Trace[]} : resolveTarget(project.exported(file,"default"));
          if(value) return {...value,evidence:[...value.evidence,trace(declaration,"module-import")].slice(-16)};
        }
      }
    }
  };
  const conditionalDeclaration = (node: ts.Node) => {
    for (let parent = node.parent; parent && !ts.isSourceFile(parent); parent = parent.parent) {
      if (ts.isIfStatement(parent) || ts.isSwitchStatement(parent) || ts.isIterationStatement(parent, false) ||
        ts.isTryStatement(parent) || ts.isConditionalExpression(parent)) return true;
    }
    return false;
  };
  // Bounded TS literal containers. A const assertion (or const enum) is
  // not a runtime freeze. Require a local, ordered, unexported declaration
  // and prove every reference is an own literal member read; mutation,
  // escape, merging, ambient declarations, overlapping type/value identity,
  // dynamic keys and getters/spreads stay unknown. Never inspect checker
  // constant values or infer runtime properties from a type annotation.
  type LiteralMember = {kind:"literal";text:string;node:ts.Expression}|{kind:"callee"|"local-function"|"unknown";node:ts.Expression};
  type LiteralContainer = {declaration:ts.Declaration; members:Map<string,LiteralMember>; aliases:Set<ts.Symbol>; conditional:boolean};
  const literalContainers=new Map<ts.Symbol,LiteralContainer|null>();
  const dynamicScopeFiles=new Set<string>();
  for(const node of nodes){
    const callee=ts.isCallExpression(node)?unwrap(node.expression):undefined;
    if(ts.isWithStatement(node)||callee&&callsUnboundEval(callee))
      dynamicScopeFiles.add(node.getSourceFile().fileName);
  }
  // Ordinary TS enum emission assigns into an object. If the source touches
  // Object.prototype, inherited setters may intercept those assignments.
  // Explicit top-level literal object own properties do not use that path.
  const prototypeTouchedFiles=new Set<string>();
  for(const node of nodes)if(ts.isPropertyAccessExpression(node)||ts.isElementAccessExpression(node)){
    const key=ts.isPropertyAccessExpression(node)?node.name.text:
      node.argumentExpression&&ts.isStringLiteralLike(unwrap(node.argumentExpression))?(unwrap(node.argumentExpression) as ts.StringLiteralLike).text:undefined;
    if(key!=="prototype")continue;
    const base=unwrap(node.expression);
    if(ts.isIdentifier(base)&&base.text==="Object"||
      ts.isPropertyAccessExpression(base)&&ts.isIdentifier(base.expression)&&base.expression.text==="globalThis"&&base.name.text==="Object"||
      ts.isElementAccessExpression(base)&&ts.isIdentifier(base.expression)&&base.expression.text==="globalThis"&&base.argumentExpression&&ts.isStringLiteralLike(base.argumentExpression)&&base.argumentExpression.text==="Object")
      prototypeTouchedFiles.add(node.getSourceFile().fileName);
  }
  const literalMutatedBindings=new Set<ts.Symbol>();
  for(const mutation of mutations){const n=unwrap(mutation);if(ts.isIdentifier(n)){const b=symbol(n);if(b)literalMutatedBindings.add(b);}}
  const literalMemberName=(name:ts.PropertyName|ts.BindingName):string|undefined=>
    ts.isIdentifier(name)||ts.isStringLiteral(name)?name.text:undefined;
  const harmlessWrapper=(parent:ts.Node,child:ts.Node):boolean=>
    (ts.isParenthesizedExpression(parent)||ts.isAsExpression(parent)||ts.isTypeAssertionExpression(parent)||
     ts.isNonNullExpression(parent)||ts.isSatisfiesExpression(parent)||typeScriptInstantiation(parent))&&parent.expression===child;
  // A computed string/index may come from a single ordered, immutable
  // top-level primitive declaration. No checker type-value conversion or
  // arbitrary (possibly effectful) computed expression is evaluated.
  const ownComputedKey=(expression:ts.Expression,allowNumber=false):string|undefined=>{
    let key=unwrap(expression);
    if(ts.isIdentifier(key)){
      const binding=symbol(key),d=binding&&runtimeDeclarations(binding);
      if(!binding||writes.has(binding)||!d||d.length!==1||dynamicScopeFiles.has(key.getSourceFile().fileName))return;
      const decl=d[0];
      if(!ts.isVariableDeclaration(decl)||!decl.initializer||!ts.isIdentifier(decl.name)||
         !ts.isVariableDeclarationList(decl.parent)||!(decl.parent.flags&ts.NodeFlags.Const)||
         !ts.isVariableStatement(decl.parent.parent)||!ts.isSourceFile(decl.parent.parent.parent)||
         decl.getSourceFile()!==key.getSourceFile()||decl.getEnd()>=key.getStart())return;
      // Textual order must not create proof through a hoisted function/class.
      for(let p=key.parent;p&&!ts.isSourceFile(p);p=p.parent)
        if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleDeclaration(p))return;
      key=unwrap(decl.initializer);
    }
    if(ts.isStringLiteralLike(key)&&key.text.length<=256)return key.text;
    if(allowNumber&&ts.isNumericLiteral(key)&&Number.isSafeInteger(Number(key.text))&&Number(key.text)>=0&&Number(key.text)<64)return String(Number(key.text));
  };
  const literalAccessKey=(access:ts.Node,base:ts.Node,allowOptional=false):string|undefined=>{
    if(ts.isPropertyAccessExpression(access)&&access.expression===base&&(allowOptional||!access.questionDotToken))return access.name.text;
    if(ts.isElementAccessExpression(access)&&access.expression===base&&(allowOptional||!access.questionDotToken)&&access.argumentExpression){
      return ownComputedKey(access.argumentExpression,true);

    }
  };
  // Narrow immutable lexical field identity. All other own fields in a
  // callable container must be inert to construct; they never grant a
  // callable claim, and using an unknown callable field rejects the proof.
  const directProviderAlias=(expression:ts.Expression):boolean=>{
    const node=unwrap(expression);
    // Direct member selection of a lexical Node namespace is equivalent to
    // a direct named import for these reviewed callable APIs. The existing
    // file-wide namespace mutation/escape audit still governs all callers.
    if(ts.isPropertyAccessExpression(node)&&!node.questionDotToken&&APIS.has(node.name.text)&&ts.isIdentifier(node.expression)){
      const b=symbol(node.expression),decls=b&&runtimeDeclarations(b);
      if(!b||writes.has(b)||!decls||decls.length!==1)return false;
      const decl=decls[0];
      if(ts.isNamespaceImport(decl))return !decl.parent.isTypeOnly&&moduleName(decl.parent.parent);
      if(ts.isImportClause(decl))return !decl.isTypeOnly&&moduleName(decl.parent);
      return false;
    }
    if(!ts.isIdentifier(node))return false;
    const binding=symbol(node);
    if(!binding||writes.has(binding))return false;
    const declarations=runtimeDeclarations(binding);
    if(declarations.length!==1||!ts.isImportSpecifier(declarations[0]))return false;
    const spec=declarations[0],clause=spec.parent.parent;
    return !spec.isTypeOnly&&!clause.isTypeOnly&&moduleName(clause.parent)&&APIS.has((spec.propertyName||spec.name).text);
  };
  // A local callable field may forward a provider through an ordinary
  // function/arrow lexical binding. The invocation audit below rejects
  // receiver-dependent, recursive, escaped and unsupported helper shapes;
  // this does not create authority for arbitrary object methods.
  const receiverFreeFunctions=new WeakMap<Fn,boolean>();
  const receiverFreeFunction=(fn:Fn):boolean=>{
    const cached=receiverFreeFunctions.get(fn);if(cached!==undefined)return cached;
    let work=0,valid=!!fn.body&&!("asteriskToken" in fn&&fn.asteriskToken);
    const inspect=(part:ts.Node)=>{
      if(!valid||++work>2048){valid=false;return;}
      if(part.kind===ts.SyntaxKind.ThisKeyword||part.kind===ts.SyntaxKind.SuperKeyword||
         ts.isIdentifier(part)&&part.text==="arguments"||ts.isMetaProperty(part)||
         ts.isAwaitExpression(part)||ts.isYieldExpression(part)){valid=false;return;}
      ts.forEachChild(part,inspect);
    };
    fn.parameters.forEach(inspect);
    if(fn.body)inspect(fn.body);
    receiverFreeFunctions.set(fn,valid);return valid;
  };
  const localFunctionSource=(expression:ts.Expression):boolean=>{
    const node=unwrap(expression);
    if(ts.isFunctionExpression(node)||ts.isArrowFunction(node))return receiverFreeFunction(node);
    if(!ts.isIdentifier(node))return false;
    const b=symbol(node),d=b&&runtimeDeclarations(b);
    if(!b||writes.has(b)||!d||d.length!==1)return false;
    const decl=d[0];
    if(ts.isFunctionDeclaration(decl))return receiverFreeFunction(decl)&&ts.isSourceFile(decl.parent)&&decl.getSourceFile()===node.getSourceFile();
    return ts.isVariableDeclaration(decl)&&!!decl.initializer&&ts.isVariableDeclarationList(decl.parent)&&
      !!(decl.parent.flags&ts.NodeFlags.Const)&&ts.isVariableStatement(decl.parent.parent)&&ts.isSourceFile(decl.parent.parent.parent)&&
      decl.getSourceFile()===node.getSourceFile()&&decl.getEnd()<node.getStart()&&
      ((fn:ts.Expression)=>((ts.isArrowFunction(fn)||ts.isFunctionExpression(fn))&&receiverFreeFunction(fn)))(unwrap(decl.initializer));
  };
  const callableField=(expression:ts.Expression)=>directProviderAlias(expression)||localFunctionSource(expression);
  // Exact lexical Object.freeze on a fresh own-data literal. A user-defined
  // freeze, accessor, namespace escape or visible write may change its return.
  // The existing container audit still proves subsequent reads and no escape;
  // a runtime freeze is not a license to trust arbitrary object expressions.
  const objectFreeze=(node:ts.CallExpression):boolean=>{
    const member=unwrap(node.expression);
    if(node.questionDotToken||node.arguments.length!==1||ts.isSpreadElement(node.arguments[0])||
       !ts.isPropertyAccessExpression(member)||member.questionDotToken||member.name.text!=="freeze")return false;
    const base=unwrap(member.expression);
    return ts.isIdentifier(base)&&base.text==="Object"&&!symbol(base)?.declarations?.length;
  };
  let freezeUnsafe: boolean|undefined;
  const objectFreezeUnsafe=()=>freezeUnsafe??=(dynamicScopeFiles.size>0||nodes.some(part=>{
    if(ts.isIdentifier(part)&&part.text==="Object"&&!symbol(part)?.declarations?.length){
      const member=part.parent;
      return !ts.isPropertyAccessExpression(member)||member.expression!==part||!ts.isCallExpression(member.parent)||
        member.parent.expression!==member||!objectFreeze(member.parent);
    }
    if(ts.isIdentifier(part)&&["globalThis","window","self","global"].includes(part.text)&&!symbol(part)?.declarations?.length){
      const owner=part.parent;
      if(ts.isPropertyAccessExpression(owner)&&owner.expression===part)return owner.name.text==="Object";
      if(ts.isElementAccessExpression(owner)&&owner.expression===part)
        return !owner.argumentExpression||!ts.isStringLiteralLike(owner.argumentExpression)||owner.argumentExpression.text==="Object";
      return true;
    }
    if(ts.isPropertyAccessExpression(part)&&["__proto__","prototype","constructor"].includes(part.name.text))return true;
    if(ts.isElementAccessExpression(part)&&part.argumentExpression&&ts.isStringLiteralLike(part.argumentExpression)&&["__proto__","prototype","constructor"].includes(part.argumentExpression.text))return true;
    return false;
  }));
  // Preserve the original exact-symbol lexical audit and traversal order,
  // but charge one whole-AST reference indexing pass instead of repeating
  // it for every independent closed container/alias.
  let literalRefs:Map<ts.Symbol,ts.Node[]>|undefined;
  const literalReferences=(binding:ts.Symbol):ts.Node[]=>{
    if(!literalRefs){
      const refs=new Map<ts.Symbol,ts.Node[]>();
      for(const ref of nodes){
        if(++resolutions>100000*scale){summary.limitReached=true;return [];}
        const key=ts.isExportSpecifier(ref)?checker.getExportSpecifierLocalTargetSymbol(ref):ts.isIdentifier(ref)?symbol(ref):undefined;
        if(!key)continue;
        const found=refs.get(key);if(found)found.push(ref);else refs.set(key,[ref]);
      }
      literalRefs=refs;
    }
    return literalRefs.get(binding)||[];
  };
  const ownDataField=(field:ts.ObjectLiteralElementLike):{name:ts.PropertyName;value:ts.Expression}|undefined=>
    ts.isPropertyAssignment(field)?{name:field.name,value:field.initializer}:
    ts.isShorthandPropertyAssignment(field)&&!field.objectAssignmentInitializer?{name:field.name,value:field.name}:undefined;
  const identicalDirectProvider=(x:ts.Expression,y:ts.Expression):boolean=>{
    if(!directProviderAlias(x)||!directProviderAlias(y))return false;
    const a=unwrap(x),b=unwrap(y);
    return ts.isIdentifier(a)&&ts.isIdentifier(b)&&symbol(a)===symbol(b)||
      ts.isPropertyAccessExpression(a)&&ts.isPropertyAccessExpression(b)&&
      a.name.text===b.name.text&&ts.isIdentifier(a.expression)&&ts.isIdentifier(b.expression)&&
      symbol(a.expression)===symbol(b.expression);
  };
  const inertOwnValue=(expression:ts.Expression):boolean=>{
    const n=unwrap(expression);
    if(callableField(n)||ts.isStringLiteralLike(n)||ts.isNumericLiteral(n)||
       [ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(n.kind)||
       ts.isArrowFunction(n)||ts.isFunctionExpression(n))return true;
    if(ts.isIdentifier(n)){
      const b=symbol(n),d=b&&runtimeDeclarations(b);
      if(!b||writes.has(b)||!d||d.length!==1)return false;
      const decl=d[0];
      return ts.isVariableDeclaration(decl)&&Boolean(decl.initializer)&&
        ts.isVariableDeclarationList(decl.parent)&&Boolean(decl.parent.flags&ts.NodeFlags.Const)&&
        ts.isVariableStatement(decl.parent.parent)&&ts.isSourceFile(decl.parent.parent.parent)&&
        decl.getSourceFile()===n.getSourceFile()&&decl.getEnd()<n.getStart()&&
        (ts.isArrowFunction(unwrap(decl.initializer!))||ts.isFunctionExpression(unwrap(decl.initializer!)));
    }
    return false;
  };
  const topConstAlias=(declaration:ts.Declaration):declaration is ts.VariableDeclaration & {name:ts.Identifier;initializer:ts.Expression}=>
    ts.isVariableDeclaration(declaration)&&ts.isIdentifier(declaration.name)&&Boolean(declaration.initializer)&&
    ts.isVariableDeclarationList(declaration.parent)&&Boolean(declaration.parent.flags&ts.NodeFlags.Const)&&
    ts.isVariableStatement(declaration.parent.parent)&&ts.isSourceFile(declaration.parent.parent.parent)&&
    !declaration.parent.parent.modifiers?.length;
  const literalContainer=(binding:ts.Symbol):LiteralContainer|undefined=>{
    if(literalContainers.has(binding))return literalContainers.get(binding)||undefined;
    if(writes.has(binding)||binding.declarations?.length!==1)return;
    const declaration=binding.declarations[0],file=declaration.getSourceFile();
    if(file.isDeclarationFile||!ts.isExternalModule(file)||dynamicScopeFiles.has(file.fileName)||!/\.[cm]?[jt]sx?$/i.test(file.fileName))return;
    let pairs:{name:ts.PropertyName|string;value:ts.Expression|undefined}[]|undefined;
    let name:ts.Identifier;
    let conditional=false, callableObject=false;
    if(ts.isEnumDeclaration(declaration)){
      if(!ts.isSourceFile(declaration.parent)||prototypeTouchedFiles.has(file.fileName)||declaration.modifiers?.some(m=>[ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.DefaultKeyword,ts.SyntaxKind.DeclareKeyword].includes(m.kind)))return;
      name=declaration.name;
      pairs=declaration.members.map(member=>({name:member.name,value:member.initializer}));
    }else if(ts.isVariableDeclaration(declaration)&&ts.isIdentifier(declaration.name)&&declaration.initializer&&
      ts.isVariableDeclarationList(declaration.parent)&&(declaration.parent.flags&ts.NodeFlags.Const)&&
      ts.isVariableStatement(declaration.parent.parent)&&ts.isSourceFile(declaration.parent.parent.parent)&&
      !declaration.parent.parent.modifiers?.some(m=>[ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.DefaultKeyword,ts.SyntaxKind.DeclareKeyword].includes(m.kind))){
      name=declaration.name;
      let expr:ts.Expression=declaration.initializer,asserted=false,typedWrapper=false;
      const tsFile=/\.(?:[cm]?ts|tsx)$/i.test(file.fileName);
      for(let depth=0;depth<20;depth++){
        if((ts.isAsExpression(expr)||ts.isTypeAssertionExpression(expr))&&ts.isTypeReferenceNode(expr.type)&&
           ts.isIdentifier(expr.type.typeName)&&expr.type.typeName.text==="const"&&!expr.type.typeArguments?.length)asserted=true;
        if(ts.isParenthesizedExpression(expr))expr=expr.expression;
        else if(ts.isAsExpression(expr)||ts.isTypeAssertionExpression(expr)||ts.isNonNullExpression(expr)||ts.isSatisfiesExpression(expr)){typedWrapper=true;expr=expr.expression;}
        else break;
      }
      if(ts.isCallExpression(expr)&&objectFreeze(expr)&&!objectFreezeUnsafe()){
        const own=unwrap(expr.arguments[0]);
        // Do not admit a freeze with spreads or nonliteral return objects.
        if(!ts.isObjectLiteralExpression(own)||!own.properties.every(p=>ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer))return;
        expr=own;
      }
      // Only explicit own fields following the last spread can survive
      // an unknown source. Retain the existing no-escape/no-write audit.
      let fields: readonly ts.ObjectLiteralElementLike[]|undefined;
      if(ts.isArrayLiteralExpression(expr)){
        // An array literal establishes its own present indices without
        // iteration or type-only assertions. Keep only dense string elements;
        // the common reference audit below excludes all writes/aliases,
        // methods, dynamic indices, out-of-range reads and escapes.
        if(expr.elements.length===0||expr.elements.length>64)return;
        callableObject=(!typedWrapper||tsFile)&&!prototypeTouchedFiles.has(file.fileName)&&!arrayIteratorUncertain&&
          expr.elements.some(directProviderAlias)&&expr.elements.every(inertOwnValue);
        if(!callableObject&&!expr.elements.every(ts.isStringLiteralLike))return;
        pairs=expr.elements.map((value,index)=>({name:String(index),value}));
      }else if(ts.isObjectLiteralExpression(expr)){
        let last=-1;
        expr.properties.forEach((field,i)=>{if(ts.isSpreadAssignment(field))last=i;});
        // A fresh own-data object of lexical value aliases can also carry
        // a bound callable, without inferring anything from its TS type.
        // Unlike the literal tail lane, this proof refuses every spread,
        // getter, computed key, initializer call and prototype touch.
        const dataFields=expr.properties.map(ownDataField);
        callableObject=last<0&&(!typedWrapper||tsFile)&&!prototypeTouchedFiles.has(file.fileName)&&
          expr.properties.length>0&&expr.properties.length<=64&&dataFields.every(prop=>prop&&inertOwnValue(prop.value))&&
          dataFields.some(prop=>prop&&callableField(prop.value));
        // A pristine literal of own primitive strings is already a closed
        // source of exact selector values; no TS type or freeze semantics
        // are needed when the complete reference audit succeeds.
        const closedStrings=last<0&&(!typedWrapper||tsFile)&&expr.properties.length>0&&
          expr.properties.every(prop=>ts.isPropertyAssignment(prop)&&ts.isStringLiteralLike(prop.initializer));
        if(!asserted && last<0&&!callableObject&&!closedStrings)return;
        fields=expr.properties.slice(last+1);
      }else if(ts.isCallExpression(expr)&&objectAssign(expr)&&!objectAssignUnsafe&&
               expr.arguments.length>=2&&expr.arguments.length<=16&&
               !expr.arguments.some(ts.isSpreadElement)){
        const target=expr.arguments[0],tail=expr.arguments[expr.arguments.length-1];
        if(!ts.isObjectLiteralExpression(target)||target.properties.length||
           !ts.isObjectLiteralExpression(tail)||prototypeTouchedFiles.has(file.fileName))return;
        // Only the trailing literal writes are candidates. Don't infer
        // fields from unknown earlier inputs or a mutated target.
        // A preceding closed data-only literal cannot intercept a final own
        // write. Reject accessors, spreads, computed/prototype keys and
        // arbitrary expression evaluation; preserve the existing explicit
        // trailing-write authority boundary.
        const safeEarlier=(arg:ts.Expression)=>{
          const obj=unwrap(arg);
          // Unknown assignment sources may expose a __proto__ setter
          // or an accessor with side effects. Carry the last literal
          // only as possible source evidence; never an exact runtime
          // guarantee, while preserving the historical inventory site.
          if(ts.isIdentifier(obj)){conditional=true;return true;}
          return ts.isObjectLiteralExpression(obj)&&obj.properties.length<=64&&obj.properties.every(prop=>
            ts.isPropertyAssignment(prop)&&(ts.isIdentifier(prop.name)||ts.isStringLiteral(prop.name))&&
            !["__proto__","prototype","constructor"].includes(prop.name.text)&&
            ts.isStringLiteralLike(prop.initializer));
        };
        if(expr.arguments.slice(1,-1).some(arg=>!safeEarlier(arg)))return;
        fields=tail.properties;
      }else return;
      if(fields){
        if(callableObject){
          const data=fields.map(ownDataField);
          if(!data.every((v):v is {name:ts.PropertyName;value:ts.Expression}=>Boolean(v)))return;
          pairs=data;
        }else{
          if(!fields.every(ts.isPropertyAssignment))return;
          pairs=fields.map(prop=>({name:(prop as ts.PropertyAssignment).name,value:(prop as ts.PropertyAssignment).initializer}));
        }
      }
    }else if(ts.isBindingElement(declaration)&&declaration.dotDotDotToken&&ts.isIdentifier(declaration.name)&&
      !declaration.initializer&&ts.isObjectBindingPattern(declaration.parent)){
      const pattern=declaration.parent,variable=pattern.parent;
      if(!ts.isVariableDeclaration(variable)||!variable.initializer||!ts.isVariableDeclarationList(variable.parent)||
         !(variable.parent.flags&ts.NodeFlags.Const)||!ts.isVariableStatement(variable.parent.parent)||
         !ts.isSourceFile(variable.parent.parent.parent)||variable.parent.parent.modifiers?.length||
         pattern.elements.at(-1)!==declaration||pattern.elements.length>64)return;
      const obj=unwrap(variable.initializer);
      if(!ts.isObjectLiteralExpression(obj)||obj.properties.length>64)return;
      const own=new Map<string,ts.PropertyAssignment>();
      callableObject=!prototypeTouchedFiles.has(file.fileName)&&obj.properties.some(prop=>
        ts.isPropertyAssignment(prop)&&directProviderAlias(prop.initializer))&&obj.properties.every(prop=>
        ts.isPropertyAssignment(prop)&&inertOwnValue(prop.initializer));
      for(const prop of obj.properties){
        if(!ts.isPropertyAssignment(prop)||(!callableObject&&!ts.isStringLiteralLike(prop.initializer)))return;
        const k=literalMemberName(prop.name);
        if(k===undefined||["__proto__","prototype","constructor"].includes(k)||own.has(k))return;
        own.set(k,prop);
      }
      for(const other of pattern.elements.slice(0,-1)){
        if(other.dotDotDotToken||other.initializer||!ts.isIdentifier(other.name))return;
        const k=literalMemberName(other.propertyName||other.name);
        if(k===undefined||!own.delete(k))return;
      }
      name=declaration.name;
      pairs=[...own.values()].map(prop=>({name:prop.name,value:prop.initializer}));
    }else return;
    if(!pairs||literalContainers.size>=128*scale||pairs.length===0||pairs.length>64)return;
    literalContainers.set(binding,null); // negative cache until the full lexical audit passes
    const members=new Map<string,LiteralMember>();
    for(const pair of pairs){
      const key=typeof pair.name==="string"?pair.name:literalMemberName(pair.name),v=pair.value;
      if(key===undefined||["__proto__","prototype","constructor"].includes(key)||members.has(key)||!v)return;
      if(ts.isStringLiteralLike(v)&&v.text.length<=256)members.set(key,{kind:"literal",text:v.text,node:v});
      else if(callableObject&&directProviderAlias(v))members.set(key,{kind:"callee",node:v});
      else if(callableObject&&localFunctionSource(v))members.set(key,{kind:"local-function",node:v});
      else if(callableObject&&inertOwnValue(v))members.set(key,{kind:"unknown",node:v});
      else return;
    }
    const aliases=new Set<ts.Symbol>();
    const audit=(binding:ts.Symbol,decl:ts.Declaration,declName:ts.Identifier,depth=0):boolean=>{
      if(depth>8||aliases.has(binding)||aliases.size>=16||writes.has(binding)||literalMutatedBindings.has(binding))return false;
      aliases.add(binding);
      for(const ref of literalReferences(binding)){
        if(++resolutions>100000*scale){summary.limitReached=true;return false;}
        if(ts.isExportSpecifier(ref)&&checker.getExportSpecifierLocalTargetSymbol(ref)===binding)return false;
        if(!ts.isIdentifier(ref)||symbol(ref)!==binding||ref===declName)continue;
        // A hoisted/captured alias is not a local ordered proof.
        for(let p=ref.parent;p&&!ts.isSourceFile(p);p=p.parent)
          if(ts.isFunctionLike(p)||ts.isClassDeclaration(p)||ts.isClassExpression(p)||ts.isModuleDeclaration(p))return false;
        if(ref.getSourceFile()!==file||ref.getStart()<=decl.getEnd())return false;
        let use:ts.Node=ref;
        while(use.parent&&harmlessWrapper(use.parent,use)){
          if(callableObject&&!/\.(?:[cm]?ts|tsx)$/i.test(file.fileName)&&!ts.isParenthesizedExpression(use.parent))return false;
          use=use.parent;
        }
        if(ts.isVariableDeclaration(use.parent)&&topConstAlias(use.parent)&&use.parent.initializer===use){
          const alias=symbol(use.parent.name);
          if(!alias||alias.declarations?.length!==1||!audit(alias,use.parent,use.parent.name,depth+1))return false;
          continue;
        }
        const access=use.parent,key=access&&literalAccessKey(access,use,true),member=key===undefined?undefined:members.get(key);
        if(!member)return false;
        if(callableObject){
          if(member.kind!=="callee"&&member.kind!=="local-function")return false;
          // A standalone imported Node function stored as an own data field
          // needs no receiver. Only allow a direct immutable local copy of
          // that binding. This excludes methods such as SubtleCrypto.digest.
          if(member.kind==="callee"&&ts.isIdentifier(member.node)&&directProviderAlias(member.node)&&
             ts.isVariableDeclaration(access.parent)&&topConstAlias(access.parent)&&access.parent.initializer===access){
            const copy=symbol(access.parent.name);
            if(!copy||writes.has(copy)||copy.declarations?.length!==1)return false;
            continue;
          }
          let callee:ts.Node=access;
          while(callee.parent&&harmlessWrapper(callee.parent,callee)){
            if(!/\.(?:[cm]?ts|tsx)$/i.test(file.fileName)&&!ts.isParenthesizedExpression(callee.parent))return false;
            callee=callee.parent;
          }
          const direct=ts.isCallExpression(callee.parent)&&callee.parent.expression===callee&&!callee.parent.questionDotToken;
          // Node's reviewed free-function exports can be captured from an
          // audited own-data field in an immutable lexical declaration.
          // Do not detach receiver-dependent local helpers or WebCrypto
          // methods (which are not callable fields in this lane).
          const capture=member.kind==="callee"&&ts.isVariableDeclaration(callee.parent)&&topConstAlias(callee.parent)&&callee.parent.initializer===callee;
          if(!direct&&!capture)return false;
        }
        const parent=access.parent;
        if((ts.isBinaryExpression(parent)&&parent.left===access&&parent.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&parent.operatorToken.kind<=ts.SyntaxKind.LastAssignment)||
           (ts.isPrefixUnaryExpression(parent)||ts.isPostfixUnaryExpression(parent))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(parent.operator)||
           ts.isDeleteExpression(parent))return false;
      }
      return true;
    };
    if(!audit(binding,declaration,name)||summary.limitReached)return;
    const value={declaration,members,conditional,aliases};literalContainers.set(binding,value);return value;
  };
  const resolveLiteralMember=(node:ts.PropertyAccessExpression|ts.ElementAccessExpression,depth:number,frame?:Frame):Value|undefined=>{
    const base=unwrap(node.expression);if(!ts.isIdentifier(base))return;
    const binding=symbol(base);if(!binding)return;
    const key=literalAccessKey(node,node.expression,true);if(key===undefined)return;
    let container=literalContainer(binding),current=binding;
    // Look only through an immutable top-level alias chain. The root audit
    // must independently have visited this alias and all of its uses.
    for(let i=0;!container&&i<8;i++){
      const d=current.declarations;
      if(!d||d.length!==1||!topConstAlias(d[0])||writes.has(current))break;
      const init=unwrap(d[0].initializer);
      if(!ts.isIdentifier(init))break;
      const next=symbol(init);if(!next||next===current)break;
      current=next;const candidate=literalContainer(current);
      if(candidate?.aliases.has(binding))container=candidate;
    }
    const member=container?.members.get(key);
    if(!container||!member||member.kind==="unknown"||container.declaration.getSourceFile()!==node.getSourceFile()||container.declaration.getEnd()>=node.getStart())return;
    if(member.kind==="callee"||member.kind==="local-function"){
      const value=resolve(member.node,depth+1,frame);
      if(value?.kind!==(member.kind==="callee"?"callee":"function"))return;
      return {...value,evidence:[...value.evidence,trace(container.declaration,"binding"),trace(node,"closed-callable-member")].slice(-12),
        conditional:Boolean(value.conditional||container.conditional)};
    }
    if(member.kind==="literal")return {kind:"literal",text:member.text,evidence:[trace(member.node,"literal"),trace(container.declaration,"binding"),trace(node,"member")],conditional:container.conditional};
  };
  // A private const table in one ordered lexical statement list may carry
  // a reviewed free callable alongside inert, uncalled fallback values.
  // This is deliberately narrower than evaluating a general object. Audit
  // the table's complete symbol-reference set before selecting an own field.
  // Never infer a receiver method, invoke an unknown function, or follow a
  // whole-table alias/capture. Source member values are resolved afresh in
  // each caller frame; only immutable structural audit decisions are cached.
  type PrivateField={node:ts.Expression;kind:"candidate"|"literal"|"inert"};
  type PrivateCallableTable={declaration:ts.VariableDeclaration;members:Map<string,PrivateField>;projectFactory:boolean};
  const privateTableMemo=new Map<ts.Symbol,PrivateCallableTable|null>();
  type PrivatePatternProof={members:Map<string,PrivateField>;projectFactory:boolean};
  const privatePatternMemo=new Map<ts.VariableDeclaration,PrivatePatternProof|null>();
  const privateConst=(d:ts.Declaration):d is ts.VariableDeclaration & {name:ts.Identifier;initializer:ts.Expression}=>
    ts.isVariableDeclaration(d)&&ts.isIdentifier(d.name)&&Boolean(d.initializer)&&
    ts.isVariableDeclarationList(d.parent)&&Boolean(d.parent.flags&ts.NodeFlags.Const)&&
    ts.isVariableStatement(d.parent.parent)&&!d.parent.parent.modifiers?.length&&
    (ts.isSourceFile(d.parent.parent.parent)||ts.isBlock(d.parent.parent.parent));
  const statementList=(n:ts.Node):ts.Block|ts.SourceFile|undefined=>{
    for(let p:ts.Node|undefined=n;p?.parent;p=p.parent){
      if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleDeclaration(p))return;
      if(ts.isStatement(p))return ts.isBlock(p.parent)||ts.isSourceFile(p.parent)?p.parent:undefined;
    }
  };
  const orderedLocal=(d:ts.VariableDeclaration,n:ts.Node):boolean=>
    d.getSourceFile()===n.getSourceFile()&&d.getEnd()<n.getStart()&&
    d.parent.parent.parent===statementList(n);
  // Immutable outer lexical values are snapshots on every path reaching
  // the read (a premature invocation would hit TDZ, not a different value).
  // Keep the source-order and exact ancestor checks; never resolve siblings,
  // later declarations, or a mutable capture.
  const privateReadBefore=(d:ts.VariableDeclaration,n:ts.Node):boolean=>{
    if(d.getSourceFile()!==n.getSourceFile()||d.getEnd()>=n.getStart())return false;
    const owner=d.parent.parent.parent;
    for(let p:ts.Node|undefined=n;p;p=p.parent)if(p===owner)return true;
    return false;
  };
  const privateUnwrap=(expression:ts.Expression):ts.Expression|undefined=>{
    let n=expression;
    while(true){
      if(ts.isParenthesizedExpression(n)){n=n.expression;continue;}
      if(ts.isAsExpression(n)||ts.isTypeAssertionExpression(n)||ts.isSatisfiesExpression(n)||ts.isNonNullExpression(n)||typeScriptInstantiation(n)){
        if(!/\.(?:[cm]?ts)$/i.test(n.getSourceFile().fileName))return;
        n=n.expression;continue;
      }
      return n;
    }
  };
  const privateComputedKey=(expression:ts.Expression):string|undefined=>{
    let key=privateUnwrap(expression);if(!key)return;
    if(ts.isIdentifier(key)){
      const b=symbol(key),ds=b&&runtimeDeclarations(b);
      if(!b||writes.has(b)||ds?.length!==1||!privateConst(ds[0])||!orderedLocal(ds[0],key))return;
      key=privateUnwrap(ds[0].initializer);if(!key)return;
    }
    return ts.isStringLiteralLike(key)&&key.text.length<=256?key.text:undefined;
  };
  const privateKey=(access:ts.Node,base:ts.Node):string|undefined=>{
    if(ts.isPropertyAccessExpression(access)&&access.expression===base&&!access.questionDotToken)return access.name.text;
    if(ts.isElementAccessExpression(access)&&access.expression===base&&!access.questionDotToken&&access.argumentExpression)
      return privateComputedKey(access.argumentExpression);
  };
  const privateBindingKeys=(pattern:ts.ObjectBindingPattern):Map<ts.BindingElement,string>|undefined=>{
    if(pattern.elements.length<1||pattern.elements.length>64)return;
    const keys=new Set<string>(),out=new Map<ts.BindingElement,string>();
    for(const el of pattern.elements){
      if(el.initializer||el.dotDotDotToken||!ts.isIdentifier(el.name))return;
      const name=el.propertyName||el.name;
      const key=ts.isComputedPropertyName(name)?privateComputedKey(name.expression):literalMemberName(name);
      if(key===undefined||keys.has(key)||["__proto__","constructor","prototype"].includes(key))return;
      keys.add(key);out.set(el,key);
    }
    return out;
  };
  const privateBinding=(d:ts.VariableDeclaration):d is ts.VariableDeclaration & {name:ts.ObjectBindingPattern;initializer:ts.Expression}=>
    ts.isObjectBindingPattern(d.name)&&Boolean(d.initializer)&&ts.isVariableDeclarationList(d.parent)&&
    Boolean(d.parent.flags&ts.NodeFlags.Const)&&ts.isVariableStatement(d.parent.parent)&&
    !d.parent.parent.modifiers?.length&&(ts.isBlock(d.parent.parent.parent)||ts.isSourceFile(d.parent.parent.parent));
  // All initializer expressions are inert reads of lexical values, never
  // accessor calls, object spreading, arbitrary lookups or local factory
  // evaluation. A declared function is an inert fallback even if its body
  // is receiver-dependent, since this lane will not invoke it or detach it.
  const privateFieldKind=(expression:ts.Expression,depth=0):PrivateField["kind"]|undefined=>{
    if(++resolutions>100000*scale){summary.limitReached=true;return;}
    if(depth>8)return;
    const n=privateUnwrap(expression);if(!n)return;
    if(ts.isStringLiteralLike(n)||ts.isNumericLiteral(n))return "literal";
    if([ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(n.kind)||
       ts.isFunctionExpression(n)||ts.isArrowFunction(n))return "inert";
    if(ts.isPropertyAccessExpression(n)&&directProviderAlias(n))return "candidate";
    if(!ts.isIdentifier(n))return;
    const b=symbol(n),ds=b&&runtimeDeclarations(b);
    if(!b||writes.has(b)||ds?.length!==1)return;
    const d=ds[0];
    if(ts.isFunctionDeclaration(d)&&d.body&&d.getSourceFile()===n.getSourceFile()&&
       (ts.isSourceFile(d.parent)||ts.isBlock(d.parent)))return "inert";
    if(ts.isImportSpecifier(d)&&!d.isTypeOnly&&!d.parent.parent.isTypeOnly)return "candidate";
    if(privateConst(d)&&privateReadBefore(d,n))return privateFieldKind(d.initializer,depth+1);
    if(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&!d.initializer&&!d.dotDotDotToken&&
       ts.isVariableDeclaration(d.parent.parent)){
      const v=d.parent.parent;
      if(!privateBinding(v)||!privateReadBefore(v,n))return;
      const req=privateUnwrap(v.initializer);if(!req)return;
      if(ts.isCallExpression(req)&&!req.questionDotToken&&ts.isIdentifier(req.expression)&&req.expression.text==="require"&&
         !symbol(req.expression)?.declarations?.length&&!requireWritten&&req.arguments.length===1&&
         ts.isStringLiteral(req.arguments[0])&&!/\.(?:mjs|mts)$/i.test(n.getSourceFile().fileName))return "candidate";
    }
  };
  const privateObjectFields=(object:ts.Expression):Map<string,PrivateField>|undefined=>{
    const file=object.getSourceFile(),expr=privateUnwrap(object);
    if(!expr||!ts.isObjectLiteralExpression(expr)||expr.properties.length<1||expr.properties.length>64||
       file.isDeclarationFile||dynamicScopeFiles.has(file.fileName)||prototypeTouchedFiles.has(file.fileName)||
       !/\.[cm]?[jt]s$/i.test(file.fileName)||!ts.isExternalModule(file)&&!/\.(?:cjs|cts)$/i.test(file.fileName))return;
    const members=new Map<string,PrivateField>();
    for(const prop of expr.properties){
      const f=ownDataField(prop);if(!f)return;
      const key=literalMemberName(f.name),kind=privateFieldKind(f.value);
      if(key===undefined||!kind||["__proto__","constructor","prototype"].includes(key)||members.has(key))return;
      members.set(key,{node:f.value,kind});
    }
    return [...members.values()].some(v=>v.kind==="candidate")?members:undefined;
  };
  // A zero-argument single-return factory creates fresh own data rather
  // than invoking a provider. For an imported factory require its exact
  // supplied named export in a declarative module with no executable
  // initialization or unknown runtime dependency. The normal project
  // namespace-escape audit remains authoritative even after caching shape.
  const privateFactoryObject=(call:ts.Expression):{object:ts.Expression;projectFactory:boolean}|undefined=>{
    if(!ts.isCallExpression(call)||call.questionDotToken||call.arguments.length||!ts.isIdentifier(call.expression))return;
    const binding=symbol(call.expression),ds=binding&&runtimeDeclarations(binding);
    if(!binding||writes.has(binding)||ds?.length!==1||dynamicScopeFiles.has(call.getSourceFile().fileName))return;
    const d=ds[0];
    let fn:Fn|undefined,projectFactory=false;
    if(ts.isFunctionDeclaration(d)&&d.body&&!conditionalDeclaration(d)&&
       d.getSourceFile()===call.getSourceFile()&&!d.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))fn=d;
    else if(privateConst(d)&&privateReadBefore(d,call)){
      const value=privateUnwrap(d.initializer);
      if(value&&(ts.isFunctionExpression(value)||ts.isArrowFunction(value)))fn=value;
    }else if(project&&!moduleObjectsUnsafe&&ts.isImportSpecifier(d)&&!d.isTypeOnly&&!d.parent.parent.isTypeOnly){
      const spec=d.parent.parent.parent.moduleSpecifier;
      if(!ts.isStringLiteral(spec)||!spec.text.startsWith("."))return;
      const target=project.resolve(call.getSourceFile().fileName,spec.text);
      if(!target||project.issues.some(i=>i.path===target||i.path==="<project>"))return;
      const exported=project.exported(target,(d.propertyName||d.name).text);
      const declaration=exported?.binding?.declarations;
      const direct=exported?.node&&ts.isFunctionDeclaration(exported.node)?exported.node:
        declaration?.length===1&&ts.isFunctionDeclaration(declaration[0])?declaration[0]:undefined;
      // Do not chase arbitrary exported initializers or facade aliases here;
      // only the named local declaration itself is a factory witness.
      if(!direct||direct.getSourceFile().fileName!==target||exported?.unresolved)return;
      const resolved=resolveTarget(exported);
      if(resolved?.kind!=="function"||resolved.conditional||resolved.closure||resolved.fn!==direct)return;
      fn=resolved.fn;
      const file=fn.getSourceFile();
      if(file.fileName!==target||!ts.isSourceFile(fn.parent)||file.statements.length>64||
         !fn.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)||dynamicScopeFiles.has(target))return;
      for(const statement of file.statements){
        if(++resolutions>100000*scale){summary.limitReached=true;return;}
        if(statement===fn||ts.isEmptyStatement(statement))continue;
        if(ts.isImportDeclaration(statement)&&statement.importClause&&
           (statement.importClause.isTypeOnly&&/\.[cm]?ts$/i.test(file.fileName)||moduleName(statement)))continue;
        if(/\.[cm]?ts$/i.test(file.fileName)&&(ts.isTypeAliasDeclaration(statement)||ts.isInterfaceDeclaration(statement)))continue;
        return;
      }
      projectFactory=true;
    }
    if(!fn?.body||fn.parameters.length||("asteriskToken" in fn&&fn.asteriskToken)||
       fn.modifiers?.some(m=>m.kind!==ts.SyntaxKind.ExportKeyword))return;
    if(ts.isFunctionDeclaration(fn)){
      const b=fn.name&&symbol(fn.name);
      if(!b||writes.has(b)||runtimeDeclarations(b).length!==1)return;
    }
    let value:ts.Expression|undefined;
    if(ts.isBlock(fn.body)){
      const st=fn.body.statements;
      if(st.length!==1||!ts.isReturnStatement(st[0]))return;
      value=st[0].expression;
    }else value=fn.body;
    const object=value&&privateUnwrap(value);
    if(!object||!ts.isObjectLiteralExpression(object))return;
    return {object,projectFactory};
  };
  // Reserve capacity conservatively for every source-level declaration
  // that the existing closed-container lane might admit, before spending
  // any of its 128*scale slots on the new private-table lane. We do not
  // populate, evict or reorder the legacy memo. Count over-approximations
  // (e.g. a later rejected mutation) rather than displace a valid old
  // table or bypass an old over-cap refusal with the new proof.
  let legacyTableReserve:number|undefined,privateTableAttempts=0;
  const privateTableCapacity=():number=>{
    const cap=128*scale;
    if(legacyTableReserve!==undefined)return cap-legacyTableReserve;
    let potential=0;legacyTableReserve=cap;
    for(const file of project?.sources??[source])for(const st of file.statements){
      if(++resolutions>100000*scale){summary.limitReached=true;return 0;}
      if(ts.isEnumDeclaration(st)&&!st.modifiers?.some(m=>[ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.DefaultKeyword,ts.SyntaxKind.DeclareKeyword].includes(m.kind)))potential++;
      if(ts.isVariableStatement(st)&&(st.declarationList.flags&ts.NodeFlags.Const)&&
         !st.modifiers?.some(m=>[ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.DefaultKeyword,ts.SyntaxKind.DeclareKeyword].includes(m.kind))){
        for(const d of st.declarationList.declarations){
          if(++resolutions>100000*scale){summary.limitReached=true;return 0;}
          if(ts.isObjectBindingPattern(d.name)&&d.name.elements.some(el=>!!el.dotDotDotToken)){potential++;continue;}
          if(!ts.isIdentifier(d.name)||!d.initializer)continue;
          let expr=d.initializer,asserted=false;
          // Match the original declaration aperture, not its full costly
          // use audit. Unsupported wrappers are counted conservatively.
          for(let i=0;i<20;i++){
            if((ts.isAsExpression(expr)||ts.isTypeAssertionExpression(expr))&&ts.isTypeReferenceNode(expr.type)&&
               ts.isIdentifier(expr.type.typeName)&&expr.type.typeName.text==="const"&&!expr.type.typeArguments?.length)asserted=true;
            if(ts.isParenthesizedExpression(expr)||ts.isAsExpression(expr)||ts.isTypeAssertionExpression(expr)||
               ts.isNonNullExpression(expr)||ts.isSatisfiesExpression(expr))expr=expr.expression;
            else break;
          }
          if(ts.isArrayLiteralExpression(expr)||ts.isCallExpression(expr)&&(objectFreeze(expr)||objectAssign(expr)))potential++;
          else if(ts.isObjectLiteralExpression(expr)){
            if(asserted||expr.properties.some(ts.isSpreadAssignment))potential++;
            else if(expr.properties.length){
              const fields=expr.properties.map(ownDataField);
              if(expr.properties.every(prop=>ts.isPropertyAssignment(prop)&&ts.isStringLiteralLike(prop.initializer))||
                 fields.every(f=>!!f&&inertOwnValue(f.value))&&fields.some(f=>!!f&&callableField(f.value)))potential++;
            }
          }
          if(potential>=cap)return 0;
        }
      }
      if(potential>=cap)return 0;
    }
    legacyTableReserve=potential;return cap-potential;
  };
  const privateTable=(b:ts.Symbol):PrivateCallableTable|undefined=>{
    if(privateTableMemo.has(b))return privateTableMemo.get(b)||undefined;
    if(privateTableMemo.size+privatePatternMemo.size>=128*scale||writes.has(b)||literalMutatedBindings.has(b)||b.declarations?.length!==1)return;
    const d=b.declarations[0];
    if(!privateConst(d))return;
    const file=d.getSourceFile(),initializer=privateUnwrap(d.initializer);
    if(!initializer||!ts.isObjectLiteralExpression(initializer)&&!ts.isCallExpression(initializer))return;
    const factory=ts.isCallExpression(initializer)?privateFactoryObject(initializer):undefined;
    // An unrelated call result is not a table candidate and must not consume
    // this bounded memo. Imported factories were checked without interpreting
    // an arbitrary initializer, so the structural decision cannot recurse.
    if(ts.isCallExpression(initializer)&&!factory)return;
    // Keep the new narrow structural memo separate from the original
    // closed-container admission map. Even an unsuccessful candidate audit
    // must not displace earlier supported proofs from that map. All work
    // still charges the unchanged global resolution limit.
    privateTableMemo.set(b,null);
    const object=factory?.object??initializer;
    const members=privateObjectFields(object);
    if(!members||privateTableAttempts>=privateTableCapacity()||summary.limitReached)return;
    privateTableAttempts++;
    const refs=literalReferences(b);
    if(summary.limitReached||refs.length>129)return;
    const accessible=(key:string|undefined)=>key!==undefined&&
      (members.get(key)?.kind==="candidate"||members.get(key)?.kind==="literal");
    for(const ref of refs){
      if(++resolutions>100000*scale){summary.limitReached=true;return;}
      if(ref===d.name)continue;
      if(!ts.isIdentifier(ref)||symbol(ref)!==b||!orderedLocal(d,ref))return;
      let base:ts.Node=ref;
      // Value-preserving wrappers are permitted in a true TS source; JS
      // admits only parentheses, never recovered invalid TS syntax.
      while(base.parent&&harmlessWrapper(base.parent,base)){
        if(!/\.(?:[cm]?ts)$/i.test(file.fileName)&&!ts.isParenthesizedExpression(base.parent))return;
        base=base.parent;
      }
      if(ts.isVariableDeclaration(base.parent)&&privateBinding(base.parent)&&base.parent.initializer===base&&
         base.parent.parent.parent.parent===d.parent.parent.parent){
        const keys=privateBindingKeys(base.parent.name);
        if(!keys||![...keys.values()].every(accessible))return;
        continue;
      }
      const access=base.parent,key=access&&privateKey(access,base);
      if(!accessible(key))return;
      let use:ts.Node=access;
      while(use.parent&&harmlessWrapper(use.parent,use)){
        if(!/\.(?:[cm]?ts)$/i.test(file.fileName)&&!ts.isParenthesizedExpression(use.parent))return;
        use=use.parent;
      }
      const direct=members.get(key!)?.kind==="candidate"&&ts.isCallExpression(use.parent)&&use.parent.expression===use&&!use.parent.questionDotToken;
      const capture=ts.isVariableDeclaration(use.parent)&&privateConst(use.parent)&&use.parent.initializer===use&&
        use.parent.parent.parent.parent===d.parent.parent.parent;
      if(!direct&&!capture)return;
    }
    if(summary.limitReached)return;
    const table={declaration:d,members,projectFactory:!!factory?.projectFactory};
    privateTableMemo.set(b,table);return table;
  };
  const privateFieldValue=(m:PrivateField|undefined,depth:number,frame?:Frame):Value|undefined=>{
    if(!m||m.kind==="inert")return;
    const v=resolve(m.node,depth+1,frame);
    if(m.kind==="candidate")return v?.kind==="callee"&&!v.adaptedCallback?v:undefined;
    return v&&(v.kind==="literal"||v.kind==="integer")?v:undefined;
  };
  const resolvePrivateCallableMember=(node:ts.PropertyAccessExpression|ts.ElementAccessExpression,depth:number,frame?:Frame):Value|undefined=>{
    const base=privateUnwrap(node.expression);
    if(!base||!ts.isIdentifier(base)||node.questionDotToken)return;
    const b=symbol(base);
    if(!b||b.declarations?.length!==1||!privateConst(b.declarations[0]))return;
    const key=privateKey(node,node.expression);
    if(key===undefined)return;
    const table=privateTable(b);
    if(!table||table.projectFactory&&moduleObjectsUnsafe||!orderedLocal(table.declaration,node))return;
    const v=privateFieldValue(table.members.get(key),depth,frame);
    return v&&{...v,evidence:[...v.evidence,trace(table.declaration,"binding"),trace(node,"closed-private-callable-member")].slice(-12)};
  };
  // A direct fresh literal/factory destructuring is also a new private
  // container proof. Reserve its declaration once from the same remaining
  // capacity; repeated field reads and caller frames must neither advance
  // the admission counter nor bypass it. No value is cached across frames.
  const directPrivatePattern=(d:ts.VariableDeclaration,source:ts.Expression):PrivatePatternProof|undefined=>{
    if(privatePatternMemo.has(d)){
      const proof=privatePatternMemo.get(d);
      return proof&&(!proof.projectFactory||!moduleObjectsUnsafe)?proof:undefined;
    }
    if(privateTableMemo.size+privatePatternMemo.size>=128*scale||
       !ts.isObjectLiteralExpression(source)&&!ts.isCallExpression(source))return;
    const factory=ts.isCallExpression(source)?privateFactoryObject(source):undefined;
    if(ts.isCallExpression(source)&&!factory)return;
    privatePatternMemo.set(d,null);
    const members=privateObjectFields(factory?.object??source);
    if(!members||privateTableAttempts>=privateTableCapacity()||summary.limitReached)return;
    privateTableAttempts++;
    const proof={members,projectFactory:!!factory?.projectFactory};
    privatePatternMemo.set(d,proof);
    return proof.projectFactory&&moduleObjectsUnsafe?undefined:proof;
  };
  const resolvePrivateDestructure=(el:ts.BindingElement,depth:number,frame?:Frame):Value|undefined=>{
    if(!ts.isObjectBindingPattern(el.parent)||!ts.isVariableDeclaration(el.parent.parent))return;
    const d=el.parent.parent;
    if(!privateBinding(d))return;
    const keys=privateBindingKeys(d.name),key=keys?.get(el),source=privateUnwrap(d.initializer);
    if(key===undefined||!keys||!source)return;
    let fields:Map<string,PrivateField>|undefined;
    if(ts.isIdentifier(source)){
      const b=symbol(source),table=b&&privateTable(b);
      if(!table||table.projectFactory&&moduleObjectsUnsafe||!orderedLocal(table.declaration,source))return;
      fields=table.members;
    }else fields=directPrivatePattern(d,source)?.members;
    if(!fields||![...keys.values()].every(k=>fields!.get(k)?.kind==="candidate"||fields!.get(k)?.kind==="literal"))return;
    const v=privateFieldValue(fields.get(key),depth,frame);
    return v&&{...v,evidence:[...v.evidence,trace(el,"closed-private-callable-destructure")].slice(-12)};
  };
  // Agreement across an opaque condition is valid only for the very same
  // immutable lexical snapshot; unlike a live import or property lookup,
  // evaluating the condition cannot replace that local function reference.
  // The ordinary provider mutation and dynamic-scope guards still apply.
  const identicalPrivateSnapshot=(a:ts.Expression,b:ts.Expression,at:ts.Node):boolean=>{
    const x=privateUnwrap(a),y=privateUnwrap(b);
    if(!x||!y||!ts.isIdentifier(x)||!ts.isIdentifier(y))return false;
    const binding=symbol(x),ds=binding&&runtimeDeclarations(binding);
    if(!binding||binding!==symbol(y)||writes.has(binding)||ds?.length!==1||
       dynamicScopeFiles.has(at.getSourceFile().fileName))return false;
    const d=ds[0];
    if(privateConst(d))return privateReadBefore(d,at);
    if(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&ts.isVariableDeclaration(d.parent.parent)&&
       !d.initializer&&!d.dotDotDotToken&&ts.isIdentifier(d.name)){
      const v=d.parent.parent;
      return privateBinding(v)&&privateReadBefore(v,at)&&Boolean(privateBindingKeys(v.name));
    }
    return false;
  };
  // Direct destructuring of a fresh, closed literal does not require
  // interpreting arbitrary object methods or runtime types. Restrict this
  // separate proof to ordered top-level const bindings and ordinary own
  // string properties/elements. Array destructuring uses an iterator, so
  // explicit global/prototype references anywhere in the admitted project
  // (including escapes and aliases) conservatively disable that lane.
  const arrayIteratorUncertain=nodes.some(n=>
    ts.isIdentifier(n)&&["Array","Symbol","Reflect","Object","globalThis","window","self"].includes(n.text)&&
      !symbol(n)?.declarations?.length||
    ts.isPropertyAccessExpression(n)&&["prototype","__proto__"].includes(n.name.text)||
    ts.isElementAccessExpression(n)&&n.argumentExpression&&ts.isStringLiteralLike(unwrap(n.argumentExpression))&&
      ["prototype","__proto__","iterator"].includes((unwrap(n.argumentExpression) as ts.StringLiteralLike).text));
  const resolveClosedDestructure=(part:ts.BindingElement):Value|undefined=>{
    if(part.dotDotDotToken||!ts.isIdentifier(part.name))return;
    const pattern=part.parent;
    if(!ts.isArrayBindingPattern(pattern)&&!ts.isObjectBindingPattern(pattern))return;
    const decl=pattern.parent;
    if(!ts.isVariableDeclaration(decl)||!decl.initializer||!ts.isVariableDeclarationList(decl.parent)||
       !(decl.parent.flags&ts.NodeFlags.Const)||!ts.isVariableStatement(decl.parent.parent)||
       !ts.isSourceFile(decl.parent.parent.parent)||decl.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)||
       dynamicScopeFiles.has(decl.getSourceFile().fileName))return;
    const init=unwrap(decl.initializer);
    let selected:ts.StringLiteralLike|undefined;
    if(ts.isArrayBindingPattern(pattern)){
      if(arrayIteratorUncertain||dynamicScopeFiles.size>0||!ts.isArrayLiteralExpression(init)||
         init.elements.length>64||pattern.elements.length>64||!init.elements.every(ts.isStringLiteralLike)||
         !pattern.elements.every(el=>ts.isOmittedExpression(el)||ts.isBindingElement(el)&&!el.initializer&&!el.dotDotDotToken&&ts.isIdentifier(el.name)))return;
      const index=pattern.elements.indexOf(part),value=init.elements[index];
      if(index<0||!value||!ts.isStringLiteralLike(value))return;
      selected=value;
    }else{
      if(!ts.isObjectLiteralExpression(init)||init.properties.length>64||pattern.elements.length>64)return;
      const fields=new Map<string,ts.StringLiteralLike>();
      for(const prop of init.properties){
        if(!ts.isPropertyAssignment(prop)||!ts.isIdentifier(prop.name)&&!ts.isStringLiteral(prop.name)||
           ["__proto__","prototype","constructor"].includes(prop.name.text)||fields.has(prop.name.text)||
           !ts.isStringLiteralLike(prop.initializer))return;
        fields.set(prop.name.text,prop.initializer);
      }
      const keys=new Set<string>();
      for(const el of pattern.elements){
        const name=el.propertyName||el.name;
        if(el.dotDotDotToken||!ts.isIdentifier(el.name)||
           !ts.isIdentifier(name)&&!ts.isStringLiteral(name)||keys.has(name.text)||!fields.has(name.text))return;
        keys.add(name.text);
        if(el===part)selected=fields.get(name.text);
      }
    }
    return selected&&selected.text.length<=256?{kind:"literal",text:selected.text,evidence:[trace(selected,"literal"),trace(part,"binding")]}:undefined;
  };
  // Bind a selected value in a fresh nested data-only literal. Every
  // pattern member must have an own field, so missing-property defaults and
  // inherited accessors cannot manufacture provenance. No spread/iterator
  // behavior except the separately guarded dense-array lane.
  const resolveFreshCallableDestructure=(part:ts.BindingElement,depth:number,frame?:Frame):Value|undefined=>{
    if(part.dotDotDotToken||part.initializer||!ts.isIdentifier(part.name))return;
    let pattern:ts.BindingPattern=part.parent;
    while(ts.isBindingElement(pattern.parent)){
      const outer=pattern.parent;
      if(outer.dotDotDotToken||outer.initializer)return;
      pattern=outer.parent;
    }
    const declaration=pattern.parent;
    if(!ts.isVariableDeclaration(declaration)||!declaration.initializer||
       !ts.isVariableDeclarationList(declaration.parent)||!(declaration.parent.flags&ts.NodeFlags.Const)||
       !ts.isVariableStatement(declaration.parent.parent)||!ts.isSourceFile(declaration.parent.parent.parent)||
       declaration.parent.parent.modifiers?.length||dynamicScopeFiles.has(declaration.getSourceFile().fileName))return;
    let selected:ts.Expression|undefined,budget=0;
    const own=(node:ts.Expression,dep=0):boolean=>{
      if(++budget>256||dep>8)return false;
      const n=unwrap(node);
      if(ts.isObjectLiteralExpression(n)){
        const keys=new Set<string>();
        return n.properties.length<=64&&n.properties.every(prop=>{
          if(!ts.isPropertyAssignment(prop))return false;
          const key=literalMemberName(prop.name);
          if(key===undefined||["__proto__","prototype","constructor"].includes(key)||keys.has(key))return false;
          keys.add(key);return own(prop.initializer,dep+1);
        });
      }
      if(ts.isArrayLiteralExpression(n))return !arrayIteratorUncertain&&!dynamicScopeFiles.size&&
        n.elements.length<=64&&n.elements.every(v=>own(v,dep+1));
      return inertOwnValue(n);
    };
    if(!own(declaration.initializer))return;
    const visit=(pattern:ts.BindingPattern,value:ts.Expression,dep=0):boolean=>{
      if(++budget>256||dep>8||pattern.elements.length>64)return false;
      const n=unwrap(value);
      if(ts.isObjectBindingPattern(pattern)&&!ts.isObjectLiteralExpression(n)||
         ts.isArrayBindingPattern(pattern)&&(!ts.isArrayLiteralExpression(n)||arrayIteratorUncertain))return false;
      for(let i=0;i<pattern.elements.length;i++){
        const el=pattern.elements[i];
        if(ts.isOmittedExpression(el))continue;
        if(el.dotDotDotToken||el.initializer)return false;
        let actual:ts.Expression|undefined;
        if(ts.isObjectLiteralExpression(n)){
          const key=literalMemberName(el.propertyName||el.name);
          if(key===undefined)return false;
          const field=n.properties.find(prop=>ts.isPropertyAssignment(prop)&&literalMemberName(prop.name)===key);
          if(field&&ts.isPropertyAssignment(field))actual=field.initializer;
        }else if(ts.isArrayLiteralExpression(n))actual=n.elements[i];
        if(!actual)return false;
        if(el===part)selected=actual;
        if(!ts.isIdentifier(el.name)&&!visit(el.name,actual,dep+1))return false;
      }
      return true;
    };
    if(!visit(pattern,declaration.initializer)||!selected||!directProviderAlias(selected))return;
    const v=resolve(selected,depth+1,frame);
    return v?.kind==="callee"?{...v,evidence:[...v.evidence,trace(part,"closed-callable-destructure")].slice(-12)}:undefined;
  };
  // KDF-only object resolution: never model arbitrary mutable JavaScript objects.
  const kdfCanonical=(binding:ts.Symbol|undefined):ts.Symbol|undefined=>{
    if(!binding||!project||!(binding.flags&ts.SymbolFlags.Alias))return binding;
    try{return checker.getAliasedSymbol(binding);}catch{return binding;}
  };
  // The KDF safety audits only inspect references to their canonical
  // binding and (for projects) all computed member accesses. Index those
  // immutable AST identities once, retaining original traversal order. Do
  // not cache value resolution or decisions: a computed receiver is still
  // rechecked on every audit, and recursive audit ancestry is unchanged.
  type KdfAuditReference={index:number;node:ts.Node};
  let kdfAuditRefs:Map<ts.Symbol,KdfAuditReference[]>|undefined;
  let kdfComputedRefs:KdfAuditReference[]=[];
  const kdfReferences=(binding:ts.Symbol):Iterable<ts.Node>=>{
    if(!kdfAuditRefs){
      const refs=new Map<ts.Symbol,KdfAuditReference[]>(),computed:KdfAuditReference[]=[];
      for(let index=0;index<nodes.length;index++){
        if(++resolutions>100000*scale){summary.limitReached=true;return [];}
        const node=nodes[index],entry={index,node};
        if(project&&ts.isElementAccessExpression(node))computed.push(entry);
        const key=ts.isExportSpecifier(node)?kdfCanonical(checker.getExportSpecifierLocalTargetSymbol(node)):
          ts.isIdentifier(node)?kdfCanonical(symbol(node)):undefined;
        if(key){
          const references=refs.get(key);
          if(references)references.push(entry);else refs.set(key,[entry]);
        }
      }
      kdfAuditRefs=refs;kdfComputedRefs=computed;
    }
    const indexed=kdfAuditRefs.get(kdfCanonical(binding)!)||[],computed=kdfComputedRefs;
    // Stream a stable merge, avoiding repeated whole-project copies/sorts.
    return (function*(){
      let i=0,j=0;
      while(i<indexed.length||j<computed.length){
        if(j===computed.length||(i<indexed.length&&indexed[i].index<computed[j].index))yield indexed[i++].node;
        else yield computed[j++].node;
      }
    })();
  };
  const kdfWritten=(binding:ts.Symbol)=>[...writes].some(item=>kdfCanonical(item)===kdfCanonical(binding));
  const checkingKdfFactories=new Set<Fn>();
  const safeKdfUse=(expression:ts.Node):boolean=>{
    let use=expression;
    while(use.parent&&(ts.isParenthesizedExpression(use.parent)||ts.isAsExpression(use.parent)||ts.isSatisfiesExpression(use.parent)||ts.isNonNullExpression(use.parent)))use=use.parent;
    const owner=use.parent;
    if(ts.isVariableDeclaration(owner)&&owner.initializer===use&&ts.isIdentifier(owner.name)&&
      ts.isVariableDeclarationList(owner.parent)&&(owner.parent.flags&ts.NodeFlags.Const)&&!conditionalDeclaration(owner)&&
      (Boolean(project)||!(ts.isVariableStatement(owner.parent.parent)&&owner.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)))){
      const binding=symbol(owner.name);return Boolean(binding&&safeKdfBinding(binding));
    }
    if(ts.isSpreadAssignment(owner))return safeKdfUse(owner.parent);
    if(ts.isReturnStatement(owner)||ts.isArrowFunction(owner)){
      let parent:ts.Node|undefined=owner;
      while(parent&&!ts.isFunctionDeclaration(parent)&&!ts.isFunctionExpression(parent)&&!ts.isArrowFunction(parent))parent=parent.parent;
      return Boolean(parent&&safeKdfFactory(parent as Fn));
    }
    if(ts.isExpressionStatement(owner))return true;
    if(ts.isCallExpression(owner)){
      const index=owner.arguments.findIndex(arg=>arg===use),target=resolve(owner.expression);
      if(index===3&&target?.kind==="callee"&&target.text.startsWith("scrypt"))return true;
      const parameter=target?.kind==="function"?target.fn?.parameters[index]:undefined;
      const binding=parameter&&ts.isIdentifier(parameter.name)&&!parameter.dotDotDotToken?symbol(parameter.name):undefined;
      return Boolean(index>=0&&binding&&safeKdfBinding(binding));
    }
    return false;
  };
  const commonCalls=new Map<ts.CallExpression,Fn>();
  const commonFactories=new Set<Fn>();
  const safeKdfFactory=(fn:Fn):boolean=>{
    if(commonFactories.has(fn))return true;
    if(checkingKdfFactories.has(fn)||checkingKdfFactories.size>=8)return false;
    const declaration=ts.isFunctionDeclaration(fn)?fn:ts.isVariableDeclaration(fn.parent)?fn.parent:undefined;
    if(!declaration?.name||!ts.isIdentifier(declaration.name))return false;
    if(ts.isFunctionDeclaration(declaration)&&!project&&declaration.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return false;
    if(ts.isVariableDeclaration(declaration)&&ts.isVariableStatement(declaration.parent.parent)&&!project&&declaration.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return false;
    const binding=symbol(declaration.name);if(!binding||kdfWritten(binding))return false;
    checkingKdfFactories.add(fn);
    try{
      for(const ref of kdfReferences(binding)){
        if(++resolutions>100000*scale){summary.limitReached=true;return false;}
        if(ts.isExportSpecifier(ref)&&kdfCanonical(checker.getExportSpecifierLocalTargetSymbol(ref))===kdfCanonical(binding)){if(project)continue;return false;}
        if(project&&ts.isElementAccessExpression(ref)){
          const base=resolve(ref.expression);
          if(base?.kind==="module"){
            if(!ref.argumentExpression||!ts.isStringLiteralLike(ref.argumentExpression))return false;
            const target=project.exported(base.text,ref.argumentExpression.text);
            if(kdfCanonical(target?.binding)===kdfCanonical(binding)&&
              (!ts.isCallExpression(ref.parent)||ref.parent.expression!==ref||!safeKdfUse(ref.parent)))return false;
          }
        }
        if(!ts.isIdentifier(ref)||kdfCanonical(symbol(ref))!==kdfCanonical(binding)||ref===declaration.name)continue;
        if(ts.isImportSpecifier(ref.parent)||ts.isImportClause(ref.parent)||project&&ts.isExportSpecifier(ref.parent))continue;
        const use=ts.isPropertyAccessExpression(ref.parent)&&ref.parent.name===ref?ref.parent:ref;
        if(!ts.isCallExpression(use.parent)||use.parent.expression!==use||!safeKdfUse(use.parent))return false;
      }
      return !summary.limitReached;
    }finally{checkingKdfFactories.delete(fn);}
  };
  const safeKdfBinding=(binding:ts.Symbol,seen=new Set<ts.Symbol>()):boolean=>{
    binding=kdfCanonical(binding)!;
    if(seen.has(binding)||seen.size>=20||kdfWritten(binding))return false;
    const next=new Set(seen);next.add(binding);
    for(const ref of kdfReferences(binding)){
      if(++resolutions>100000*scale){summary.limitReached=true;return false;}
      if(ts.isExportSpecifier(ref)&&kdfCanonical(checker.getExportSpecifierLocalTargetSymbol(ref))===kdfCanonical(binding)){if(project)continue;return false;}
      if(project&&ts.isElementAccessExpression(ref)){
        const base=resolve(ref.expression);
        if(base?.kind==="module"){
          if(!ref.argumentExpression||!ts.isStringLiteralLike(ref.argumentExpression))return false;
          const target=project.exported(base.text,ref.argumentExpression.text);
          if(kdfCanonical(target?.binding)===binding&&!safeKdfUse(ref))return false;
        }
      }
      if(!ts.isIdentifier(ref)||kdfCanonical(symbol(ref))!==binding)continue;
      const parent=ref.parent;
      if(ts.isImportSpecifier(parent)||ts.isImportClause(parent)||project&&ts.isExportSpecifier(parent))continue;
      if((ts.isParameter(parent)||ts.isVariableDeclaration(parent))&&parent.name===ref)continue;
      let use:ts.Node=ts.isPropertyAccessExpression(parent)&&parent.name===ref?parent:ref;
      while(use.parent&&(ts.isParenthesizedExpression(use.parent)||ts.isAsExpression(use.parent)||ts.isSatisfiesExpression(use.parent)||ts.isNonNullExpression(use.parent)))use=use.parent;
      const owner=use.parent;
      if(ts.isVariableDeclaration(owner)&&owner.initializer===use&&ts.isIdentifier(owner.name)&&
        ts.isVariableDeclarationList(owner.parent)&&(owner.parent.flags&ts.NodeFlags.Const)&&!conditionalDeclaration(owner)&&
        (Boolean(project)||!(ts.isVariableStatement(owner.parent.parent)&&owner.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)))){
        const alias=symbol(owner.name);if(alias&&safeKdfBinding(alias,next))continue;
      }
      if(ts.isSpreadAssignment(owner)){
        let object:ts.Node=owner.parent;
        while(object.parent&&ts.isSpreadAssignment(object.parent))object=object.parent.parent;
        if(safeKdfUse(object))continue;
        if(ts.isVariableDeclaration(object.parent)&&object.parent.initializer===object&&ts.isIdentifier(object.parent.name)){
          const alias=symbol(object.parent.name);if(alias&&safeKdfBinding(alias,next))continue;
        }
        if(ts.isCallExpression(object.parent)&&object.parent.arguments[3]===object){
          const target=resolve(object.parent.expression);if(target?.kind==="callee"&&target.text.startsWith("scrypt"))continue;
        }
      }
      if(ts.isReturnStatement(owner)&&safeKdfUse(use))continue;
      if(ts.isCallExpression(owner)){
        const index=owner.arguments.findIndex(arg=>arg===use);
        const target=resolve(owner.expression);
        if(index===3&&target?.kind==="callee"&&target.text.startsWith("scrypt"))continue;
        const parameter=target?.kind==="function"?target.fn?.parameters[index]:undefined;
        if(index>=0&&parameter&&ts.isIdentifier(parameter.name)&&!parameter.dotDotDotToken){
          const param=symbol(parameter.name);if(param&&safeKdfBinding(param,next))continue;
        }
      }
      return false;
    }
    return !summary.limitReached;
  };
  // Only static data modules. Validate every captured consumer before linking any use.
  const commonOptions=new Map<ts.Node,ts.Expression>();
  const linkCommonOptions=()=>{
    if(!project||requireWritten)return;
    const groups=new Map<string,ts.CallExpression[]>();
    for(const part of nodes){
      if(!ts.isCallExpression(part)||!ts.isIdentifier(part.expression)||part.expression.text!=="require")continue;
      const spec=part.arguments[0];
      if(!spec||!ts.isStringLiteral(spec))return;
      if(!spec.text.startsWith(".")||symbol(part.expression)?.declarations?.length)continue;
      const file=project.resolve(part.getSourceFile().fileName,spec.text);
      if(file)groups.set(file,[...(groups.get(file)||[]),part]);
    }
    for(const [file,requests] of groups){
      const unit=project.sources.find(f=>f.fileName===file);
      if(!unit||!/\.(?:js|cjs|ts)$/.test(file))continue;
      const statements=unit.statements.filter(s=>!(ts.isExpressionStatement(s)&&ts.isStringLiteral(s.expression)));
      const last=statements.pop();
      if(!last||!ts.isExpressionStatement(last)||!ts.isBinaryExpression(last.expression)||
        last.expression.operatorToken.kind!==ts.SyntaxKind.EqualsToken)continue;
      const {left,right}=last.expression;
      const match=/^(?:module\.exports(?:\.([$\w]+))?|exports\.([$\w]+))$/.exec(left.getText());
      if(!match)continue;
      const named=match[1]||match[2];
      const constants=new Map<string,ts.Expression>();
      const functions=new Map<string,ts.FunctionDeclaration>();
      let valid=true;
      for(const statement of statements){
        if(ts.isFunctionDeclaration(statement)&&statement.name&&statement.body){
          const name=statement.name.text;
          if(["module","exports","require"].includes(name)||functions.has(name)||constants.has(name))valid=false;
          functions.set(name,statement);
          continue;
        }
        if(!ts.isVariableStatement(statement)||statement.modifiers?.length||!(statement.declarationList.flags&ts.NodeFlags.Const)){valid=false;break;}
        for(const decl of statement.declarationList.declarations){
          if(!ts.isIdentifier(decl.name)||!decl.initializer||["module","exports","require"].includes(decl.name.text)||functions.has(decl.name.text)||constants.has(decl.name.text)){valid=false;break;}
          constants.set(decl.name.text,decl.initializer);
        }
      }
      const pure=(n:ts.Node):boolean=>{
        if(++resolutions>100000*scale){summary.limitReached=true;return false;}
        if(ts.isFunctionDeclaration(n)||ts.isFunctionExpression(n)||ts.isArrowFunction(n)){
          if(!n.body||n.asteriskToken||n.modifiers?.length||n.parameters.some(p=>!ts.isIdentifier(p.name)||p.dotDotDotToken||p.initializer&&!pure(p.initializer)))return false;
          if(!ts.isBlock(n.body))return ts.isObjectLiteralExpression(unwrap(n.body))&&pure(n.body);
          const body=[...n.body.statements],ret=body.pop();
          if(!ret||!ts.isReturnStatement(ret)||!ret.expression)return false;
          const locals=new Map<string,ts.Expression>();
          for(const stmt of body){
            if(!ts.isVariableStatement(stmt)||!(stmt.declarationList.flags&ts.NodeFlags.Const)||!pure(stmt))return false;
            for(const d of stmt.declarationList.declarations){
              if(!ts.isIdentifier(d.name)||!d.initializer)return false;
              locals.set(d.name.text,d.initializer);
            }
          }
          let result=unwrap(ret.expression);
          for(let i=0;i<20&&ts.isIdentifier(result);i++){
            const init=locals.get(result.text);
            if(!init||init.pos>=result.pos)return false;
            result=unwrap(init);
          }
          return ts.isObjectLiteralExpression(result)&&pure(result);
        }
        if(ts.isDeleteExpression(n)||ts.isCallExpression(n)||ts.isNewExpression(n)||ts.isFunctionLike(n)||ts.isComputedPropertyName(n)||
          ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n)||ts.isPostfixUnaryExpression(n)||
          ts.isPrefixUnaryExpression(n)&&![ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken].includes(n.operator)||
          ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment)return false;
        return !ts.forEachChild(n,child=>!pure(child)||undefined);
      };
      if(!valid||![...functions.values(),...constants.values(),right].every(pure))continue;
      if(nodes.some(n=>(ts.isImportDeclaration(n)||ts.isExportDeclaration(n))&&n.moduleSpecifier&&
        ts.isStringLiteral(n.moduleSpecifier)&&project.resolve(n.getSourceFile().fileName,n.moduleSpecifier.text)===file))continue;
      const literal=(expr:ts.Expression)=>{
        let value=unwrap(expr);
        for(let i=0;i<20&&ts.isIdentifier(value);i++){
          const fn=functions.get(value.text);if(fn)return fn;
          const init=constants.get(value.text);
          if(!init||init.pos>=value.pos)return;
          value=unwrap(init);
        }
        return ts.isObjectLiteralExpression(value)||ts.isArrowFunction(value)||ts.isFunctionExpression(value)?value:undefined;
      };
      const object=literal(right);
      if(!object||ts.isObjectLiteralExpression(object)&&object.properties.length>64)continue;
      const member=(name:string)=>{
        if(named)return named===name?object:undefined;
        if(!ts.isObjectLiteralExpression(object))return;
        const props=object.properties.filter(p=>p.name&&(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name))&&p.name.text===name);
        const prop=props[0];
        if(props.length!==1||object.properties.some(ts.isSpreadAssignment))return;
        return ts.isPropertyAssignment(prop)?literal(prop.initializer):ts.isShorthandPropertyAssignment(prop)?literal(prop.name):undefined;
      };
      const links=new Map<ts.Node,ts.Expression>();
      const calls=new Map<ts.CallExpression,Fn>();
      const connect=(use:ts.Expression,target:Fn|ts.ObjectLiteralExpression)=>{
        if(ts.isObjectLiteralExpression(target)){
          if(!safeKdfUse(use))return false;
          links.set(use,target);
        }else{
          const call=use.parent;
          if(!ts.isCallExpression(call)||call.expression!==use||call.questionDotToken||
            call.arguments.some(ts.isSpreadElement)||!safeKdfUse(call))return false;
          calls.set(call,target);
        }
        return true;
      };
      const consume=(use:ts.Expression):boolean=>{
        const owner=use.parent;
        if(ts.isPropertyAccessExpression(owner)&&owner.expression===use){
          const field=member(owner.name.text);
          return !!field&&connect(owner,field);
        }
        return !named&&connect(use,object);
      };
      for(const request of requests){
        if(file.endsWith(".cjs")&&!(request.arguments[0] as ts.StringLiteral).text.endsWith(".cjs")||request.arguments.length!==1||request.questionDotToken||/\.(mjs|mts)$/.test(request.getSourceFile().fileName)){valid=false;break;}
        const decl=request.parent;
        if(!ts.isVariableDeclaration(decl)){if(!consume(request))valid=false;continue;}
        if(!ts.isVariableDeclarationList(decl.parent)||!(decl.parent.flags&ts.NodeFlags.Const)||conditionalDeclaration(decl)||
          ts.isVariableStatement(decl.parent.parent)&&decl.parent.parent.modifiers?.length){valid=false;break;}
        if(ts.isObjectBindingPattern(decl.name)){
          for(const part of decl.name.elements){
            const field=member((part.propertyName||part.name).getText());
            const binding=symbol(part.name);
            if(!field||part.initializer||part.dotDotDotToken||!ts.isIdentifier(part.name)||!binding||writes.has(binding)){valid=false;break;}
            for(const ref of nodes){
              if(++resolutions>100000*scale){summary.limitReached=true;return;}
              if(ts.isIdentifier(ref)&&ref!==part.name&&symbol(ref)===binding){
                if(ref.pos<decl.end||!connect(ref,field))valid=false;
              }
            }
          }
        }else if(ts.isIdentifier(decl.name)){
          const binding=symbol(decl.name);
          if(!binding||writes.has(binding)){valid=false;break;}
          for(const ref of nodes){
            if(++resolutions>100000*scale){summary.limitReached=true;return;}
            if(ts.isExportSpecifier(ref)&&checker.getExportSpecifierLocalTargetSymbol(ref)===binding)valid=false;
            if(ts.isIdentifier(ref)&&ref!==decl.name&&symbol(ref)===binding&&(ref.pos<decl.end||!consume(ref)))valid=false;
          }
        }else valid=false;
      }
      if(valid&&(links.size||calls.size)){
        for(const [call,fn] of calls){
          commonCalls.set(call,fn);
          commonFactories.add(fn);
        }
        for(const [use,expr] of links)commonOptions.set(use,expr);
        for(const request of requests){
          const index=project.issues.findIndex(issue=>issue.path===request.getSourceFile().fileName&&issue.reason==="unsupported-commonjs-module"&&issue.module===(request.arguments[0] as ts.StringLiteral).text);
          if(index>=0)project.issues.splice(index,1);
        }
      }
    }
  };
  // Exact built-in Object.assign is admitted only for fresh empty targets and
  // closed literal sources. Any explicit namespace escape, alias, mutation or
  // access outside the supported direct spelling invalidates its authority.
  const objectAssign = (call:ts.CallExpression) => {
    const member=unwrap(call.expression);
    if(call.questionDotToken||!ts.isPropertyAccessExpression(member)||member.questionDotToken||member.name.text!=="assign")return false;
    const base=unwrap(member.expression);
    return ts.isIdentifier(base)&&base.text==="Object"&&!symbol(base)?.declarations?.length;
  };
  const objectAssignUnsafe=nodes.some(part=>{
    if(ts.isIdentifier(part)&&part.text==="Object"&&!symbol(part)?.declarations?.length){
      const member=part.parent;
      return !ts.isPropertyAccessExpression(member)||member.expression!==part||!ts.isCallExpression(member.parent)||
        member.parent.expression!==member||!objectAssign(member.parent);
    }
    if(ts.isIdentifier(part)&&["globalThis","window","self"].includes(part.text)&&!symbol(part)?.declarations?.length){
      const owner=part.parent;
      if(ts.isPropertyAccessExpression(owner)&&owner.expression===part)return owner.name.text==="Object";
      if(ts.isElementAccessExpression(owner)&&owner.expression===part)
        return !owner.argumentExpression||!ts.isStringLiteralLike(owner.argumentExpression)||owner.argumentExpression.text==="Object";
      return true;
    }
    if(ts.isPropertyAccessExpression(part)&&["__proto__","prototype","constructor"].includes(part.name.text))return true;
    if(ts.isElementAccessExpression(part)&&part.argumentExpression&&ts.isStringLiteralLike(part.argumentExpression)&&["__proto__","prototype","constructor"].includes(part.argumentExpression.text))return true;
    return false;
  });
  const kdfObject = (expression: ts.Expression, call: ts.CallExpression, seen=new Set<ts.Symbol>(), allowed=new Set<ts.Node>(), depth=0, frame?:Frame): Map<string,(Value|undefined)[]> | undefined => {
    if(depth>20){skip("kdf-object-depth");return;}
    const imported=commonOptions.get(expression);
    if(imported){
      const fields=kdfObject(imported,call,seen,allowed,depth+1);
      return fields&&new Map([...fields].map(([key,values])=>[key,values.map(v=>v?{...v,evidence:[...v.evidence,trace(expression,"kdf-commonjs-import")].slice(-16)}:undefined)]));
    }
    const node=unwrap(expression);
    if(ts.isObjectLiteralExpression(node)){
      if(node.properties.length>64)return;
      const fields=new Map<string,(Value|undefined)[]>(),own=new Set<string>();
      for(const property of node.properties){
        if(ts.isSpreadAssignment(property)){
          const uses=new Set(allowed);uses.add(property.expression);
          const spread=kdfObject(property.expression,call,seen,uses,depth+1,frame);if(!spread)return;
          for(const [key,values] of spread)fields.set(key,values);
        }else if((ts.isPropertyAssignment(property)||ts.isShorthandPropertyAssignment(property))&&
          (ts.isIdentifier(property.name)||ts.isStringLiteral(property.name))&&property.name.text!=="__proto__"){
          const key=property.name.text;
          const captured=resolve(ts.isPropertyAssignment(property)?property.initializer:property.name,0,frame);
          fields.set(key,own.has(key)?[...(fields.get(key)||[]),captured]:[captured]);own.add(key);
        }else return;
        if(fields.size>64)return;
      }
      return fields;
    }
    if(ts.isCallExpression(node)){
      if(objectAssign(node)){
        if(objectAssignUnsafe||node.arguments.length<2||node.arguments.length>9||node.arguments.some(ts.isSpreadElement))return;
        const target=unwrap(node.arguments[0]);
        if(!ts.isObjectLiteralExpression(target)||target.properties.length!==0)return;
        const fields=new Map<string,(Value|undefined)[]>();
        for(const arg of node.arguments.slice(1)){
          const source=unwrap(arg);
          if(!ts.isObjectLiteralExpression(source))return;
          const own=kdfObject(source,call,seen,allowed,depth+1,frame);
          if(!own||[...own.values()].some(values=>values.some(value=>!value||!["integer","literal"].includes(value.kind))))return;
          for(const [key,values] of own){
            fields.set(key,values.map(value=>value?{...value,evidence:[...value.evidence,trace(node,"kdf-object-assign")].slice(-16)}:undefined));
          }
          if(fields.size>64)return;
        }
        return fields;
      }
      const captured=resolve(node,depth+1,frame);
      if(captured?.kind!=="kdf-options"||!captured.options)return;
      return new Map([...captured.options].map(([key,values])=>[key,values.map(value=>value?{...value,
        evidence:[...value.evidence,...captured.evidence].slice(-16),chains:captured.chains}:undefined)]));
    }
    if(project&&(ts.isIdentifier(node)||ts.isPropertyAccessExpression(node))){
      let target:ExportTarget|undefined;
      const declaration=ts.isIdentifier(node)?symbol(node)?.declarations?.[0]:undefined;
      if(declaration&&(ts.isImportSpecifier(declaration)||ts.isImportClause(declaration))){
        const clause=ts.isImportSpecifier(declaration)?declaration.parent.parent:declaration;
        if(clause.isTypeOnly||ts.isImportSpecifier(declaration)&&declaration.isTypeOnly)return;
        const specifier=clause.parent.moduleSpecifier;
        const file=ts.isStringLiteral(specifier)&&project.resolve(node.getSourceFile().fileName,specifier.text);
        target=file?project.exported(file,ts.isImportSpecifier(declaration)?(declaration.propertyName||declaration.name).text:"default"):undefined;
        if(!target)return;
      }else if(ts.isPropertyAccessExpression(node)){
        const base=resolve(node.expression,depth+1,frame);
        target=base?.kind==="module"?project.exported(base.text,node.name.text):undefined;
        if(!target)return;
      }
      if(target){
        const binding=target.binding||(target.node&&ts.isIdentifier(target.node)?symbol(target.node):undefined);
        const decl=binding?.declarations?.[0];
        if(!binding||!decl||!ts.isVariableDeclaration(decl)||!decl.initializer||!ts.isVariableDeclarationList(decl.parent)||
          !(decl.parent.flags&ts.NodeFlags.Const)||conditionalDeclaration(decl)||!safeKdfBinding(binding))return;
        const fields=kdfObject(decl.initializer,call,new Set(seen).add(binding),allowed,depth+1,frame);
        return fields&&new Map([...fields].map(([key,values])=>[key,values.map(value=>value?{...value,evidence:[...value.evidence,trace(node,"kdf-module-options")].slice(-16)}:undefined)]));
      }
    }
    if(!ts.isIdentifier(node)||seen.size>=20) return;
    const binding=symbol(node);if(!binding||seen.has(binding)||writes.has(binding)||binding.declarations?.length!==1)return;
    for(let context=frame;context;context=context.parent)if(context.env.has(binding)){
      const captured=context.env.get(binding);
      return captured?.kind==="kdf-options"&&safeKdfBinding(binding)?captured.options:undefined;
    }
    const declaration=binding.declarations[0];
    if(!ts.isVariableDeclaration(declaration)||!declaration.initializer||!ts.isVariableDeclarationList(declaration.parent)||
      !(declaration.parent.flags&ts.NodeFlags.Const)||conditionalDeclaration(declaration)||(!project&&declaration.getSourceFile()!==call.getSourceFile())||(declaration.getSourceFile()===node.getSourceFile()&&declaration.getStart()>=node.getStart()))return;
    if(ts.isVariableStatement(declaration.parent.parent)&&!project&&declaration.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return;
    if(!safeKdfBinding(binding))return;
    const next=new Set(seen);next.add(binding);
    return kdfObject(declaration.initializer,call,next,allowed,depth+1,frame);
  };
  let flowEnabled = false, promisifyUnsafe = false;
  const resolvingInitializers=new Set<ts.VariableDeclaration>();
  const resolveTarget = (target: ExportTarget | undefined, depth=0): Value | undefined => {
    if(!target || moduleObjectsUnsafe) return;
    if(++resolutions > 100000*scale || depth>20) {summary.limitReached=true;return;}
    if(target.providerNamespace&&target.provider&&target.node)
      return {kind:target.provider==="node:crypto"?"namespace":"util-namespace",text:target.provider,evidence:[trace(target.node,"provider-namespace-re-export")]};
    if(target.provider && target.providerName && target.node) {
      if(target.provider==="node:crypto"&&APIS.has(target.providerName))
        return {kind:"callee",text:target.providerName,evidence:[trace(target.node,"provider-re-export")]};
      if(target.provider==="node:util"&&target.providerName==="promisify")
        return {kind:"promisifier",text:"node:util.promisify",evidence:[trace(target.node,"provider-re-export")]};
      return;
    }
    if(target.module) return {kind:"module",text:target.module,evidence:[]};
    if(target.binding) {
      // The exact symbol is immutable across this synchronous declaration
      // audit; target itself is narrowed/reassigned later in the function.
      const binding=target.binding,group=binding.declarations;
      if(writes.has(binding)||!group?.length)return;
      if(group.length!==1){
        const implementation=target.node;
        if(target.overloadImplementation&&implementation&&ts.isFunctionDeclaration(implementation)&&implementation.body&&
           group.includes(implementation)&&group.every(d=>ts.isFunctionDeclaration(d)&&!!d.name&&
             symbol(d.name)===binding&&!d.modifiers?.some(m=>m.kind===ts.SyntaxKind.DeclareKeyword)&&(!d.body||d===implementation)))
          return {kind:"function",text:"module-function",fn:implementation,evidence:[trace(implementation,"module-overload-implementation")]};
        return;
      }
      const declaration=group[0];
      const imported=importValue(declaration);
      if(imported) return imported;
      if(ts.isVariableDeclaration(declaration) && declaration.initializer) return resolve(declaration.initializer,depth+1);
      if(ts.isBindingElement(declaration)){
        // The graph admits only exported top-level immutable bindings.
        let pattern:ts.Node=declaration.parent;
        while(ts.isBindingElement(pattern.parent))pattern=pattern.parent.parent;
        const variable=pattern.parent;
        if(ts.isVariableDeclaration(variable)&&ts.isVariableDeclarationList(variable.parent)&&
           (variable.parent.flags&ts.NodeFlags.Const)&&ts.isVariableStatement(variable.parent.parent)&&
           ts.isSourceFile(variable.parent.parent.parent)){
          const value=resolveDestructured(declaration,depth+1,undefined,true);
          if(value)return {...value,evidence:[...value.evidence,trace(declaration,"module-export-destructure")].slice(-16)};
        }
      }
      if(ts.isFunctionDeclaration(declaration)) target={node:declaration};
    }
    if(target.node && ts.isFunctionDeclaration(target.node) && target.node.body)
      return {kind:"function",text:"module-function",fn:target.node,evidence:[trace(target.node,"module-export")]};
    if(target.node && ts.isExpression(target.node)) return resolve(target.node,depth+1);
  };
  // Finite statement-order transfer for a local mutable lexical callable.
  // This is intentionally not a general SSA/control-flow interpreter: audit
  // all references for capture/escape first, restrict writes to simple
  // expression-statement assignment chains, and join a branch only if both
  // values are the same directly sourced Node callable. Unknown or unsupported
  // writes invalidate the value; loops retain it only when every write agrees
  // with the incoming value (including the zero-iteration path).
  let orderedRefs: Map<ts.Symbol,ts.Identifier[]>|undefined;
  const orderedAudits=new Map<ts.Symbol,{declaration:ts.VariableDeclaration;assignments:Map<ts.ExpressionStatement,ts.Expression>}|null>();
  const orderedCallable=(node:ts.Identifier,binding:ts.Symbol,depth:number):Value|undefined=>{
    if(depth>12||dynamicScopeFiles.size||!writes.has(binding))return;
    const lift=(item:ts.Node):ts.Node=>{
      let result=item;
      while(result.parent&&harmlessWrapper(result.parent,result))result=result.parent;
      return result;
    };
    const use=lift(node);
    const directCall=(item:ts.Node)=>ts.isCallExpression(item.parent)&&item.parent.expression===item&&!item.parent.questionDotToken;
    const constSnapshot=(item:ts.Node)=>ts.isVariableDeclaration(item.parent)&&topConstAlias(item.parent)&&item.parent.initializer===item;
    if(!directCall(use)&&!constSnapshot(use))return;
    for(let p=node.parent;p&&!ts.isSourceFile(p);p=p.parent)
      if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleDeclaration(p))return;
    const file=node.getSourceFile();
    let audit=orderedAudits.get(binding);
    if(audit===undefined){
      if(orderedAudits.size>=128*scale)return;
      orderedAudits.set(binding,null);
      const declarations=runtimeDeclarations(binding),decl=declarations[0];
      if(declarations.length!==1||!ts.isVariableDeclaration(decl)||!ts.isIdentifier(decl.name)||
         !ts.isVariableDeclarationList(decl.parent)||!(decl.parent.flags&ts.NodeFlags.Let)||
         !ts.isVariableStatement(decl.parent.parent)||!ts.isSourceFile(decl.parent.parent.parent)||
         decl.getSourceFile()!==file||decl.parent.parent.modifiers?.length)return;
      if(!orderedRefs){
        orderedRefs=new Map();
        for(const n of nodes)if(ts.isIdentifier(n)){
          if(++resolutions>100000*scale){summary.limitReached=true;return;}
          const b=ts.isExportSpecifier(n.parent)?
            checker.getExportSpecifierLocalTargetSymbol(n.parent):symbol(n);
          if(b){let refs=orderedRefs.get(b);if(!refs)orderedRefs.set(b,refs=[]);refs.push(n);}
        }
      }
      const refs=orderedRefs.get(binding)||[];
      if(refs.length>128)return;
      const assignments=new Map<ts.ExpressionStatement,ts.Expression>();
      for(const ref of refs){
        if(++resolutions>100000*scale){summary.limitReached=true;return;}
        if(ref===decl.name)continue;
        if(ref.getSourceFile()!==file||ref.getStart()<=decl.getEnd())return;
        for(let p=ref.parent;p&&!ts.isSourceFile(p);p=p.parent)
          if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleDeclaration(p))return;
        const item=lift(ref);
        if(directCall(item))continue;
        // Reading the current function into a local const does not mutate
        // the binding. Require every use of that copy to be a direct call.
        const copy=item.parent;
        if(ts.isVariableDeclaration(copy)&&copy.initializer===item&&ts.isIdentifier(copy.name)&&
           ts.isVariableDeclarationList(copy.parent)&&(copy.parent.flags&ts.NodeFlags.Const)&&
           ts.isVariableStatement(copy.parent.parent)&&ts.isSourceFile(copy.parent.parent.parent)&&
           !copy.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)){
          const alias=symbol(copy.name),uses=alias&&orderedRefs.get(alias);
          if(alias&&!writes.has(alias)&&runtimeDeclarations(alias).length===1&&uses&&uses.length<=32&&
             uses.every(r=>r===copy.name||(r.getSourceFile()===file&&r.getStart()>copy.getEnd()&&
               ts.isCallExpression(r.parent)&&r.parent.expression===r&&!r.parent.questionDotToken)))continue;
        }
        if(!ts.isBinaryExpression(item.parent)||item.parent.left!==item||
           item.parent.operatorToken.kind!==ts.SyntaxKind.EqualsToken)return;
        let root:ts.Node=item.parent;
        while(root.parent&&ts.isBinaryExpression(root.parent)&&root.parent.right===root&&
              root.parent.operatorToken.kind===ts.SyntaxKind.EqualsToken)root=root.parent;
        if(!ts.isExpressionStatement(root.parent)||root.parent.expression!==root||!ts.isBinaryExpression(root))return;
        let expr:ts.Expression=root;
        while(ts.isBinaryExpression(expr)&&expr.operatorToken.kind===ts.SyntaxKind.EqualsToken){
          if(!ts.isIdentifier(expr.left))return;
          expr=expr.right;
        }
        assignments.set(root.parent,expr);
      }
      if(!assignments.size)return;
      audit={declaration:decl,assignments};orderedAudits.set(binding,audit);
    }
    if(!audit||audit.declaration.getSourceFile()!==file)return;
    // Mutable value proof may only originate from an unchanged direct import,
    // immutable lexical alias, or exact literal builtin require member.
    const stable=(expression:ts.Expression|undefined,dep=0):Value|undefined=>{
      if(!expression||dep>8||++resolutions>100000*scale){if(resolutions>100000*scale)summary.limitReached=true;return;}
      const expr=unwrap(expression);
      if(ts.isIdentifier(expr)){
        const b=symbol(expr),d=b&&runtimeDeclarations(b);
        if(!b||writes.has(b)||!d||d.length!==1)return;
        const origin=d[0];
        if(ts.isImportSpecifier(origin)&&moduleName(origin.parent.parent.parent)){
          const v=importValue(origin);
          return v?.kind==="callee"&&!v.adaptedCallback?v:undefined;
        }
        if(ts.isVariableDeclaration(origin)&&origin.initializer&&ts.isVariableDeclarationList(origin.parent)&&
           (origin.parent.flags&ts.NodeFlags.Const)&&ts.isVariableStatement(origin.parent.parent)&&
           ts.isSourceFile(origin.parent.parent.parent)&&origin.getSourceFile()===file&&origin.getEnd()<expr.getStart())
          return stable(origin.initializer,dep+1);
      }
      if(ts.isPropertyAccessExpression(expr)&&!expr.questionDotToken&&APIS.has(expr.name.text)){
        const base=unwrap(expr.expression);
        // Apply the same immutable import proof used for direct calls to
        // ordered assignments. The outer provider-escape audit still applies.
        if(ts.isIdentifier(base)&&directProviderAlias(expr)){
          const v=resolve(expr,depth+dep+1);
          return v?.kind==="callee"&&!v.adaptedCallback?v:undefined;
        }
        if(ts.isCallExpression(base)&&ts.isIdentifier(base.expression)&&base.expression.text==="require"&&
           !base.questionDotToken&&base.arguments.length===1&&ts.isStringLiteral(base.arguments[0])&&
           ["node:crypto","crypto"].includes(base.arguments[0].text)&&!requireWritten&&!requireShadowFiles.has(file.fileName)&&
           !/\.(?:mjs|mts)$/i.test(file.fileName)&&!symbol(base.expression)?.declarations?.length)
          {
            const v=resolve(expr,depth+dep+1);
            return v?.kind==="callee"&&!v.adaptedCallback?v:undefined;
          }
      }
    };
    const same=(a:Value|undefined,b:Value|undefined):Value|undefined=>a&&b&&a.kind==="callee"&&b.kind==="callee"&&
      a.text===b.text&&!a.adaptedCallback&&!b.adaptedCallback?
      {...a,evidence:[...a.evidence,...b.evidence].slice(-12)}:undefined;
    const assigned=audit.assignments;
    let work=0;
    const within=(statement:ts.Node)=>[...assigned].filter(([n])=>n.getStart()>=statement.getStart()&&n.getEnd()<=statement.getEnd());
    const transfer=(statement:ts.Statement,incoming:Value|undefined,dep=0):Value|undefined=>{
      if(++work>128||dep>8)return;
      const relevant=within(statement);
      if(!relevant.length)return incoming;
      if(ts.isExpressionStatement(statement)&&assigned.has(statement))return stable(assigned.get(statement));
      if(ts.isBlock(statement)){
        let value=incoming;
        for(const child of statement.statements)value=transfer(child,value,dep+1);
        return value;
      }
      if(ts.isIfStatement(statement)){
        const a=transfer(statement.thenStatement,incoming,dep+1);
        const b=statement.elseStatement?transfer(statement.elseStatement,incoming,dep+1):incoming;
        return same(a,b);
      }
      if(ts.isIterationStatement(statement,false)||ts.isSwitchStatement(statement)||ts.isTryStatement(statement)){
        // Any potentially abrupt path can preserve only a value already
        // known on entry and identical at every syntactic assignment.
        let value=incoming;
        for(const [,rhs] of relevant)value=same(value,stable(rhs));
        if(ts.isTryStatement(statement)&&statement.finallyBlock){
          // A single unconditional finally assignment is guaranteed on paths
          // reaching the next statement; more complex abrupt paths abstain.
          const body=statement.finallyBlock.statements;
          if(body.length===1&&ts.isExpressionStatement(body[0])&&assigned.has(body[0]))return stable(assigned.get(body[0]));
        }
        return value;
      }
      return undefined;
    };
    let statement:ts.Node=node;
    while(statement.parent&&!ts.isSourceFile(statement.parent))statement=statement.parent;
    if(!ts.isStatement(statement)||statement.getStart()<=audit.declaration.getEnd()||within(statement).length)return;
    let current=stable(audit.declaration.initializer);
    for(const s of file.statements){
      if(s===statement)break;
      if(s.getStart()<audit.declaration.getEnd())continue;
      current=transfer(s,current);
      if(work>128)return;
    }
    return current?{...current,evidence:[...current.evidence,trace(audit.declaration,"lexical-binding"),trace(node,"ordered-callable-transfer")].slice(-12)}:undefined;
  };
  // Isolated/same-module overload sets have the same erased-signature
  // boundary as the project graph's audited exported sets. A type signature
  // never supplies an argument value. Require all runtime declarations to
  // belong to one contiguous top-level group and exactly one final body.
  const localOverloadCache=new Map<ts.Symbol,ts.FunctionDeclaration|null>();
  const localStatementOrder=new WeakMap<ts.SourceFile,Map<ts.Statement,number>>();
  const localOverload=(binding:ts.Symbol,ref:ts.Identifier):ts.FunctionDeclaration|undefined=>{
    const file=ref.getSourceFile(),declarations=binding.declarations||[];
    if(file.isDeclarationFile||!/\.(?:[cm]?ts|tsx)$/.test(file.fileName)||dynamicScopeFiles.has(file.fileName)||
       writes.has(binding)||declarations.length<2||declarations.length>64||declarations.some(d=>d.getSourceFile()!==file))return;
    if(localOverloadCache.has(binding))return localOverloadCache.get(binding)||undefined;
    localOverloadCache.set(binding,null);
    let indexed=localStatementOrder.get(file);
    if(!indexed){indexed=new Map(file.statements.map((node,index)=>[node,index]));localStatementOrder.set(file,indexed);}
    const order=indexed;
    const all=declarations.filter((d):d is ts.FunctionDeclaration=>ts.isFunctionDeclaration(d));
    if(all.length!==declarations.length)return;
    const flags=ts.getCombinedModifierFlags(all[0]);
    if(flags!==ts.ModifierFlags.None&&flags!==ts.ModifierFlags.Export&&flags!==(ts.ModifierFlags.Export|ts.ModifierFlags.Default))return;
    if(!all.every(d=>d.parent===file&&d.getSourceFile()===file&&d.name&&symbol(d.name)===binding&&
       ts.getCombinedModifierFlags(d)===flags&&!d.asteriskToken&&order.has(d)))return;
    const ordered=[...all].sort((a,b)=>order.get(a)!-order.get(b)!);
    const first=order.get(ordered[0])!;
    if(!ordered.every((d,index)=>order.get(d)===first+index&&Boolean(d.body)===(index===ordered.length-1)))return;
    const implementation=ordered[ordered.length-1];
    localOverloadCache.set(binding,implementation);return implementation;
  };
  const resolve = (expression: ts.Expression, depth = 0, frame?: Frame): Value | undefined => {
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return; }
    const node = unwrap(expression);
    const integer=(n:bigint,parts:Value[]=[]) => n>=BigInt(Number.MIN_SAFE_INTEGER)&&n<=BigInt(Number.MAX_SAFE_INTEGER)?{kind:"integer" as const,text:String(n),evidence:[...parts.flatMap(p=>p.evidence),trace(node,"bounded-integer")].slice(-12),conditional:parts.some(p=>p.conditional)}:undefined;

    // Primitive-only short-circuit and conditional selection. Statically
    // chosen branches do not evaluate an unused expression. On ambiguity
    // keep only an identical string/integer value proven in both branches;
    // callable/object identity is not established by equal labels.
    // No implicit coercion, arbitrary property access or runtime evaluation.
    const truth=(expr:ts.Expression):boolean|undefined=>{
      const n=unwrap(expr);
      if(n.kind===ts.SyntaxKind.TrueKeyword)return true;
      if(n.kind===ts.SyntaxKind.FalseKeyword||n.kind===ts.SyntaxKind.NullKeyword)return false;
      if(ts.isStringLiteralLike(n))return n.text.length>0;
      if(ts.isNumericLiteral(n)&&Number.isSafeInteger(Number(n.text)))return Number(n.text)!==0;
      if(ts.isIdentifier(n)){
        const b=symbol(n),d=b&&runtimeDeclarations(b);
        if(!b||writes.has(b)||!d||d.length!==1)return;
        const decl=d[0];
        if(!ts.isVariableDeclaration(decl)||!decl.initializer||
           !ts.isVariableDeclarationList(decl.parent)||!(decl.parent.flags&ts.NodeFlags.Const)||
           !ts.isVariableStatement(decl.parent.parent)||!ts.isSourceFile(decl.parent.parent.parent)||
           decl.getSourceFile()!==n.getSourceFile()||decl.getEnd()>=n.getStart()||
           conditionalDeclaration(decl)||dynamicScopeFiles.has(n.getSourceFile().fileName))return;
        // Do not infer execution order through hoisted function/class bodies.
        for(let p=n.parent;p&&!ts.isSourceFile(p);p=p.parent)
          if(ts.isFunctionLike(p)||ts.isClassDeclaration(p)||ts.isClassExpression(p)||ts.isModuleDeclaration(p))return;
        const value=unwrap(decl.initializer);
        if(value.kind===ts.SyntaxKind.TrueKeyword)return true;
        if(value.kind===ts.SyntaxKind.FalseKeyword)return false;
      }
      return undefined;
    };
    const selected=(v:Value|undefined,kind:string):Value|undefined=>v?{...v,evidence:[...v.evidence,trace(node,kind)].slice(-16)}:undefined;
    if(ts.isConditionalExpression(node)){
      const t=truth(node.condition);
      if(t!==undefined)return selected(resolve(t?node.whenTrue:node.whenFalse,depth+1,frame),"literal-conditional-selection");
      if(identicalPrivateSnapshot(node.whenTrue,node.whenFalse,node)){
        const value=resolve(node.whenTrue,depth+1,frame);
        if(value?.kind==="callee"&&!value.adaptedCallback)return selected(value,"identical-private-callable-snapshot");
      }
      // An unknown condition can itself alter provider/module state. Do not
      // recover identity on unknown condition by matching branch labels.
      if(ts.isIdentifier(unwrap(node.condition))){
        const a=resolve(node.whenTrue,depth+1,frame),b=resolve(node.whenFalse,depth+1,frame);
        if(a&&b&&["literal","integer"].includes(a.kind)&&a.kind===b.kind&&a.text===b.text)
          return {...a,evidence:[...a.evidence,...b.evidence,trace(node,"identical-conditional-values")].slice(-16),conditional:Boolean(a.conditional||b.conditional)};
        const x=unwrap(node.whenTrue),y=unwrap(node.whenFalse);
        if(a&&b&&a.kind==="callee"&&b.kind==="callee"&&a.text===b.text&&!a.adaptedCallback&&!b.adaptedCallback&&
           identicalDirectProvider(x,y))
          return selected(a,"identical-lexical-callable");
        const directRequire=(n:ts.Expression)=>ts.isCallExpression(n)&&!n.questionDotToken&&
          ts.isIdentifier(n.expression)&&n.expression.text==="require"&&n.arguments.length===1&&
          ts.isStringLiteral(n.arguments[0])&&["crypto","node:crypto"].includes(n.arguments[0].text);
        if(a?.kind==="namespace"&&b?.kind==="namespace"&&directRequire(x)&&directRequire(y))return selected(a,"identical-builtin-namespace");
      }
      return;
    }
    if(ts.isBinaryExpression(node)){
      const op=node.operatorToken.kind,l=unwrap(node.left);
      if(op===ts.SyntaxKind.QuestionQuestionToken){
        if(l.kind===ts.SyntaxKind.NullKeyword)
          return selected(resolve(node.right,depth+1,frame),"literal-nullish-fallback");
        // Explicit primitive literal is definitely non-nullish. A shadowable
        // identifier or a potentially effectful left expression stays unknown.
        if(truth(l)!==undefined)return selected(resolve(node.left,depth+1,frame),"literal-nullish-present");
        return;
      }
      if(op===ts.SyntaxKind.BarBarToken||op===ts.SyntaxKind.AmpersandAmpersandToken){
        const t=truth(l);if(t===undefined)return;
        return selected(resolve((op===ts.SyntaxKind.BarBarToken?!t:t)?node.right:node.left,depth+1,frame),"literal-short-circuit-selection");
      }
    }
    if(ts.isNumericLiteral(node)){const n=Number(node.text);return Number.isSafeInteger(n)?integer(BigInt(n)):undefined;}
    if(ts.isPrefixUnaryExpression(node)&&[ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken].includes(node.operator)){
      const operand=resolve(node.operand,depth+1,frame);if(operand?.kind==="integer")return integer((node.operator===ts.SyntaxKind.MinusToken?-BigInt(1):BigInt(1))*BigInt(operand.text),[operand]);
    }
    if(ts.isBinaryExpression(node)&&[ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken,ts.SyntaxKind.AsteriskToken,ts.SyntaxKind.SlashToken,ts.SyntaxKind.PercentToken,ts.SyntaxKind.AsteriskAsteriskToken].includes(node.operatorToken.kind)){
      const a=resolve(node.left,depth+1,frame),b=resolve(node.right,depth+1,frame);
      if(node.operatorToken.kind===ts.SyntaxKind.PlusToken&&a&&b&&(a.kind==="literal"||b.kind==="literal")&&
         ["literal","integer"].includes(a.kind)&&["literal","integer"].includes(b.kind)&&a.text.length+b.text.length<=256)
        return {kind:"literal",text:a.text+b.text,evidence:[...a.evidence,...b.evidence,trace(node,"concatenation")].slice(-12),chains:[...(a.chains||[]),...(b.chains||[])],conditional:Boolean(a.conditional||b.conditional)};
      if(a?.kind==="integer"&&b?.kind==="integer"){
        const x=BigInt(a.text),y=BigInt(b.text);let n:bigint|undefined;
        switch(node.operatorToken.kind){case ts.SyntaxKind.PlusToken:n=x+y;break;case ts.SyntaxKind.MinusToken:n=x-y;break;case ts.SyntaxKind.AsteriskToken:n=x*y;break;case ts.SyntaxKind.SlashToken:if(y!==BigInt(0)&&x%y===BigInt(0))n=x/y;break;case ts.SyntaxKind.PercentToken:if(y!==BigInt(0))n=x%y;break;case ts.SyntaxKind.AsteriskAsteriskToken:if(y>=BigInt(0)&&y<=BigInt(53))n=x**y;break;}
        return n===undefined?undefined:integer(n,[a,b]);
      }
    }
    // Cooked, untagged template strings are equivalent to string
    // concatenation only when every substitution is proven a string value.
    // No implicit object/number coercion, tagged template or execution.
    if (ts.isTemplateExpression(node)) {
      let text=node.head.text;
      const parts:Value[]=[];
      if(node.templateSpans.length>16||text.length>256)return;
      for(const span of node.templateSpans){
        const part=resolve(span.expression,depth+1,frame);
        // Direct safe integer literal substitutions have a deterministic
        // decimal primitive string representation. Do not extend to numeric
        // aliases, object coercion or tagged templates.
        const direct=unwrap(span.expression);
        if(!part||(part.kind!=="literal"&&!(part.kind==="integer"&&ts.isNumericLiteral(direct)))||text.length+part.text.length+span.literal.text.length>256)return;
        parts.push(part);text+=part.text+span.literal.text;
      }
      return {kind:"literal",text,evidence:[...parts.flatMap(part=>part.evidence),trace(node,"template-concatenation")].slice(-12),
        chains:parts.flatMap(part=>part.chains||[]),conditional:parts.some(part=>part.conditional)};
    }
    if (ts.isStringLiteralLike(node)) return node.text.length <= 256
      ? { kind: "literal", text: node.text, evidence: [trace(node, "literal")] } : undefined;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require" &&
      !/\.(?:mjs|mts)$/i.test(node.getSourceFile().fileName) &&
      !symbol(node.expression)?.declarations?.length && !requireWritten && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]) &&
      ["crypto", "node:crypto","util","node:util"].includes(node.arguments[0].text)) {
      const util=["util","node:util"].includes(node.arguments[0].text);
      return {kind:util?"util-namespace":"namespace",text:util?"node:util":"node:crypto",evidence:[trace(node,"require")]};
    }
    if(project && ts.isCallExpression(node) && ts.isIdentifier(node.expression)&&node.expression.text==="require"&&
       /\.(?:cjs|cts)$/.test(node.getSourceFile().fileName)&&!node.questionDotToken&&!requireWritten&&
       !symbol(node.expression)?.declarations?.length&&node.arguments.length===1&&ts.isStringLiteral(node.arguments[0])) {
      const target=project.resolve(node.getSourceFile().fileName,node.arguments[0].text);
      if(target&&project.commonJs(target)&&!moduleObjectsUnsafe)
        return {kind:"module",text:target,evidence:[trace(node,"commonjs-module-import")]};
    }
    if(project&&ts.isAwaitExpression(node)&&!moduleObjectsUnsafe){
      const request=node.expression;
      if(ts.isCallExpression(request)&&request.expression.kind===ts.SyntaxKind.ImportKeyword&&
         request.arguments.length===1&&ts.isStringLiteral(request.arguments[0])&&
         request.arguments[0].text==="node:crypto"&&!request.questionDotToken)
        return {kind:"namespace",text:"node:crypto",evidence:[trace(node,"awaited-literal-import")]};
      const target=project.awaitedImport(node);
      if(target)return {kind:"module",text:target,evidence:[trace(node,"awaited-literal-import")]};
    }
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node))
      return { kind: "function", text: "local-function", fn: node, closure: frame, evidence: [trace(node, "function")] };
    if (ts.isCallExpression(node)) {
      const wrapper = resolve(node.expression,depth+1,frame);
      if(wrapper?.kind === "promisifier" && node.arguments.length===1 && !node.questionDotToken) {
        const callback = resolve(node.arguments[0],depth+1,frame);
        if(callback?.kind === "callee" && isReviewedNodeCallback(callback.text) && !callback.adaptedCallback && !promisifyUnsafe)
          return {...callback,adaptedCallback:true,evidence:[...callback.evidence,...wrapper.evidence,trace(node,"node-util-promisify")].slice(-16)};
      }
      return flowEnabled ? evaluateCall(node, frame) : undefined;
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const literalMember=resolveLiteralMember(node,depth,frame);if(literalMember)return literalMember;
      const privateMember=resolvePrivateCallableMember(node,depth,frame);if(privateMember)return privateMember;
      const base = resolve(node.expression, depth + 1, frame);
      const key = ts.isElementAccessExpression(node) && node.argumentExpression ? resolve(node.argumentExpression, depth + 1, frame) : undefined;
      const property = ts.isPropertyAccessExpression(node) ? node.name.text :
        key?.kind === "literal" ? key.text : undefined;
      if(base?.kind==="readonly-record"&&property!==undefined&&!node.questionDotToken){
        const selected=base.record?.get(property);
        if(selected)return {...selected,evidence:[...selected.evidence,...base.evidence,trace(node,"readonly-parameter-member")].slice(-16)};
      }
      if (base?.kind === "util-namespace" && property==="promisify" && !node.questionDotToken)
        return {kind:"promisifier",text:"node:util.promisify",evidence:[...base.evidence,trace(node,"member")]};
      if (base?.kind === "namespace" && property && APIS.has(property))
        return { kind: "callee", text: property, evidence: [...base.evidence, trace(node, "member")], chains: base.chains, conditional: base.conditional };
      if(base?.kind === "module" && property && project) {
        const value=resolveTarget(project.exported(base.text,property));
        if(value) return {...value,evidence:[...value.evidence,...base.evidence,trace(node,"module-member")].slice(-16)};
      }
    }
    if (!ts.isIdentifier(node)) return;
    const binding = symbol(node);
    if (!binding) return;
    if(writes.has(binding))return frame?undefined:orderedCallable(node,binding,depth);
    for (let context = frame; context; context = context.parent)
      if (context.env.has(binding)) return context.env.get(binding);
    const declarations = runtimeDeclarations(binding);
    if(declarations.length!==1){
      const implementation=localOverload(binding,node);
      if(implementation)return {kind:"function",text:"local-function",fn:implementation,closure:frame,evidence:[trace(implementation,"local-overload-implementation")]};
      return;
    }
    for (const declaration of declarations) {
      const imported = importValue(declaration);
      if (imported) return imported;
      if (ts.isFunctionDeclaration(declaration) && declaration.body && !conditionalDeclaration(declaration))
        return { kind: "function", text: "local-function", fn: declaration, closure: frame, evidence: [trace(declaration, "function")] };
      if (declaration.getSourceFile()===node.getSourceFile()&&declaration.getStart()>=node.getStart())continue;
      if(conditionalDeclaration(declaration)){
        // A direct immutable callable alias inside the same lexical statement
        // list remains valid on paths reaching the later use. Do not transfer
        // across a closure, another control-flow list or function/class body.
        if(ts.isVariableDeclaration(declaration)&&declaration.initializer&&directProviderAlias(declaration.initializer)&&
           ts.isVariableDeclarationList(declaration.parent)&&(declaration.parent.flags&ts.NodeFlags.Const)&&
           ts.isVariableStatement(declaration.parent.parent)&&ts.isBlock(declaration.parent.parent.parent)&&
           declaration.getSourceFile()===node.getSourceFile()&&!dynamicScopeFiles.has(node.getSourceFile().fileName)){
          let local:ts.Node=node;
          while(local.parent&&local.parent!==declaration.parent.parent.parent&&!ts.isStatement(local)&&
                !ts.isFunctionLike(local)&&!ts.isClassLike(local))local=local.parent;
          if(local.parent===declaration.parent.parent.parent&&local.getStart()>declaration.getEnd()){
            const v=resolve(declaration.initializer,depth+1,frame);
            if(v?.kind==="callee")return {...v,conditional:true,evidence:[...v.evidence,trace(declaration,"block-local-callable")].slice(-12)};
          }
        }
        continue;
      }
      let value: Value | undefined;
      if (ts.isVariableDeclaration(declaration) && declaration.initializer){
        if(resolvingInitializers.has(declaration)){skip("cyclic-initializer");continue;}
        resolvingInitializers.add(declaration);
        try{value=resolve(declaration.initializer,depth+1,frame);}finally{resolvingInitializers.delete(declaration);}
      }
      if(ts.isBindingElement(declaration)){
        let ordered=true;
        for(let p=node.parent;p&&!ts.isSourceFile(p);p=p.parent)
          if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleDeclaration(p)){ordered=false;break;}
        value=resolveDestructured(declaration,depth,frame,ordered);
      }
      if (value) return { ...value, evidence: [...value.evidence, trace(declaration, "binding")].slice(-12) };
    }
  };

  const resolveDestructured = (declaration:ts.BindingElement,depth:number,frame?:Frame,ordered=false):Value|undefined=>{
    let value=resolveClosedDestructure(declaration);
    if(!value&&ordered&&!frame)value=resolveFreshCallableDestructure(declaration,depth,frame);
    if(!value)value=resolvePrivateDestructure(declaration,depth,frame);
    if (!value && !declaration.initializer && !declaration.dotDotDotToken &&
      ts.isObjectBindingPattern(declaration.parent) && ts.isVariableDeclaration(declaration.parent.parent)) {
      const variable = declaration.parent.parent;
      const base = variable.initializer && resolve(variable.initializer, depth + 1, frame);
      const name = declaration.propertyName || declaration.name;
      const key = ts.isIdentifier(name)||ts.isStringLiteral(name) ? name.text :
        ts.isComputedPropertyName(name) ? ownComputedKey(name.expression) : undefined;
      if (base?.kind === "util-namespace" && key==="promisify")
        value={kind:"promisifier",text:"node:util.promisify",evidence:base.evidence};
      if (base?.kind === "namespace" && key!==undefined && APIS.has(key))
        value = { kind: "callee", text: key, evidence: base.evidence, chains: base.chains, conditional: base.conditional };
      if(base?.kind === "module" && key!==undefined && project)
        value=resolveTarget(project.exported(base.text,key),depth+1);
    }
    return value;
  };
  // A potentially mutated/escaped provider invalidates provider evidence for the
  // entire file, including captured aliases. Pattern findings remain available.
  const namespaceBinding = (binding: ts.Symbol | undefined, seen: Set<ts.Symbol>, depth: number, kind: "namespace" | "module" | "util-namespace" = "namespace"): boolean => {
    if (!binding || seen.has(binding)) return false;
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return false; }
    const next = new Set(seen).add(binding);
    return (binding.declarations || []).some(declaration => {
      if(importValue(declaration)?.kind===kind)return true;
      if((ts.isVariableDeclaration(declaration)||ts.isParameter(declaration))&&declaration.initializer)
        return mayNamespace(declaration.initializer,next,depth+1,kind);
      if(!ts.isBindingElement(declaration))return false;
      // A selected exported namespace may itself be a provider/module
      // receiver. Chase static own-name projection through a lexical
      // destructure rather than letting mutation of that receiver go unseen.
      // Unsupported/dynamic projections from a known module namespace can
      // select any export, and must be treated as potential namespace escape.
      if(declaration.initializer&&mayNamespace(declaration.initializer,next,depth+1,kind))return true;
      let pattern:ts.Node=declaration.parent;
      while(ts.isBindingElement(pattern.parent))pattern=pattern.parent.parent;
      const variable=pattern.parent;
      if((!ts.isVariableDeclaration(variable)&&!ts.isParameter(variable))||!variable.initializer)return false;
      const base=resolve(variable.initializer,depth+1);
      if(base?.kind!=="module")return !!project&&!base&&mayNamespace(variable.initializer,next,depth+1,"module");
      if(!project)return false;
      if(declaration.parent!==pattern||!ts.isObjectBindingPattern(pattern)||declaration.dotDotDotToken||declaration.initializer)return true;
      const name=declaration.propertyName||declaration.name;
      const key=ts.isIdentifier(name)||ts.isStringLiteral(name)?name.text:
        ts.isComputedPropertyName(name)?ownComputedKey(name.expression):undefined;
      if(key===undefined)return true;
      const selected=resolveTarget(project.exported(base.text,key),depth+1);
      return selected?.kind===kind;
    }) || (possible.get(binding) || []).some(candidate => mayNamespace(candidate, next, depth + 1,kind));
  };
  const mayNamespace = (expression: ts.Expression, seen = new Set<ts.Symbol>(), depth = 0, kind: "namespace" | "module" | "util-namespace" = "namespace"): boolean => {
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return false; }
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) return namespaceBinding(symbol(node), seen, depth,kind);
    // Await may deliver the same provider object, including through an alias.
    if(ts.isAwaitExpression(node)&&mayNamespace(node.expression,seen,depth+1,kind))return true;
    if (ts.isConditionalExpression(node)) return mayNamespace(node.whenTrue, seen, depth + 1,kind) || mayNamespace(node.whenFalse, seen, depth + 1,kind);
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken,
      ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.CommaToken].includes(node.operatorToken.kind))
      return mayNamespace(node.left, seen, depth + 1,kind) || mayNamespace(node.right, seen, depth + 1,kind);
    if(ts.isElementAccessExpression(node)&&node.argumentExpression){
      const value=resolve(node);
      if(value)return value.kind===kind;
      if(!ts.isStringLiteralLike(unwrap(node.argumentExpression))){
        const key=resolve(node.argumentExpression);
        if(key?.kind!=="literal"){
          const base=resolve(node.expression);
          if(base?.kind===kind||base?.kind==="module")return true;
          if(!base&&(mayNamespace(node.expression,seen,depth+1,kind)||
              project&&kind!=="module"&&mayNamespace(node.expression,seen,depth+1,"module")))return true;
        }
      }
      return false;
    }
    return (ts.isCallExpression(node) || ts.isAwaitExpression(node) || ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && resolve(node)?.kind === kind;
  };
  let providerTainted = false;
  const markEscape = (node: ts.Expression) => {
    if(mayNamespace(node)) providerTainted=true;
    if(mayNamespace(node,new Set(),0,"util-namespace")) promisifyUnsafe=true;
    if(project && mayNamespace(node,new Set(),0,"module")) moduleObjectsUnsafe=true;
  };
  if (nodes.some(node => ts.isWithStatement(node) || ts.isCallExpression(node)&&callsUnboundEval(node.expression))) providerTainted = true;
  // Audit every reviewed runtime import-equals consumer before any binding
  // emits a row, even when the consumer itself has no supported operations.
  // Other CommonJS requests must not bypass its receiver escape.
  if(project)for(const node of nodes)if(ts.isImportEqualsDeclaration(node)&&!node.isTypeOnly&&
    ts.isExternalModuleReference(node.moduleReference)&&node.moduleReference.expression&&
    ts.isStringLiteral(node.moduleReference.expression))localImportEquals(node,node.moduleReference.expression.text);
  for (const receiver of mutations) {
    markEscape(receiver);
    // An opaque dynamic member can itself be a native provider alias (e.g.
    // crypto[unknown].createHash). Inspect only unresolved computed receivers;
    // ordinary static method property writes keep their existing policy.
    let part=unwrap(receiver);
    for(let depth=0;depth<20;depth++){
      if(ts.isElementAccessExpression(part)){
        const key=part.argumentExpression&&resolve(part.argumentExpression);
        if(key?.kind!=="literal")markEscape(part.expression);
        part=unwrap(part.expression);
      }else if(ts.isPropertyAccessExpression(part))part=unwrap(part.expression);
      else break;
    }
  }
  for (const node of nodes) {
    if (ts.isCallExpression(node)||ts.isNewExpression(node)) for (const arg of node.arguments||[]) {
      markEscape(arg);
    }
    if(ts.isTaggedTemplateExpression(node)&&ts.isTemplateExpression(node.template))
      for(const span of node.template.templateSpans)markEscape(span.expression);
    if(ts.isYieldExpression(node)&&node.expression)markEscape(node.expression);
    if(ts.isThrowStatement(node))markEscape(node.expression);
    if ((ts.isReturnStatement(node) && node.expression) || ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
      const value = ts.isReturnStatement(node) ? node.expression! : ts.isPropertyAssignment(node) ? node.initializer : node.name;
      markEscape(value);
    }
    if (ts.isArrayLiteralExpression(node)) for (const element of node.elements)
      markEscape(element);
    if (ts.isSpreadElement(node)) markEscape(node.expression);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      !ts.isIdentifier(unwrap(node.left))) markEscape(node.right);
    if (ts.isVariableStatement(node) && node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword))
      for (const declaration of node.declarationList.declarations)
        if (declaration.initializer) {
          // Exporting a destructured immutable callable does not export its
          // receiver. Only an exact closed selection of reviewed own members
          // qualifies; rest/defaults, nested patterns and unknown members
          // retain the existing namespace-escape invalidation.
          const binding=declaration.name;
          const base=ts.isObjectBindingPattern(binding)?resolve(declaration.initializer):undefined;
          const closed=ts.isObjectBindingPattern(binding)&&!!binding.elements.length&&
            (node.declarationList.flags&ts.NodeFlags.Const)!==0&&
            (base?.kind==="namespace"||base?.kind==="util-namespace")&&binding.elements.every(part=>{
              const key=literalMemberName(part.propertyName||part.name);
              return ts.isIdentifier(part.name)&&!part.dotDotDotToken&&!part.initializer&&key!==undefined&&
                (base.kind==="namespace"?APIS.has(key):key==="promisify");
            });
          if(!closed)markEscape(declaration.initializer);
        }
    if(ts.isExportSpecifier(node)){
      const binding=checker.getExportSpecifierLocalTargetSymbol(node);
      if(namespaceBinding(binding,new Set(),0))providerTainted=true;
      // The experimental awaited namespace may leave the reviewed authority
      // through a named runtime export, including aliases. Do not grant
      // definite downstream provider resolution from such a namespace.
      if(project?.experimentalAwaitedLiteralImport&&!node.isTypeOnly&&!node.parent.parent.isTypeOnly&&
         namespaceBinding(binding,new Set(),0,"module"))moduleObjectsUnsafe=true;
    }
    if (ts.isExportAssignment(node)) markEscape(node.expression);
    if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) markEscape(node.body);
  }
  if(project && moduleObjectsUnsafe) {
    providerTainted=true;
    project.issues.push({path:source.fileName,module:"<project>",reason:"module-namespace-mutation-or-escape"});
  }
  // A callback or promisifier whose identity can escape/mutate invalidates
  // adaptation, not unrelated direct signing/hash operations. Chase possible
  // aliases conservatively even when the immediate binding has been written.
  const mayAdaptationPart = (expression: ts.Expression, seen=new Set<ts.Symbol>(), depth=0):boolean => {
    if (++resolutions > 100000*scale || depth>20) {summary.limitReached=true;return false;}
    const node=unwrap(expression), value=resolve(node);
    if(value?.kind==="promisifier" || value?.kind==="callee"&&isReviewedNodeCallback(value.text))return true;
    if(ts.isIdentifier(node)) {
      const binding=symbol(node); if(!binding||seen.has(binding))return false;
      const next=new Set(seen).add(binding);
      return (binding.declarations||[]).some(decl=>{
        const imported=importValue(decl);
        if(imported?.kind==="promisifier"||imported?.kind==="callee"&&isReviewedNodeCallback(imported.text))return true;
        if(ts.isVariableDeclaration(decl)&&decl.initializer)return mayAdaptationPart(decl.initializer,next,depth+1);
        return false;
      })||(possible.get(binding)||[]).some(candidate=>mayAdaptationPart(candidate,next,depth+1));
    }
    if(ts.isAwaitExpression(node))return mayAdaptationPart(node.expression,seen,depth+1);
    if(ts.isConditionalExpression(node))return mayAdaptationPart(node.whenTrue,seen,depth+1)||mayAdaptationPart(node.whenFalse,seen,depth+1);
    if(ts.isBinaryExpression(node)&&[ts.SyntaxKind.BarBarToken,ts.SyntaxKind.AmpersandAmpersandToken,
       ts.SyntaxKind.QuestionQuestionToken,ts.SyntaxKind.CommaToken].includes(node.operatorToken.kind))
      return mayAdaptationPart(node.left,seen,depth+1)||mayAdaptationPart(node.right,seen,depth+1);
    return false;
  };
  for(const receiver of mutations) if(mayAdaptationPart(receiver)) promisifyUnsafe=true;
  for(const part of nodes) {
    if(ts.isCallExpression(part)) for(const arg of part.arguments) {
      // Only the one exact provider-backed adaptation accepts the callback.
      const target=resolve(part.expression), value=resolve(arg);
      const exact=part.arguments.length===1&&!part.questionDotToken&&target?.kind==="promisifier"&&
        value?.kind==="callee"&&isReviewedNodeCallback(value.text)&&!value.adaptedCallback;
      if(!exact&&mayAdaptationPart(arg))promisifyUnsafe=true;
    }
    if(ts.isNewExpression(part))for(const arg of part.arguments||[])
      if(mayAdaptationPart(arg))promisifyUnsafe=true;
    if(ts.isTaggedTemplateExpression(part)&&ts.isTemplateExpression(part.template))
      for(const span of part.template.templateSpans)if(mayAdaptationPart(span.expression))promisifyUnsafe=true;
    if(ts.isYieldExpression(part)&&part.expression&&mayAdaptationPart(part.expression))promisifyUnsafe=true;
    if(ts.isThrowStatement(part)&&mayAdaptationPart(part.expression))promisifyUnsafe=true;
    if((ts.isReturnStatement(part)&&part.expression)||ts.isPropertyAssignment(part)||ts.isShorthandPropertyAssignment(part)){
      const value=ts.isReturnStatement(part)?part.expression!:ts.isPropertyAssignment(part)?part.initializer:part.name;
      if(mayAdaptationPart(value))promisifyUnsafe=true;
    }
    if(ts.isArrayLiteralExpression(part))for(const element of part.elements)if(mayAdaptationPart(element))promisifyUnsafe=true;
    if(ts.isSpreadElement(part)&&mayAdaptationPart(part.expression))promisifyUnsafe=true;
    if(ts.isBinaryExpression(part)&&part.operatorToken.kind===ts.SyntaxKind.EqualsToken&&
       !ts.isIdentifier(unwrap(part.left))&&mayAdaptationPart(part.right))promisifyUnsafe=true;
    if(ts.isArrowFunction(part)&&!ts.isBlock(part.body)&&mayAdaptationPart(part.body))promisifyUnsafe=true;
  }
  const result = findings.map(finding => ({ ...finding }));
  // References are for bounded escape checks only, never serialized.
  const aesRefs = new Map<ts.Symbol, ts.Identifier[]>();
  for (const node of nodes) {
    if (!ts.isIdentifier(node)) continue;
    const binding = symbol(node);
    if (!binding) continue;
    const refs = aesRefs.get(binding);
    if (refs) refs.push(node);
    else aesRefs.set(binding, [node]);
  }
  const active: Frame[] = [];
  const resolvedSites = new Set<string>();
  const rowsBySite=new Map<ts.CallExpression,Map<string,Finding>>();
  const boundAnchors=new Map<Finding,ts.Node>();
  const boundCallers=new Map<Finding,BoundJavaScriptCallerSite["callers"]>();
  const rawClaimed=new Set<Finding>();
  const absorbedMacSelectors=new Set<Finding>();
  const unresolvedCallerSites=new Set<ts.CallExpression>();
  const qualifyCallerRows=(node:ts.CallExpression) => {
    const siteRows=rowsBySite.get(node);
    if(!siteRows||siteRows.size<=1&&!unresolvedCallerSites.has(node))return;
    for(const row of siteRows.values())if(row.dataFlow){
      row.dataFlow.conditional=true;
      row.assessment="inventory-only";
      row.assessmentReason="Multiple or unresolved caller alternatives reach this source call. Each row describes only its bounded caller context; no single algorithm is established for all callers.";
    }
  };
  const kdfCallerContexts=new Map<string,boolean>();
  const bodyCalls = new Map<Fn, ts.CallExpression[]>();
  let expansions = 0;
  const chains = (items: Edge[][]) => [...new Map(items.filter(chain => chain.length)
    .map(chain => [JSON.stringify(chain), chain])).values()];
  const conditionalCall = (node: ts.Node) => {
    if (ts.isCallExpression(node) && (node.questionDotToken ||
      ((ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression)) && node.expression.questionDotToken))) return true;
    for (let parent = node.parent; parent; parent = parent.parent)
      if (ts.isIfStatement(parent) || ts.isSwitchStatement(parent) || ts.isConditionalExpression(parent) || ts.isIterationStatement(parent, false) ||
        (ts.isBinaryExpression(parent) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken,
          ts.SyntaxKind.QuestionQuestionToken].includes(parent.operatorToken.kind))) return true;
    return false;
  };
  // Audit fresh literal record paths by the exact parameter symbol. Only
  // a static own-data path is eligible. Any write (including assignment via
  // a destructuring target), whole-record or nested-record escape, capture,
  // unknown selector, optional receiver, or foreign accessor stays unknown.
  const recordMutatedRoots=new Set<ts.Symbol>();
  for(const mutation of mutations){
    let n=unwrap(mutation);
    for(let i=0;i<20&&(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n));i++)n=unwrap(n.expression);
    if(ts.isIdentifier(n)){const b=symbol(n);if(b)recordMutatedRoots.add(b);}
  }
  const readonlyParameter=(p:ts.ParameterDeclaration,fn:Fn):string[][]|undefined=>{
    if(!ts.isIdentifier(p.name)||p.initializer||p.dotDotDotToken)return;
    const b=symbol(p.name);if(!b||writes.has(b)||recordMutatedRoots.has(b))return;
    const refs=literalReferences(b);if(refs.length>64||summary.limitReached)return;
    const paths:string[][]=[];
    for(const ref of refs){
      if(++resolutions>100000*scale){summary.limitReached=true;return;}
      if(ref===p.name)continue;
      if(!ts.isIdentifier(ref))return;
      let owner=ref.parent;while(owner&&!ts.isFunctionLike(owner)&&!ts.isClassLike(owner))owner=owner.parent;
      if(owner!==fn)return;
      let selected:ts.Node=ref;
      while(selected.parent&&harmlessWrapper(selected.parent,selected))selected=selected.parent;
      const path:string[]=[];
      while(ts.isPropertyAccessExpression(selected.parent)&&selected.parent.expression===selected||
            ts.isElementAccessExpression(selected.parent)&&selected.parent.expression===selected){
        if(path.length>=8)return;
        const key=literalAccessKey(selected.parent,selected);
        if(key===undefined||["__proto__","prototype","constructor"].includes(key))return;
        path.push(key);selected=selected.parent;
        while(selected.parent&&harmlessWrapper(selected.parent,selected))selected=selected.parent;
      }
      if(!path.length)return;
      const parent=selected.parent;
      if(ts.isBinaryExpression(parent)&&parent.left===selected&&parent.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&parent.operatorToken.kind<=ts.SyntaxKind.LastAssignment||
        (ts.isPrefixUnaryExpression(parent)||ts.isPostfixUnaryExpression(parent))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(parent.operator)||
        ts.isDeleteExpression(parent)||ts.isForInStatement(parent)&&parent.initializer===selected||ts.isForOfStatement(parent)&&parent.initializer===selected)return;
      paths.push(path);
    }
    return paths;
  };
  // The original 64-field bound applies to the whole literal tree; adding
  // a nested branch cannot amplify the field/work budget. Only fresh nested
  // own data is traversed: no object-valued identifier / computed member /
  // spread / accessor can be promoted to a trusted record.
  const freshRecord=(expression:ts.Expression,frame?:Frame,depth=0,budget={fields:0}):Map<string,Value|undefined>|undefined=>{
    const obj=unwrap(expression);if(!ts.isObjectLiteralExpression(obj)||obj.properties.length>64||depth>=8)return;
    const fields=new Map<string,Value|undefined>();
    for(const prop of obj.properties){
      if(++budget.fields>64)return;
      const data=ownDataField(prop);if(!data)return;
      const key=literalMemberName(data.name),v=unwrap(data.value);
      if(key===undefined||fields.has(key)||["__proto__","prototype","constructor"].includes(key))return;
      if(ts.isObjectLiteralExpression(v)){
        const record=freshRecord(v,frame,depth+1,budget);if(!record)return;
        fields.set(key,{kind:"readonly-record",text:"own-data-argument",record,evidence:[trace(v,"readonly-own-data-argument")]});continue;
      }
      if(!ts.isStringLiteralLike(v)&&!ts.isNumericLiteral(v)&&!directProviderAlias(v)){
        if(!ts.isIdentifier(v))return;
        const binding=symbol(v),ds=binding&&runtimeDeclarations(binding);
        if(!binding||writes.has(binding)||!ds||ds.length!==1)return;
      }
      const got=resolve(v,0,frame);
      if(got&&!["literal","integer","callee"].includes(got.kind)||got?.adaptedCallback)return;
      fields.set(key,got);
    }
    return fields;
  };
  const ownRecordLeaf=(record:Map<string,Value|undefined>,path:string[]):{value:Value|undefined}|undefined=>{
    let fields=record;
    for(let i=0;i<path.length;i++){
      const key=path[i];if(!fields.has(key))return;
      const value=fields.get(key);
      if(i===path.length-1)return value?.kind!=="readonly-record"?{value}:undefined;
      if(value?.kind!=="readonly-record"||!value.record)return;
      fields=value.record;
    }
  };
  const recordPathsSafe=(record:Map<string,Value|undefined>,paths:string[][]):boolean=>{
    const nested=[...record.values()].some(value=>value?.kind==="readonly-record");
    return paths.every(path=>!nested&&path.length===1||!!ownRecordLeaf(record,path));
  };
  const closedPattern=(p:ts.ParameterDeclaration):{binding:ts.Symbol;path:string[]}[]|undefined=>{
    if(!ts.isObjectBindingPattern(p.name)||p.initializer||p.dotDotDotToken)return;
    const result:{binding:ts.Symbol;path:string[]}[]=[],bindings=new Set<ts.Symbol>();let fields=0;
    const walk=(pattern:ts.ObjectBindingPattern,path:string[]):boolean=>{
      if(path.length>=8||pattern.elements.length>64)return false;
      const keys=new Set<string>();
      for(const part of pattern.elements){
        if(++fields>64||part.initializer||part.dotDotDotToken)return false;
        const key=literalMemberName(part.propertyName||part.name);
        if(key===undefined||keys.has(key)||["__proto__","prototype","constructor"].includes(key))return false;
        keys.add(key);const next=[...path,key];
        if(ts.isObjectBindingPattern(part.name)){if(!walk(part.name,next))return false;continue;}
        if(!ts.isIdentifier(part.name))return false;
        const binding=symbol(part.name);
        if(!binding||writes.has(binding)||bindings.has(binding))return false;
        bindings.add(binding);result.push({binding,path:next});
      }
      return true;
    };
    return walk(p.name,[])?result:undefined;
  };
  const invoke = (node: ts.CallExpression, value: Value, caller?: Frame): Value | undefined => {
    const fn = value.fn!;
    const asyncHelper=Boolean(fn.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword));
    if (!fn.body ||
      ('asteriskToken' in fn && fn.asteriskToken) || fn.parameters.some(p => ts.isIdentifier(p.name)?p.dotDotDotToken||writes.has(symbol(p.name)!):!closedPattern(p))) {
      skip('unsupported-helper-signature'); return;
    }
    if (node.arguments.some(ts.isSpreadElement)) { skip('spread-arguments'); return; }
    if (active.some(context => context.fn === fn)) {
      active.forEach(context => { context.invalid = true; }); skip('recursive-helper'); return;
    }
    if (active.length >= 8 || ++expansions > 512 * scale) { summary.limitReached = true; skip('helper-limit'); return; }
    if (ts.isBlock(fn.body) && fn.body.statements.some(statement =>
      !ts.isVariableStatement(statement) && !ts.isExpressionStatement(statement) && !ts.isReturnStatement(statement) &&
      !ts.isFunctionDeclaration(statement) && !ts.isEmptyStatement(statement) &&
      // Only a literal-false guard with a bare return is a proven no-op.
      // An else arm or return expression could introduce calls or writes.
      !(ts.isIfStatement(statement) && statement.expression.kind === ts.SyntaxKind.FalseKeyword &&
        !statement.elseStatement && ts.isReturnStatement(statement.thenStatement) &&
        !statement.thenStatement.expression))) { skip('unsupported-helper-control-flow'); return; }
    const own: ts.CallExpression[] = [];
    let unsafe = false;
    const walk = (part: ts.Node) => {
      if (part !== fn.body && (ts.isFunctionLike(part) || ts.isClassDeclaration(part) || ts.isClassExpression(part))) return;
      if (part.kind === ts.SyntaxKind.ThisKeyword || part.kind === ts.SyntaxKind.SuperKeyword ||
        (ts.isIdentifier(part) && part.text === 'arguments') || ts.isMetaProperty(part) || ts.isAwaitExpression(part) || ts.isYieldExpression(part)) unsafe = true;
      if (ts.isCallExpression(part)) own.push(part);
      ts.forEachChild(part, walk);
    };
    if (!bodyCalls.has(fn)) { walk(fn.body); if (!unsafe) bodyCalls.set(fn, own); }
    if (unsafe) { skip('receiver-or-runtime-dependent-helper'); return; }
    const args = node.arguments.map((argument,index) => {
      const parameter=fn.parameters[index];
      if(parameter&&ts.isObjectLiteralExpression(unwrap(argument))){
        const paths=ts.isIdentifier(parameter.name)?readonlyParameter(parameter,fn):closedPattern(parameter)?.map(part=>part.path);
        if(paths){
          const record=freshRecord(argument,caller);
          if(record&&recordPathsSafe(record,paths))return {kind:"readonly-record" as const,text:"own-data-argument",record,evidence:[trace(argument,"readonly-own-data-argument")]};
        }
      }
      const ordinary=resolve(argument,0,caller);if(ordinary)return ordinary;
      const options=kdfObject(argument,node,new Set(),new Set([argument]),0,caller);
      return options?{kind:"kdf-options" as const,text:"options",options,evidence:[trace(argument,"kdf-options-argument")]}:undefined;
    });
    let unboundParameter=false;
    const checkArgument=(part:ts.Node)=>{if(ts.isIdentifier(part)&&symbol(part)?.declarations?.some(ts.isParameter))unboundParameter=true;ts.forEachChild(part,checkArgument);};
    if(!caller)node.arguments.forEach(checkArgument);
    const context: Frame = { fn, env: new Map(), parent: value.closure, rooted:caller?caller.rooted:!unboundParameter, invalid: false,
      conditional: Boolean(caller?.conditional || value.conditional || conditionalCall(node)),
      history: chains([...(caller?.history || []), ...(value.chains || [])]),
      callerCoordinates:[...(caller?.callerCoordinates||[]),{line:trace(node,"caller-invocation").line,column:node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).character+1,...(project?{path:node.getSourceFile().fileName}:{})}],
      chain: [...(caller?.chain || []), { line: trace(node, 'call').line, functionLine: trace(fn, 'function').line,
        ...(project ? {path:node.getSourceFile().fileName,functionPath:fn.getSourceFile().fileName} : {}) }] };
    fn.parameters.forEach(parameter => {
      if(ts.isIdentifier(parameter.name))context.env.set(symbol(parameter.name)!,undefined);
      else for(const part of closedPattern(parameter)||[])context.env.set(part.binding,undefined);
    });
    active.push(context);
    count("interproceduralCalls",node);
    try {
      fn.parameters.forEach((parameter, index) => {
        const argument = index < args.length ? args[index] : parameter.initializer ? resolve(parameter.initializer, 0, context) : undefined;
        const captured=(v:Value|undefined)=>v?{...v,evidence:[...v.evidence,trace(node,'argument'),trace(parameter,'parameter')].slice(-16)}:undefined;
        if(ts.isIdentifier(parameter.name))context.env.set(symbol(parameter.name)!,captured(argument));
        else {
          const parts=closedPattern(parameter)||[];
          const record=argument?.kind==="readonly-record"?argument.record:undefined;
          if(record&&parts.every(part=>ownRecordLeaf(record,part.path)))
            for(const part of parts)context.env.set(part.binding,captured(ownRecordLeaf(record,part.path)?.value));
        }
      });
      const calls = bodyCalls.get(fn)!;
      // Statements after a top-level return are not part of a helper expansion.
      const returned = ts.isBlock(fn.body) ? fn.body.statements.find(ts.isReturnStatement) : undefined;
      for (const call of calls) if (!returned || call.getStart() < returned.end) evaluateCall(call, context);
      // The bounded body has no internal awaiting/receiver-dependent constructs.
      // Record source operations for this known invocation, but the async
      // function's return is a Promise, never a raw resolved callable/value.
      if(asyncHelper)return;
      const expression = ts.isBlock(fn.body) ? returned?.expression : fn.body;
      let result = expression && resolve(expression, 0, context);
      if(!result&&expression&&safeKdfFactory(fn)){
        const options=kdfObject(expression,node,new Set(),new Set([expression]),0,context);
        if(options)result={kind:"kdf-options",text:"factory-options",options,evidence:[trace(expression,"kdf-factory-return")]};
      }
      if(result?.kind==="kdf-options"){
        if(!safeKdfFactory(fn))return;
        result={...result,options:new Map([...(result.options||[])].map(([key,values])=>[key,values.map(value=>value?{...value,
          evidence:[...value.evidence,trace(expression!,"kdf-factory-return"),trace(node,commonCalls.has(node)?"kdf-commonjs-factory":"helper-call")].slice(-16),
          chains:chains([...(value.chains||[]),context.chain])}:undefined)]))};
      }
      return result && !context.invalid ? { ...result, chains: chains([...(result.chains || []), context.chain]),
        conditional: Boolean(result.conditional || context.conditional),
        evidence: [...result.evidence, trace(fn, 'return-value'), trace(node, 'helper-call')].slice(-16) } : undefined;
    } finally { active.pop(); }
  };
  let evaluationDepth = 0;
  // A direct earlier abrupt statement in the same statement list is
  // sufficient to prove no fallthrough. Do not cross function/class/module
  // boundaries: a hoisted declaration after return may have a caller.
  const abrupt=(st:ts.Statement):boolean=>ts.isReturnStatement(st)||ts.isThrowStatement(st)||
    ts.isTryStatement(st)&&!!st.finallyBlock&&st.finallyBlock.statements.some(s=>ts.isReturnStatement(s)||ts.isThrowStatement(s));
  const abruptPositions=new WeakMap<ts.SourceFile|ts.Block,number>();
  const noFallthrough=(node:ts.Node)=>{
    for(let child:ts.Node=node,parent=node.parent;parent;child=parent,parent=parent.parent){
      if(ts.isFunctionLike(parent)||ts.isClassDeclaration(parent)||ts.isClassExpression(parent)||ts.isModuleDeclaration(parent))break;
      if(ts.isBlock(parent)||ts.isSourceFile(parent)){
        let cutoff=abruptPositions.get(parent);
        if(cutoff===undefined){const first=parent.statements.find(abrupt);cutoff=first?first.end:Infinity;abruptPositions.set(parent,cutoff);}
        if(child.getStart()>=cutoff)return true;
      }
    }
    return false;
  };
  const evaluateCall = (node: ts.CallExpression, frame?: Frame): Value | undefined => {
    if (summary.limitReached) return;
    if (evaluationDepth >= 32) { summary.limitReached = true; skip("call-evaluation-limit"); return; }
    evaluationDepth++;
    const previousFile=accountingFile;accountingFile=node.getSourceFile().fileName;
    try { if(noFallthrough(node)){skip("unreachable-after-abrupt-statement");return;} return evaluateCallBody(node, frame); }
    finally { evaluationDepth--;accountingFile=previousFile; }
  };
  const aesRows = new Map<ts.CallExpression, Finding>();
  const conflictedAesSites = new Set<ts.CallExpression>();
  const aesTrace = (node: ts.Node, kind: string): Trace & { column: number } => ({
    ...trace(node, kind), column: node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).character + 1,
  });
  const payloadContexts = new Map<ts.CallExpression, NodeAesContext>();
  const tagContexts = new Map<ts.CallExpression, NodeAesContext>();
  const finalContexts = new Map<ts.CallExpression, NodeAesContext>();
  const nodeMethods = new Set(["update", "final", "setAAD", "getAuthTag", "setAuthTag"]);
  const emitAes = (node: ts.CallExpression, callee: string, operation: CryptoOperation,
    aes: AesEvidence, conditional: boolean, extraTraces: Trace[] = []) => {
    if (conflictedAesSites.has(node)) return;
    const file = node.getSourceFile();
    const expression = unwrap(node.expression);
    const site = ts.isPropertyAccessExpression(expression) ? expression.name : expression;
    const location = file.getLineAndCharacterOfPosition(site.getStart(file));
    const rule = aes.mode === "GCM" ? { ...AES_API_RULE, name: "AES-GCM" } : AES_API_RULE;
    const existing = aesRows.get(node);
    if (existing?.dataFlow) {
      if (existing.dataFlow.resolvedCallee !== callee || existing.dataFlow.operation !== operation ||
          JSON.stringify(existing.dataFlow.aes) !== JSON.stringify(aes)) {
        // The same helper location had incompatible contexts. Remove the
        // ambiguous semantic row and do not promote it again on later visits.
        conflictedAesSites.add(node);
        aesRows.delete(node);
        const index = result.indexOf(existing);
        if (index >= 0) result.splice(index, 1);
        if (resolvedSites.delete(file.fileName + ":" + node.pos + ":aes")) {
          const entry = perFile.get(file.fileName);
          if (entry) entry.resolvedCalls--;
          summary.resolvedCalls = resolvedSites.size;
        }
        skip("aes-conflicting-contexts");
      } else if (conditional) {
        existing.dataFlow.conditional = true;
      }
      return;
    }
    const finding: Finding = {
      id: `js-aes-${location.line}-${location.character}-${operation}`, file: file.fileName,
      line: location.line + 1, column: location.character + 1, matchedText: callee, rule,
      sourceContext: { kind: "resolved-call", analyzerVersion, parserVersion: ts.version },
      assessment: aes.reasons.length ? "needs-review" : "inventory-only", assessmentReason: aesReviewReason(aes),
      explanation: "Bound AES source observation. Runtime operation and protection are not verified.",
      dataFlow: { algorithm: rule.name, resolvedCallee: callee, operation, aes,
        algorithmStatus: "known-family", keySizeStatus: "unverified",
        evidence: [...extraTraces, trace(site, aes.role === "configuration" ? "aes-configuration" : "aes-operation")].slice(-7),
        conditional, method: "bounded-javascript-static-bindings" },
    };
    aesRows.set(node, finding);
    // Keep the displayed member coordinate, but align analysis with other call expressions.
    boundAnchors.set(finding,node);
    result.push(finding);
    const entry = perFile.get(file.fileName);
    if (entry) entry.resolvedCalls++;
    resolvedSites.add(file.fileName + ":" + node.pos + ":aes");
    summary.resolvedCalls = resolvedSites.size;
    // A key-size token inside a bound AES constructor is not separate security evidence.
    for (const textFinding of findings) {
      if (textFinding.file !== file.fileName || !["AES-128", "AES-192"].includes(textFinding.rule.name)) continue;
      const offset = file.getPositionOfLineAndCharacter(textFinding.line - 1, (textFinding.column ?? 1) - 1);
      if (offset >= node.getStart(file) && offset < node.end) {
        const copy = result.find(item => item.id === textFinding.id && item.file === textFinding.file);
        if (copy) { copy.assessment = "inventory-only"; copy.assessmentReason = API_REVIEW_REASON; }
      }
    }
  };
  const safeAesBinding = (binding: ts.Symbol, receiver: boolean, seen = new Set<ts.Symbol>(), budget = { visits: 0 }): boolean => {
    if (++budget.visits > 1024 || seen.has(binding) || seen.size >= 12 || writes.has(binding)) return false;
    seen.add(binding);
    const refs = aesRefs.get(binding) ?? [];
    if (refs.length > 128) return false;
    return refs.every(ref => {
      const parent = ref.parent;
      if ((ts.isVariableDeclaration(parent) || ts.isParameter(parent)) && parent.name === ref) return true;
      if (ts.isVariableDeclaration(parent) && parent.initializer === ref && ts.isIdentifier(parent.name)) {
        const alias = symbol(parent.name);
        return alias !== undefined && safeAesBinding(alias, receiver, new Set(seen), budget);
      }
      if (receiver && ts.isPropertyAccessExpression(parent) && parent.expression === ref &&
          nodeMethods.has(parent.name.text) && ts.isCallExpression(parent.parent) && parent.parent.expression === parent &&
          !parent.questionDotToken && !parent.parent.questionDotToken) return true;
      if (!receiver && ts.isCallExpression(parent)) {
        const provider = resolve(parent.expression);
        return provider?.kind === "callee" && ["createCipheriv", "createDecipheriv"].includes(provider.text) &&
          (parent.arguments[1] === ref || parent.arguments[2] === ref);
      }
      return false;
    });
  };
  const nodeAesMaterial = (expression: ts.Expression | undefined, frame?: Frame, depth = 0): AesMaterial => {
    if (!expression || depth >= 10) return { source: "unknown" };
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) {
      const binding = symbol(node);
      // Existing frames prove local helper arguments only where the caller has
      // a bound value. Never serialize the value itself.
      if (binding) for (let scope = frame; scope; scope = scope.parent) {
        if (!scope.env.has(binding)) continue;
        const argument = scope.env.get(binding);
        if (argument?.kind !== "literal") break;
        const size = Buffer.byteLength(argument.text);
        return { source: "literal", ...(size <= AES_MAX_OBSERVED_BYTES ? { bytes: size } : {}) };
      }
      const declaration = binding?.declarations?.length === 1 && binding.declarations[0];
      if (!binding || !declaration || !ts.isVariableDeclaration(declaration) || !declaration.initializer ||
          conditionalDeclaration(declaration) || declaration.getStart() >= node.getStart() ||
          !safeAesBinding(binding, false)) return { source: "unknown" };
      return nodeAesMaterial(declaration.initializer, frame, depth + 1);
    }
    const length = (size: number): number | undefined => Number.isSafeInteger(size) && size >= 0 &&
      size <= AES_MAX_OBSERVED_BYTES ? size : undefined;
    if (ts.isStringLiteralLike(node)) return { source: "literal", bytes: length(Buffer.byteLength(node.text)), identity: node };
    if (ts.isCallExpression(node) && !node.questionDotToken && !node.arguments.some(ts.isSpreadElement)) {
      const provider = resolve(node.expression, 0, frame);
      if (provider?.kind === "callee" && provider.text === "randomBytes" && node.arguments.length === 1) {
        const size = resolve(node.arguments[0], 0, frame);
        return { source: "random", bytes: size?.kind === "integer" ? length(Number(size.text)) : undefined, identity: node };
      }
      const member = node.expression;
      if (ts.isPropertyAccessExpression(member) && ts.isIdentifier(member.expression) &&
          member.expression.text === "Buffer" && !symbol(member.expression)?.declarations?.length &&
          !aesBufferWritten) {
        const first = node.arguments[0];
        if (member.name.text === "from" && node.arguments.length === 1 && first && ts.isStringLiteralLike(first)) {
          return { source: "literal", bytes: length(Buffer.byteLength(first.text)), identity: node };
        }
        if (member.name.text === "from" && node.arguments.length === 1 && first && ts.isArrayLiteralExpression(first) &&
            first.elements.length <= AES_MAX_OBSERVED_BYTES &&
            first.elements.every(value => ts.isNumericLiteral(value) && Number.isInteger(Number(value.text)) && Number(value.text) >= 0 && Number(value.text) <= 255)) {
          return { source: "literal", bytes: first.elements.length, identity: node };
        }
        if (member.name.text === "alloc" && node.arguments.length === 1 && first && ts.isNumericLiteral(first)) {
          return { source: "literal", bytes: length(Number(first.text)), identity: node };
        }
      }
    }
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Uint8Array" &&
        !symbol(node.expression)?.declarations?.length && !aesUint8Written && node.arguments?.length === 1) {
      const first = node.arguments[0];
      if (ts.isArrayLiteralExpression(first) && first.elements.length <= AES_MAX_OBSERVED_BYTES &&
          first.elements.every(value => ts.isNumericLiteral(value) && Number.isInteger(Number(value.text)) && Number(value.text) >= 0 && Number(value.text) <= 255)) {
        return { source: "literal", bytes: first.elements.length, identity: node };
      }
      if (ts.isNumericLiteral(first)) return { source: "literal", bytes: length(Number(first.text)), identity: node };
    }
    return { source: "unknown" };
  };
  const globalMutated = (name: string) => mutations.some(receiver => {
    let node = unwrap(receiver);
    while (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) node = unwrap(node.expression);
    return ts.isIdentifier(node) && node.text === name && !symbol(node)?.declarations?.length;
  }) || nodes.some(node => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment && ts.isPropertyAccessExpression(node.left) &&
        node.left.name.text === name && ts.isIdentifier(node.left.expression) && node.left.expression.text === "globalThis" &&
        !symbol(node.left.expression)?.declarations?.length) return true;
    if (!ts.isIdentifier(node) || node.text !== name || symbol(node)?.declarations?.length) return false;
    const parent = node.parent;
    // An unknown consumer can change the builtin before the material is used.
    return !(ts.isPropertyAccessExpression(parent) && parent.expression === node &&
      ts.isCallExpression(parent.parent) && parent.parent.expression === parent &&
      (parent.name.text === "from" || parent.name.text === "alloc")) &&
      !(ts.isNewExpression(parent) && parent.expression === node && name === "Uint8Array");
  });
  const aesBufferWritten = globalMutated("Buffer"), aesUint8Written = globalMutated("Uint8Array");
  const blockStatement = (node: ts.Node) => {
    let current = node;
    while (!ts.isStatement(current) && current.parent) current = current.parent;
    return ts.isStatement(current) && (ts.isBlock(current.parent) || ts.isSourceFile(current.parent))
      ? { block: current.parent, at: current.getStart() } : undefined;
  };
  // A Sign/Verify constructor is not the terminal signature operation. Keep
  // its original inventory row and attach a source-only consumer coordinate
  // only when the receiver's identity is closed. No separate score or runtime
  // success is implied. Limit the proof to direct chains or immutable local
  // bindings and aliases in a single statement list; unknown escape wins.
  const signatureExported=new Set<ts.Symbol>();
  for(const node of nodes)if(ts.isExportSpecifier(node)){
    const binding=checker.getExportSpecifierLocalTargetSymbol(node);
    if(binding)signatureExported.add(binding);
  }
  const signaturePrototypeTouched=nodes.some(node=>
    (ts.isPropertyAccessExpression(node)||ts.isElementAccessExpression(node))&&literalAccessKey(node,node.expression)==="prototype");
  const signatureConsumers = (origin:ts.CallExpression,terminal:"sign"|"verify"):ts.CallExpression[] => {
    if(signaturePrototypeTouched||origin.questionDotToken||origin.arguments.length<1||origin.arguments.length>2||
       origin.arguments.some(ts.isSpreadElement)||dynamicScopeFiles.has(origin.getSourceFile().fileName))return [];
    const originBlock=blockStatement(origin);
    if(!originBlock)return [];
    const scope=originBlock.block;
    const sameList=(n:ts.Node)=>blockStatement(n)?.block===scope;
    const consumers=new Set<ts.CallExpression>(), bindings=new Set<ts.Symbol>();
    let budget=0;
    const lift=(n:ts.Node):ts.Node=>{
      let parent=n.parent;
      while(parent&&harmlessWrapper(parent,n)){n=parent;parent=n.parent;}
      return n;
    };
    const certainLocalPath=(n:ts.Node)=>{
      if(!sameList(n)||noFallthrough(n))return false;
      for(let p=n.parent;p&&!ts.isStatement(p);p=p.parent){
        if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isConditionalExpression(p)||
           ts.isBinaryExpression(p)&&[ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken,ts.SyntaxKind.QuestionQuestionToken].includes(p.operatorToken.kind))return false;
      }
      return true;
    };
    const fromReceiver=(start:ts.Node,depth:number):boolean=>{
      if(++budget>512||depth>12||!certainLocalPath(start))return false;
      const value=lift(start),member=value.parent;
      const name=member&&literalAccessKey(member,value);
      if(name==="update"||name===terminal){
        const call=member.parent;
        if(!ts.isCallExpression(call)||call.expression!==member||call.questionDotToken||
           call.arguments.some(ts.isSpreadElement)||!certainLocalPath(call))return false;
        const count=call.arguments.length;
        if(name===terminal){
          if(terminal==="sign"?(count<1||count>2):(count<2||count>3))return false;
          consumers.add(call);
          return consumers.size<=16;
        }
        if(count<1||count>2)return false;
        // update returns the receiver. Its return value must be discarded or
        // itself consumed via another supported method, not escaped.
        const next=lift(call);
        return ts.isExpressionStatement(next.parent)||fromReceiver(call,depth+1);
      }
      if(member&&ts.isVariableDeclaration(member)&&member.initializer===value&&ts.isIdentifier(member.name)){
        const list=member.parent,statement=list.parent;
        if(!ts.isVariableDeclarationList(list)||!(list.flags&ts.NodeFlags.Const)||
           !ts.isVariableStatement(statement)||statement.parent!==scope||
           statement.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword||m.kind===ts.SyntaxKind.DeclareKeyword))return false;
        // A global script binding can be reached by other scripts. Do not
        // extend a receiver identity across that unreviewed boundary.
        if(ts.isSourceFile(scope)&&!ts.isExternalModule(scope))return false;
        const b=symbol(member.name);
        if(!b||bindings.has(b)||writes.has(b)||signatureExported.has(b)||b.declarations?.length!==1)return false;
        bindings.add(b);
        const refs=aesRefs.get(b)||[];
        return refs.length<=128&&refs.every(ref=>ref===member.name||
          ref.getStart()>=member.end&&fromReceiver(ref,depth+1));
      }
      // An entirely unused constructor is inventory, not consumer evidence.
      return !!member&&ts.isExpressionStatement(member);
    };
    // Invalidating receiver uses are not merely ignored: any one defeats
    // the entire ownership proof, including other syntactically safe uses.
    return fromReceiver(origin,0)?[...consumers].sort((a,b)=>a.getStart()-b.getStart()):[];
  };
  const nodeAesPair = (ctx: NodeAesContext): boolean => {
    if (!ctx.key?.identity || !ctx.input?.identity || ctx.evidence.direction !== "encrypt" ||
        ctx.key.bytes === undefined || ctx.key.bytes * 8 !== ctx.evidence.configuredKeyBits || ctx.input.bytes === undefined ||
        (ctx.evidence.mode === "GCM" ? ctx.input.bytes === 0
          : !["CBC", "CTR"].includes(ctx.evidence.mode) || ctx.input.bytes !== 16) ||
        conditionalCall(ctx.at)) return false;
    const scope = blockStatement(ctx.at);
    if (!scope) return false;
    for (const other of payloadContexts.values()) {
      if (other.at === ctx.at || other.evidence.mode !== ctx.evidence.mode || other.evidence.direction !== "encrypt" ||
          other.evidence.configuredKeyBits !== ctx.evidence.configuredKeyBits || other.key?.identity !== ctx.key.identity ||
          other.input?.identity !== ctx.input.identity || conditionalCall(other.at)) continue;
      const previous = blockStatement(other.at);
      if (previous?.block === scope.block && previous.at !== scope.at) return true;
    }
    return false;
  };
  const recordNodeConstruction = (node: ts.CallExpression, callee: Value, arg: Value | undefined, frame?: Frame): Value | undefined => {
    if (node.questionDotToken || arg?.kind !== "literal") return;
    const algorithm = /^aes-(128|192|256)-([a-z0-9-]+)$/i.exec(arg.text);
    if (!algorithm) return;
    const modeName = algorithm[2].toUpperCase();
    const mode = modeName === "ECB" || modeName === "CBC" || modeName === "CTR" || modeName === "GCM" ? modeName : "unsupported";
    const direction = callee.text === "createCipheriv" ? "encrypt" : "decrypt";
    if (node.arguments.length < 3 || node.arguments.length > 4 || node.arguments.some(ts.isSpreadElement)) {
      skip("aes-unsupported-constructor-arguments");
      return;
    }
    const key = nodeAesMaterial(node.arguments[1], frame), input = nodeAesMaterial(node.arguments[2], frame);
    const tag = mode === "GCM" && node.arguments[3] ? kdfObject(node.arguments[3], node, new Set(), new Set(), 0, frame)?.get("authTagLength") : undefined;
    const candidateTagBytes = tag?.length === 1 && tag[0]?.kind === "integer" ? Number(tag[0].text) : undefined;
    const tagBytes = candidateTagBytes !== undefined && candidateTagBytes >= 0 && candidateTagBytes <= AES_MAX_OBSERVED_BYTES
      ? candidateTagBytes : undefined;
    const use = mode === "GCM" ? "nonce" : mode === "CBC" ? "iv" : mode === "CTR" ? "counter" : "none";
    const inputNode = unwrap(node.arguments[2]);
    const nullish = inputNode.kind === ts.SyntaxKind.NullKeyword ||
      (ts.isIdentifier(inputNode) && inputNode.text === "undefined" && !symbol(inputNode)?.declarations?.length) ||
      ts.isVoidExpression(inputNode);
    const argumentStatus = nullish ? "omitted" as const :
      input.bytes !== undefined && (use === "nonce" ? input.bytes > 0 : input.bytes === 16)
        ? "supplied" as const : "unknown" as const;
    const evidence: AesEvidence = {
      version: AES_EVIDENCE_VERSION, provider: "node-crypto", role: "configuration", direction, mode,
      configuredKeyBits: Number(algorithm[1]), keySource: key.source,
      ivSource: use === "iv" ? input.source : "not-applicable", nonceSource: use === "nonce" ? input.source : "not-applicable",
      counterSource: use === "counter" ? input.source : "not-applicable",
      authentication: mode === "GCM" || mode === "unsupported" ? "unknown" : "not-applicable",
      tagFormat: mode === "GCM" ? "separate" : mode === "unsupported" ? "unknown" : "not-applicable",
      reasons: [...(mode === "ECB" || mode === "unsupported" ? ["mode-review" as const] : []),
        ...(key.source === "literal" ? ["literal-key" as const] : []), ...(use === "iv" || use === "counter" ||
          (use === "nonce" && (nullish || input.bytes === 0 || ["literal", "deterministic", "non-crypto-random"].includes(input.source)))
          ? ["input-handling" as const] : []),
        ...(mode === "GCM" && tagBytes !== undefined && tagBytes !== 16 ? ["authentication-review" as const] : [])],
      ...(key.bytes !== undefined ? { keyBytes: key.bytes } : {}),
      ...(use === "iv" && input.bytes !== undefined ? { ivBytes: input.bytes } : {}),
      ...(use === "nonce" && input.bytes !== undefined ? { nonceBytes: input.bytes } : {}),
      ...(use === "iv" ? { ivArgument: argumentStatus } : {}),
      ...(use === "nonce" ? { nonceArgument: argumentStatus } : {}),
      ...(use === "counter" ? { counterArgument: argumentStatus,
        counterKind: argumentStatus === "supplied" ? "full-block" as const : "unknown" as const } : {}),
      ...(tagBytes !== undefined ? { tagBytes } : {}),
    };
    const traces = [aesTrace(node.arguments[1], "aes-key-argument"),
      ...(use === "iv" ? [aesTrace(node.arguments[2], "aes-iv-argument")] : use === "nonce" ? [aesTrace(node.arguments[2], "aes-nonce-argument")]
      : use === "counter" ? [aesTrace(node.arguments[2], "aes-counter-argument")] : [])];
    const ctx: NodeAesContext = { at: node, evidence, traces, ...(!frame && !arg.conditional ? { key, input } : {}) };
    emitAes(node, "node:crypto." + callee.text, "aead-configuration", evidence,
      Boolean(frame?.conditional || callee.conditional || arg.conditional || conditionalCall(node)), traces);
    return { kind: "aes-cipher", text: callee.text, aesContext: ctx, evidence: traces, conditional: callee.conditional || arg.conditional };
  };
  const recordNodeMethod = (node: ts.CallExpression, frame?: Frame): boolean => {
    const member = unwrap(node.expression);
    if (!ts.isPropertyAccessExpression(member) || !nodeMethods.has(member.name.text) || member.questionDotToken || node.questionDotToken) return false;
    const receiver = unwrap(member.expression);
    const value = resolve(receiver, 0, frame);
    if (value?.kind !== "aes-cipher" || !value.aesContext) return false;
    let alias = receiver;
    const checked = new Set<ts.Symbol>();
    while (ts.isIdentifier(alias)) {
      const binding = symbol(alias);
      if (!binding || checked.has(binding) || checked.size >= 12 || !safeAesBinding(binding, true)) {
        skip("aes-receiver-escape-or-mutation");
        return true;
      }
      checked.add(binding);
      const declaration = binding.declarations?.length === 1 && binding.declarations[0];
      if (!declaration || !ts.isVariableDeclaration(declaration) || !declaration.initializer) break;
      alias = unwrap(declaration.initializer);
    }
    if (node.arguments.some(ts.isSpreadElement)) { skip("aes-unsupported-method-arguments"); return true; }
    const ctx = value.aesContext, mode = ctx.evidence.mode, direction = ctx.evidence.direction;
    const name = member.name.text;
    const role = name === "update" ? "update" : name === "final" ? "finalize" : name === "setAAD" ? "aad" :
      name === "getAuthTag" ? "tag-generate" : "tag-supply";
    if (role === "tag-supply" || role === "tag-generate" || role === "aad") {
      if (mode !== "GCM" || (role === "tag-supply" && direction !== "decrypt") ||
          (role === "tag-generate" && direction !== "encrypt")) { skip("aes-unsupported-context-method"); return true; }
    }
    if (role === "tag-supply" && node.arguments.length !== 1 || role === "aad" && node.arguments.length < 1 ||
        role === "tag-generate" && node.arguments.length !== 0 || role === "update" && node.arguments.length < 1) {
      skip("aes-unsupported-method-arguments"); return true;
    }
    // Streaming updates/finalization describe activity on this initializer, not
    // independent encryptions; only constructor identity participates in reuse.
    const operation: CryptoOperation = role === "update" ? direction === "encrypt" ? "encryption" : "decryption" : "aead-configuration";
    const evidence: AesEvidence = { ...ctx.evidence, role,
      authentication: role === "tag-generate" ? "separate-tag-output" : role === "tag-supply" ? "tag-supplied" :
        ctx.evidence.authentication,
      ...(role === "tag-supply" ? { tagArgument: "supplied" as const } : {}),
      ...(role === "aad" ? { aadSupplied: true } : {}),
    };
    const operationTraces = [...ctx.traces, ...(role === "tag-supply" ? [aesTrace(node.arguments[0], "aes-tag-argument")] : [])];
    emitAes(node, "node:crypto." + (direction === "encrypt" ? "Cipheriv." : "Decipheriv.") + name, operation, evidence,
      Boolean(frame?.conditional || value.conditional || conditionalCall(node)), operationTraces);
    if (role === "update") payloadContexts.set(node, ctx);
    if (!frame && role === "tag-supply") tagContexts.set(node, ctx);
    if (!frame && role === "finalize" && mode === "GCM" && direction === "decrypt") finalContexts.set(node, ctx);
    return true;
  };
  const evaluateCallBody = (node: ts.CallExpression, frame?: Frame): Value | undefined => {
    const factory=commonCalls.get(node);
    if(factory)return invoke(node,{kind:"function",fn:factory,text:"commonjs-factory",evidence:[]},frame);
    if (!providerTainted && recordNodeMethod(node, frame)) return;
    const callee = resolve(node.expression, 0, frame);
    // A rooted call of the same helper may supply an unknown, foreign or
    // local callable in place of a proven Node API. Preserve the known
    // caller's coordinates, but do not present its site as unconditional.
    // An unrooted declaration-body visit is not a separate caller.
    if(frame?.rooted&&callee?.kind!=="callee"){
      unresolvedCallerSites.add(node);qualifyCallerRows(node);
    }
    if (callee?.kind === 'function') return invoke(node, callee, frame);
    if (callee?.kind !== 'callee') { count("unresolvedCalls",node); return; }
    if (providerTainted) { count("unresolvedCalls",node); skip('provider-mutation-or-escape'); return; }
    // Node sign/verify support the callback overload, so the exact native
    // util.promisify adaptation can be resolved without a synchronous call.
    // The added callback is supplied by promisify itself; extra, missing or
    // spread operands do not establish the documented overload.
    if (callee.adaptedCallback && isSignatureCallback(callee.text) &&
        (node.arguments.length !== (callee.text === "sign" ? 3 : 4) ||
         node.arguments.some(ts.isSpreadElement) || node.questionDotToken)) {
      count("unresolvedCalls",node); skip("unsupported-signature-callback-arguments"); return;
    }
    const argument = node.arguments[0] && resolve(node.arguments[0], 0, frame);
    if (callee.text === "randomBytes") return; // Source is classified only on a modeled AES argument.
    if ((callee.text === "createCipheriv" || callee.text === "createDecipheriv") &&
        argument?.kind === "literal" && /^aes-(128|192|256)-/i.test(argument.text)) {
      return recordNodeConstruction(node, callee, argument, frame);
    }
    let size: {bits:number;node:ts.Node}|undefined;
    if((callee.text==="generateKeyPair"||callee.text==="generateKeyPairSync") && node.arguments[1] && ts.isObjectLiteralExpression(node.arguments[1])) {
      const properties=node.arguments[1].properties;
      const matches=properties.filter(p=>ts.isPropertyAssignment(p)&&(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name))&&p.name.text==="modulusLength");
      if(!properties.some(p=>ts.isSpreadAssignment(p)||!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name))&&matches.length===1&&
        ts.isPropertyAssignment(matches[0])&&ts.isNumericLiteral(matches[0].initializer)) size={bits:Number(matches[0].initializer.text),node:matches[0].initializer};
    }
    const observation=classifyNodeApi(callee.text,argument?.kind==="literal"?argument.text:undefined,size?.bits);
    const digest = ["createHash","createHmac","hash"].includes(callee.text)&&argument?.kind === "literal" ? HASHES[argument.text.toLowerCase()] : undefined;
    const algorithm = callee.text === "createHmac" ? ({ MD5: "HMAC-MD5", "SHA-1": "HMAC-SHA1",
      "SHA-256": "HMAC-SHA256", "SHA-384": "HMAC-SHA384", "SHA-512": "HMAC-SHA512" } as Record<string, string>)[digest || ""] : digest;
    const rule = DETECTION_RULES.find(rule => rule.name === (observation?.rule||algorithm))||
      (algorithm==="SHA-384"&&["createHash","hash"].includes(callee.text)?SHA384_API_RULE:
       callee.text==="createHmac"&&algorithm==="HMAC-SHA256"?HMAC_SHA256_API_RULE:
       callee.text==="createHmac"&&algorithm==="HMAC-SHA384"?HMAC_SHA384_API_RULE:
       callee.text==="createHmac"&&algorithm==="HMAC-SHA512"?HMAC_SHA512_API_RULE:undefined);
    if (!rule) {
      if(frame?.rooted&&["createHash","createHmac","hash"].includes(callee.text)){
        unresolvedCallerSites.add(node);qualifyCallerRows(node);
      }
      count("unresolvedCalls",node); skip(argument?.kind === "literal" ? "unsupported-algorithm" : "unknown-algorithm"); return;
    }
    let kdf;const kdfEvidence:Trace[]=[];const kdfChains:Edge[][]=[];
    if(observation?.operation==="key-derivation") {
      const input:KdfInput={};
      const numeric=(arg:ts.Expression|undefined)=>{const v=arg&&resolve(arg,0,frame);if(v?.kind==="integer"){kdfEvidence.push(...v.evidence);return Number(v.text);}return undefined;};
      if(!node.arguments.some(ts.isSpreadElement)){
        const pb=callee.text.startsWith("pbkdf2"),hk=callee.text.startsWith("hkdf");
        const salt=node.arguments[hk?2:1],saltValue=salt&&resolve(salt,0,frame);if(saltValue?.kind==="literal"){input.saltLiteral=true;input.saltBytes=Buffer.byteLength(saltValue.text,"utf8");kdfEvidence.push(...saltValue.evidence);}
        const digest=node.arguments[pb?4:0],digestValue=digest&&resolve(digest,0,frame);if((pb||hk)&&digestValue?.kind==="literal"){input.digest=digestValue.text;kdfEvidence.push(...digestValue.evidence);}
        if(pb)input.iterations=numeric(node.arguments[2]);input.outputBytes=numeric(node.arguments[pb?3:hk?4:2]);
        if(!pb&&!hk){const options=node.arguments[3]&&kdfObject(node.arguments[3],node,new Set(),new Set(),0,frame);if(options){
          for(const key of ["N","r","p"] as const){const aliases=key==="N"?["N","cost"]:key==="r"?["r","blockSize"]:["p","parallelization"];
            const props=aliases.flatMap(alias=>options.get(alias)||[]);
            if(props.length===1&&props[0]?.kind==="integer"){input[key]=Number(props[0].text);kdfEvidence.push(...props[0].evidence);kdfChains.push(...(props[0].chains||[]));}
            if(input[key]!==undefined)kdfEvidence.push(trace(node.arguments[3],"kdf-options-object"));
          }
        }}
      }
      kdf=analyzeKdf(rule.name,input);
    }
    const position = node.getSourceFile().getLineAndCharacterOfPosition(node.getStart());
    const dataFlow: NonNullable<Finding["dataFlow"]> = { resolvedCallee: "node:crypto." + callee.text, ...(kdf?{kdf}:{}),
      algorithm: rule.name, evidence: [...callee.evidence, ...(argument?.evidence||[]),...kdfEvidence,
        ...(observation?.keySizeStatus==="literal-configuration"&&size?[trace(size.node,"key-size-literal")]:[]),trace(node, "call")].slice(-16),
      ...(observation?{operation:observation.operation,algorithmStatus:observation.algorithmStatus,
        keySizeStatus:observation.keySizeStatus,...(observation.keySizeBits!==undefined?{keySizeBits:observation.keySizeBits}:{})}:
        rule===HMAC_SHA256_API_RULE||rule===HMAC_SHA384_API_RULE||rule===HMAC_SHA512_API_RULE?{algorithmStatus:"known-family",keySizeStatus:"unverified"}:{}),
      conditional: Boolean(frame?.conditional || callee.conditional || argument?.conditional || conditionalCall(node)),
      method: "bounded-javascript-static-bindings" };
    const callChains = chains([...(frame?.chain.length ? [frame.chain] : []), ...(frame?.history || []),
      ...(callee.chains || []), ...(argument?.chains || []),...kdfChains]);
    if (callChains.length > 32) { summary.limitReached = true; skip("call-chain-limit"); return; }
    if (callChains.length) { dataFlow.callChains = callChains; dataFlow.method = 'bounded-javascript-interprocedural-flow'; }
    if(project) {
      dataFlow.projectHash=project.hash;
      if(new Set(dataFlow.evidence.map(step=>step.path).filter(Boolean)).size>1 || callChains.some(chain=>chain.some(edge=>edge.path!==edge.functionPath)))
        dataFlow.method='bounded-javascript-cross-module-flow';
    }
    const operationSource = node.getSourceFile();
    // Do not score a literal hash name again as a standalone operation when the
    // bound API uses that literal as a signature, HMAC, or KDF parameter.
    // Preserve the original text evidence; the bound operation remains separate.
    const digestIndex = nodeDigestParameterIndex(callee.text);
    const digestArg = digestIndex === undefined ? undefined : node.arguments[digestIndex];
    if (digestArg && !node.arguments.some(ts.isSpreadElement)) {
      const literal = unwrap(digestArg);
      if (ts.isStringLiteralLike(literal)) for (const finding of result) {
        if (finding.file !== operationSource.fileName || finding.rule.name === rule.name ||
            finding.rule.category !== "Hash" || finding.dataFlow ||
            ["comment","import","reference"].includes(finding.sourceContext?.kind || "")) continue;
        const at = operationSource.getPositionOfLineAndCharacter(finding.line-1, (finding.column || 1)-1);
        if (at >= literal.getStart() && at < literal.end && at + finding.matchedText.length <= literal.end) {
          finding.sourceContext = { kind: "reference", analyzerVersion, parserVersion: ts.version };
          finding.assessment = "inventory-only";
          finding.assessmentReason = "Bound Node API uses this literal as a digest parameter, not an independent hash operation. Review digest suitability in the enclosing operation's purpose; no runtime claim.";
          // Before canonical typed MAC rules, this precise hash-token row was
          // the single bound createHmac finding. Keep one operation now too:
          // its enclosing canonical MAC carries the selector's source trace.
          // Preserve other references, independent digest calls and unknown
          // selectors, and discard nothing if the analyzer hits a limit.
          if(callee.text==="createHmac"&&(rule===HMAC_SHA256_API_RULE||rule===HMAC_SHA384_API_RULE||rule===HMAC_SHA512_API_RULE)&&finding.rule.name===digest){
            absorbedMacSelectors.add(finding);
            const selectorPos=operationSource.getLineAndCharacterOfPosition(literal.getStart());
            // The selector's exact column is native/private evidence. The
            // frozen ordinary report trace schema has no column field for
            // this non-AES role, and serializing it rejected the whole
            // protected report. Keep the native property available without
            // accidentally exporting private selector geometry or changing
            // the public evidence vocabulary.
            const selectorTrace=trace(literal,"hmac-digest-selector");
            Object.defineProperty(selectorTrace,"column",{value:selectorPos.character+1,enumerable:false});
            dataFlow.evidence=[...dataFlow.evidence.slice(-30),selectorTrace];
          }
        }
      }
    }
    const rowKey=rule.name+":"+dataFlow.resolvedCallee+":"+(dataFlow.operation||"digest");
    const kdfSite=operationSource.fileName+":"+node.pos+":"+rowKey;
    const currentKdfCaller=Boolean(frame?.chain.length&&frame.rooted);
    const siteRows=rowsBySite.get(node)||new Map<string,Finding>();
    rowsBySite.set(node,siteRows);
    const argumentNode=node.arguments[0]&&unwrap(node.arguments[0]);
    const existing = siteRows.get(rowKey) || result.find(f => {
      if(f.file!==operationSource.fileName||f.rule.name!==rule.name||f.dataFlow||rawClaimed.has(f)||
          ["comment","import","reference"].includes(f.sourceContext?.kind||""))return false;
      const at=operationSource.getPositionOfLineAndCharacter(f.line-1,(f.column||1)-1);
      // Do not claim a nested call's textual evidence from this enclosing call.
      return (at>=node.expression.getStart()&&at<node.expression.end)||
        Boolean(argumentNode&&ts.isStringLiteralLike(argumentNode)&&at>=argumentNode.getStart()&&at<argumentNode.end);
    });
    if (existing) {
      rawClaimed.add(existing);siteRows.set(rowKey,existing);boundAnchors.set(existing,node);
      if(frame?.callerCoordinates?.length)boundCallers.set(existing,[...new Map([...(boundCallers.get(existing)||[]),...frame.callerCoordinates].map(c=>[JSON.stringify(c),c])).values()].slice(-32));
      const previous = existing.dataFlow;
      const merged = chains([...(previous?.callChains || []), ...(dataFlow.callChains || [])]);
      if (merged.length > 32) { summary.limitReached = true; skip('call-chain-limit'); return; }
      if(previous?.kdf&&dataFlow.kdf){
        const oldContext=kdfCallerContexts.get(kdfSite)||false,newContext=currentKdfCaller;
        if(oldContext&&!newContext)dataFlow.kdf=previous.kdf;
        else if(oldContext===newContext){
          const common=Object.fromEntries(Object.entries(previous.kdf.parameters).filter(([key,value])=>value===(dataFlow.kdf!.parameters as Record<string,unknown>)[key])) as KdfInput;
          dataFlow.kdf=analyzeKdf(rule.name,common);
        }
      }
      existing.dataFlow = { ...dataFlow, conditional: Boolean(previous?.conditional || dataFlow.conditional),
        evidence: [...new Map([...(previous?.evidence || []), ...dataFlow.evidence].map(step => [JSON.stringify(step), step])).values()].slice(-32),
        ...(merged.length ? { callChains: merged, method: previous?.method === 'bounded-javascript-cross-module-flow' || dataFlow.method === 'bounded-javascript-cross-module-flow' ? 'bounded-javascript-cross-module-flow' : 'bounded-javascript-interprocedural-flow' } : {}) };
      if(observation){existing.assessment=isInventoryRule(rule.name)?"inventory-only":"needs-review";existing.assessmentReason=API_REVIEW_REASON;}
    }
    else {const emitted:Finding={ id: `js-flow-${position.line}-${position.character}-${rule.name}${siteRows.size?"-"+callee.text:""}`, file: operationSource.fileName,
      line: position.line + 1, column: position.character + 1, matchedText: operationSource.text.slice(node.getStart(), Math.min(node.end, node.getStart() + 512)), rule, dataFlow,
      sourceContext: { kind: "resolved-call", analyzerVersion, parserVersion: ts.version },
      assessment: (rule===SHA384_API_RULE||rule===HMAC_SHA256_API_RULE||rule===HMAC_SHA384_API_RULE||rule===HMAC_SHA512_API_RULE||isInventoryRule(rule.name)) ? "inventory-only" : "needs-review",
      assessmentReason: observation?API_REVIEW_REASON:"Static bindings identify a digest call. Review purpose and runtime provider identity; no code was executed.",
      explanation: "Bounded source bindings resolve this call to " + dataFlow.resolvedCallee + "." };
      result.push(emitted);siteRows.set(rowKey,emitted);boundAnchors.set(emitted,node);
      if(frame?.callerCoordinates?.length)boundCallers.set(emitted,frame.callerCoordinates);
    }
    if(siteRows.size>1||unresolvedCallerSites.has(node)) {
      // Distinct statically observed or unresolved caller alternatives share
      // one syntax site; no alternative is promoted to an unconditional use.
      qualifyCallerRows(node);skip("caller-dependent-algorithm");
    }
    if(dataFlow.kdf)kdfCallerContexts.set(kdfSite,Boolean(kdfCallerContexts.get(kdfSite)||currentKdfCaller));
    if(observation?.operation==="aead-configuration") for(const finding of result) {
      if(finding.file===operationSource.fileName&&["AES-128","AES-192"].includes(finding.rule.name)&&
        operationSource.getPositionOfLineAndCharacter(finding.line-1,(finding.column||1)-1)>=node.getStart()&&
        operationSource.getPositionOfLineAndCharacter(finding.line-1,(finding.column||1)-1)<node.end) {
        finding.assessment="inventory-only";finding.assessmentReason="Bound authenticated-encryption configuration; key size alone does not justify a replacement. Verify nonce/tag handling and application policy separately.";
      }
    }
    const site=node.getSourceFile().fileName + ':' + node.pos + ':' + rowKey;
    if(!resolvedSites.has(site)) perFile.get(node.getSourceFile().fileName)!.resolvedCalls++;
    resolvedSites.add(site);
    summary.resolvedCalls = resolvedSites.size;
    return;
  };
  linkCommonOptions();
  flowEnabled = true;
  let webScaleUnsafe = false;
  let calls = 0;
  for (const node of nodes) {
    if (!ts.isCallExpression(node)) continue;
    if (++calls > 2000 * scale) { summary.limitReached = true; skip('call-limit'); break; }
    evaluateCall(node);
  }
  if (!summary.limitReached) {
    for(const [site, rows] of rowsBySite){
      if(rows.size!==1)continue;
      for(const row of rows.values()){
        const flow=row.dataFlow;
        const terminal=flow?.resolvedCallee==="node:crypto.createSign"&&flow.operation==="signature-configuration"?"sign":
          flow?.resolvedCallee==="node:crypto.createVerify"&&flow.operation==="verification-configuration"?"verify":undefined;
        if(!terminal||!flow||unresolvedCallerSites.has(site)||flow.evidence.length>=32)continue;
        const consumers=signatureConsumers(site,terminal);
        if(!consumers.length)continue;
        flow.evidence.push(...consumers.slice(0,32-flow.evidence.length).map(node=>aesTrace(node,"signature-"+terminal+"-consumer")));
      }
    }
    for (const [site, ctx] of finalContexts) {
      const row = aesRows.get(site);
      const final = blockStatement(site);
      if (!row?.dataFlow?.aes || row.dataFlow.conditional || !final) continue;
      const tags = [...tagContexts].filter(([tag, owner]) => {
        const supplied = blockStatement(tag);
        return owner.at === ctx.at && supplied?.block === final.block && supplied.at < final.at &&
          aesRows.get(tag)?.dataFlow?.aes !== undefined && !aesRows.get(tag)?.dataFlow?.conditional;
      });
      if (tags.length === 1) {
        row.dataFlow.aes = { ...row.dataFlow.aes, authentication: "verify-attempt" };
        row.dataFlow.evidence.push(aesTrace(tags[0][0].arguments[0], "aes-tag-argument"));
      }
    }
    const firstPayload = new Map<ts.CallExpression, number>();
    for (const [site, ctx] of payloadContexts) firstPayload.set(ctx.at, Math.min(firstPayload.get(ctx.at) ?? Infinity, site.getStart()));
    for (const [site, ctx] of payloadContexts) {
      const row = aesRows.get(site);
      // Report only at a modeled payload site on a separate initialized context.
      if (row?.dataFlow?.aes && site.getStart() === firstPayload.get(ctx.at) && nodeAesPair(ctx)) {
        if (!row.dataFlow.conditional) {
          row.dataFlow.aes = { ...row.dataFlow.aes, reasons: [...row.dataFlow.aes.reasons, "possible-reuse"] };
          row.assessment = "needs-review";
          row.assessmentReason = aesReviewReason(row.dataFlow.aes);
        }
      }
    }
    const webAes = analyzeWebCryptoAes(nodes, checker, writes, reason => {
      if (reason === "limit") summary.limitReached = true;
      skip(reason === "limit" ? "web-crypto-aes-limit" : "web-crypto-aes-unsupported");
    }, inspectScaleIsolation ? unsafe=>{webScaleUnsafe=unsafe;} : undefined);
    for (const item of webAes) {
      accountingFile = item.node.getSourceFile().fileName;
      if(noFallthrough(item.node)){skip("unreachable-after-abrupt-statement");continue;}
      if("evidence" in item){
        emitAes(item.node, item.callee, item.operation, item.evidence, Boolean(item.conditional));
      }else{
        const node=item.node,file=node.getSourceFile(),pos=file.getLineAndCharacterOfPosition(node.getStart());
        const rule=item.hmac?(item.digest==="SHA-256"?HMAC_SHA256_API_RULE:item.digest==="SHA-512"?HMAC_SHA512_API_RULE:undefined):
          DETECTION_RULES.find(candidate=>candidate.name===item.digest)||(item.digest==="SHA-384"?SHA384_API_RULE:undefined);
        if(!rule){skip("web-crypto-digest-rule-unavailable");continue;}
        const evidence=[trace(node,item.hmac?"webcrypto-hmac-algorithm":"webcrypto-digest-algorithm"),
          ...(item.keyNode?[trace(item.keyNode,"webcrypto-hmac-key-provenance")]:[]),trace(node,"call")];
        const finding:Finding={
          id:`js-webcrypto-${pos.line}-${pos.character}-${rule.name}-${item.operation??"digest"}`,
          file:file.fileName,line:pos.line+1,column:pos.character+1,matchedText:item.callee,rule,
          sourceContext:{kind:"resolved-call",analyzerVersion,parserVersion:ts.version},
          assessment:"inventory-only",
          assessmentReason:item.hmac?"Bound HMAC source operation; key provenance and digest are static evidence, not runtime authentication or signature migration.":"Bound WebCrypto digest source operation; review purpose and consumers before changing it.",
          explanation:"Bound WebCrypto source inventory, not runtime operation or protection.",
          dataFlow:{resolvedCallee:item.callee,algorithm:rule.name,evidence,conditional:Boolean(item.conditional),
            algorithmStatus:"known-family",keySizeStatus:"unverified",...(item.operation?{operation:item.operation}:{}),
            method:"bounded-javascript-static-bindings",...(project?{projectHash:project.hash}:{})}
        };
        result.push(finding);boundAnchors.set(finding,node);
        const key=file.fileName+":"+node.pos+":webcrypto:"+rule.name+":"+(item.operation??"digest");
        if(!resolvedSites.has(key))perFile.get(file.fileName)!.resolvedCalls++;
        resolvedSites.add(key);summary.resolvedCalls=resolvedSites.size;
      }
    }
  }
  if (summary.limitReached) { skip("partial-analysis-discarded"); summary.resolvedCalls = 0; for(const local of perFile.values()){local.resolvedCalls=0;local.limitReached=true;} return { findings, summary, fileSummaries:perFile, boundSourceSites:[] as BoundJavaScriptSourceSite[], boundCallerSites:[] as BoundJavaScriptCallerSite[] }; }
  // Reindex only after semantic analysis, so the paired canonical anchors
  // and caller qualifiers remain bound to their exact finding object.
  for(let i=result.length-1;i>=0;i--)if(absorbedMacSelectors.has(result[i])&&!result[i].dataFlow)result.splice(i,1);
  const boundSourceSites:BoundJavaScriptSourceSite[]=result.flatMap((finding,index)=>{
    const node=boundAnchors.get(finding);
    if(!finding.dataFlow||!node||node.getSourceFile().fileName!==finding.file)return [];
    const position=node.getSourceFile().getLineAndCharacterOfPosition(node.getStart());
    return [{ordinal:index+1,line:position.line+1,column:position.character+1}];
  });
  const boundCallerSites:BoundJavaScriptCallerSite[]=result.flatMap((finding,index)=>{const callers=boundCallers.get(finding);return finding.dataFlow&&callers?.length?[{ordinal:index+1,callers}]:[];});
  // Internal-only conservative witness: these guards formerly applied to
  // every admitted source in a single project. A component scheduler cannot
  // assume that a guard in another unit has no effect on global authority.
  return { findings: result, summary, fileSummaries:perFile, boundSourceSites, boundCallerSites,
    ...(inspectScaleIsolation?{scaleIsolationUnsafe:providerTainted||moduleObjectsUnsafe||requireWritten||promisifyUnsafe||arrayIteratorUncertain||objectAssignUnsafe||dynamicScopeFiles.size>0||aesBufferWritten||aesUint8Written||signaturePrototypeTouched||webScaleUnsafe}: {}) };
}
