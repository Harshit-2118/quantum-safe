// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import {analyzeKdf,type KdfInput} from "./kdf-parameters";
import type { JavaScriptGraph, ExportTarget, ModuleIssue } from "./javascript-project-graph";
import { DETECTION_RULES, type Finding } from "./crypto-rules";
import { classifyNodeApi, isInventoryRule, API_REVIEW_REASON } from "./crypto-api";

export type JavaScriptFlowSummary = { resolvedCalls: number; unresolvedCalls: number;
  interproceduralCalls: number; skippedCalls: Record<string, number>; limitReached: boolean;
  project?: { hash: string; modules: number; issues: ModuleIssue[]; incomplete: boolean; countersScope: string; aggregate?: {resolvedCalls:number;unresolvedCalls:number;interproceduralCalls:number;skippedCalls:Record<string,number>;limitReached:boolean} } };
type Trace = { line: number; kind: string; path?: string };
type Fn = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
type Edge = { line: number; functionLine: number; path?: string; functionPath?: string };
type Frame = { fn: Fn; env: Map<ts.Symbol, Value | undefined>; chain: Edge[]; history: Edge[][];
  parent?: Frame; rooted:boolean; invalid: boolean; conditional: boolean };
type Value = { options?: Map<string,(Value|undefined)[]>; kind: "kdf-options" | "integer" | "promisifier" | "namespace" | "callee" | "literal" | "function" | "module"; text: string; evidence: Trace[];
  fn?: Fn; closure?: Frame; chains?: Edge[][]; conditional?: boolean };
const APIS = new Set(["pbkdf2","pbkdf2Sync","scrypt","scryptSync","hkdf","hkdfSync","createHash", "createHmac", "hash","generateKeyPair","generateKeyPairSync",
  "createCipheriv","createDecipheriv","createSign","createVerify","sign","verify"]);
const HASHES: Record<string, string> = { md5: "MD5", sha1: "SHA-1", "sha-1": "SHA-1", sha224: "SHA-224", "sha-224": "SHA-224",
  sha256: "SHA-256", "sha-256": "SHA-256", sha512: "SHA-512", "sha-512": "SHA-512", "sha3-224": "SHA3-224",
  ripemd160: "RIPEMD-160", "ripemd-160": "RIPEMD-160" };
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
};

/** Single-file binding evidence only. Host never reads, imports or executes project files. */
export function analyzeJavaScript(source: ts.SourceFile, findings: Finding[], analyzerVersion: string, project?: JavaScriptGraph) {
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
  const nodes: ts.Node[] = [], pending: ts.Node[] = project ? [...project.sources] : [source];
  while (pending.length) {
    const node = pending.pop()!;
    nodes.push(node);
    if (nodes.length > 50000 * scale) { summary.limitReached = true; skip("node-limit"); return { findings, summary }; }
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
  const trace = (node: ts.Node, kind: string): Trace => ({ line: node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1, kind,
    ...(project ? {path:node.getSourceFile().fileName} : {}) });
  const moduleName = (node: ts.Node) => ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) &&
    ["crypto", "node:crypto"].includes(node.moduleSpecifier.text);
  const importValue = (declaration: ts.Declaration): Value | undefined => {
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
  // KDF-only object resolution: never model arbitrary mutable JavaScript objects.
  const kdfCanonical=(binding:ts.Symbol|undefined):ts.Symbol|undefined=>{
    if(!binding||!project||!(binding.flags&ts.SymbolFlags.Alias))return binding;
    try{return checker.getAliasedSymbol(binding);}catch{return binding;}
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
      for(const ref of nodes){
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
      return true;
    }finally{checkingKdfFactories.delete(fn);}
  };
  const safeKdfBinding=(binding:ts.Symbol,seen=new Set<ts.Symbol>()):boolean=>{
    binding=kdfCanonical(binding)!;
    if(seen.has(binding)||seen.size>=20||kdfWritten(binding))return false;
    const next=new Set(seen);next.add(binding);
    for(const ref of nodes){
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
    return true;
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
    if(target.module) return {kind:"module",text:target.module,evidence:[]};
    if(target.binding) {
      if(writes.has(target.binding) || target.binding.declarations?.length!==1) return;
      const declaration=target.binding.declarations[0];
      const imported=importValue(declaration);
      if(imported) return imported;
      if(ts.isVariableDeclaration(declaration) && declaration.initializer) return resolve(declaration.initializer,depth+1);
      if(ts.isFunctionDeclaration(declaration)) target={node:declaration};
    }
    if(target.node && ts.isFunctionDeclaration(target.node) && target.node.body)
      return {kind:"function",text:"module-function",fn:target.node,evidence:[trace(target.node,"module-export")]};
    if(target.node && ts.isExpression(target.node)) return resolve(target.node,depth+1);
  };
  const resolve = (expression: ts.Expression, depth = 0, frame?: Frame): Value | undefined => {
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return; }
    const node = unwrap(expression);
    const integer=(n:bigint,parts:Value[]=[]) => n>=BigInt(Number.MIN_SAFE_INTEGER)&&n<=BigInt(Number.MAX_SAFE_INTEGER)?{kind:"integer" as const,text:String(n),evidence:[...parts.flatMap(p=>p.evidence),trace(node,"bounded-integer")].slice(-12),conditional:parts.some(p=>p.conditional)}:undefined;
    if(ts.isNumericLiteral(node)){const n=Number(node.text);return Number.isSafeInteger(n)?integer(BigInt(n)):undefined;}
    if(ts.isPrefixUnaryExpression(node)&&[ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken].includes(node.operator)){
      const operand=resolve(node.operand,depth+1,frame);if(operand?.kind==="integer")return integer((node.operator===ts.SyntaxKind.MinusToken?-BigInt(1):BigInt(1))*BigInt(operand.text),[operand]);
    }
    if(ts.isBinaryExpression(node)&&[ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken,ts.SyntaxKind.AsteriskToken,ts.SyntaxKind.SlashToken,ts.SyntaxKind.PercentToken,ts.SyntaxKind.AsteriskAsteriskToken].includes(node.operatorToken.kind)){
      const a=resolve(node.left,depth+1,frame),b=resolve(node.right,depth+1,frame);
      if(node.operatorToken.kind===ts.SyntaxKind.PlusToken&&a?.kind==="literal"&&b?.kind==="literal"&&a.text.length+b.text.length<=256)
        return {kind:"literal",text:a.text+b.text,evidence:[...a.evidence,...b.evidence,trace(node,"concatenation")].slice(-12),chains:[...(a.chains||[]),...(b.chains||[])],conditional:Boolean(a.conditional||b.conditional)};
      if(a?.kind==="integer"&&b?.kind==="integer"){
        const x=BigInt(a.text),y=BigInt(b.text);let n:bigint|undefined;
        switch(node.operatorToken.kind){case ts.SyntaxKind.PlusToken:n=x+y;break;case ts.SyntaxKind.MinusToken:n=x-y;break;case ts.SyntaxKind.AsteriskToken:n=x*y;break;case ts.SyntaxKind.SlashToken:if(y!==BigInt(0)&&x%y===BigInt(0))n=x/y;break;case ts.SyntaxKind.PercentToken:if(y!==BigInt(0))n=x%y;break;case ts.SyntaxKind.AsteriskAsteriskToken:if(y>=BigInt(0)&&y<=BigInt(53))n=x**y;break;}
        return n===undefined?undefined:integer(n,[a,b]);
      }
    }
    if (ts.isStringLiteralLike(node)) return node.text.length <= 256
      ? { kind: "literal", text: node.text, evidence: [trace(node, "literal")] } : undefined;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require" &&
      !/\.(?:mjs|mts)$/i.test(node.getSourceFile().fileName) &&
      !symbol(node.expression)?.declarations?.length && !requireWritten && node.arguments.length === 1 && ts.isStringLiteral(node.arguments[0]) &&
      ["crypto", "node:crypto"].includes(node.arguments[0].text))
      return { kind: "namespace", text: "node:crypto", evidence: [trace(node, "require")] };
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node))
      return { kind: "function", text: "local-function", fn: node, closure: frame, evidence: [trace(node, "function")] };
    if (ts.isCallExpression(node)) {
      const wrapper = resolve(node.expression,depth+1,frame);
      if(wrapper?.kind === "promisifier" && node.arguments.length===1 && !node.questionDotToken) {
        const callback = resolve(node.arguments[0],depth+1,frame);
        if(callback?.kind === "callee" && callback.text === "generateKeyPair" && !promisifyUnsafe)
          return {...callback,evidence:[...callback.evidence,...wrapper.evidence,trace(node,"node-util-promisify")].slice(-16)};
      }
      return flowEnabled ? evaluateCall(node, frame) : undefined;
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const base = resolve(node.expression, depth + 1, frame);
      const key = ts.isElementAccessExpression(node) && node.argumentExpression ? resolve(node.argumentExpression, depth + 1, frame) : undefined;
      const property = ts.isPropertyAccessExpression(node) ? node.name.text :
        key?.kind === "literal" ? key.text : undefined;
      if (base?.kind === "namespace" && property && APIS.has(property))
        return { kind: "callee", text: property, evidence: [...base.evidence, trace(node, "member")], chains: base.chains, conditional: base.conditional };
      if(base?.kind === "module" && property && project) {
        const value=resolveTarget(project.exported(base.text,property));
        if(value) return {...value,evidence:[...value.evidence,...base.evidence,trace(node,"module-member")].slice(-16)};
      }
    }
    if (!ts.isIdentifier(node)) return;
    const binding = symbol(node);
    if (!binding || writes.has(binding)) return;
    for (let context = frame; context; context = context.parent)
      if (context.env.has(binding)) return context.env.get(binding);
    const declarations = binding.declarations || [];
    if (declarations.length !== 1) return;
    for (const declaration of declarations) {
      const imported = importValue(declaration);
      if (imported) return imported;
      if (ts.isFunctionDeclaration(declaration) && declaration.body && !conditionalDeclaration(declaration))
        return { kind: "function", text: "local-function", fn: declaration, closure: frame, evidence: [trace(declaration, "function")] };
      if (conditionalDeclaration(declaration) || (declaration.getSourceFile() === node.getSourceFile() && declaration.getStart() >= node.getStart())) continue;
      let value: Value | undefined;
      if (ts.isVariableDeclaration(declaration) && declaration.initializer){
        if(resolvingInitializers.has(declaration)){skip("cyclic-initializer");continue;}
        resolvingInitializers.add(declaration);
        try{value=resolve(declaration.initializer,depth+1,frame);}finally{resolvingInitializers.delete(declaration);}
      }
      if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
        ts.isObjectBindingPattern(declaration.parent) && ts.isVariableDeclaration(declaration.parent.parent)) {
        const variable = declaration.parent.parent;
        const base = variable.initializer && resolve(variable.initializer, depth + 1, frame);
        const key = declaration.propertyName || declaration.name;
        if (base?.kind === "namespace" && (ts.isIdentifier(key) || ts.isStringLiteral(key)) && APIS.has(key.text))
          value = { kind: "callee", text: key.text, evidence: base.evidence, chains: base.chains, conditional: base.conditional };
        if(base?.kind === "module" && (ts.isIdentifier(key)||ts.isStringLiteral(key)) && project)
          value=resolveTarget(project.exported(base.text,key.text));
      }
      if (value) return { ...value, evidence: [...value.evidence, trace(declaration, "binding")].slice(-12) };
    }
  };
  // A potentially mutated/escaped provider invalidates provider evidence for the
  // entire file, including captured aliases. Pattern findings remain available.
  const namespaceBinding = (binding: ts.Symbol | undefined, seen: Set<ts.Symbol>, depth: number, kind: "namespace" | "module" = "namespace"): boolean => {
    if (!binding || seen.has(binding)) return false;
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return false; }
    const next = new Set(seen).add(binding);
    return (binding.declarations || []).some(declaration => importValue(declaration)?.kind === kind ||
      ((ts.isVariableDeclaration(declaration) || ts.isParameter(declaration)) &&
        Boolean(declaration.initializer && mayNamespace(declaration.initializer, next, depth + 1,kind)))) ||
      (possible.get(binding) || []).some(candidate => mayNamespace(candidate, next, depth + 1,kind));
  };
  const mayNamespace = (expression: ts.Expression, seen = new Set<ts.Symbol>(), depth = 0, kind: "namespace" | "module" = "namespace"): boolean => {
    if (++resolutions > 100000 * scale || depth > 20) { summary.limitReached = true; return false; }
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) return namespaceBinding(symbol(node), seen, depth,kind);
    if (ts.isConditionalExpression(node)) return mayNamespace(node.whenTrue, seen, depth + 1,kind) || mayNamespace(node.whenFalse, seen, depth + 1,kind);
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken,
      ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.CommaToken].includes(node.operatorToken.kind))
      return mayNamespace(node.left, seen, depth + 1,kind) || mayNamespace(node.right, seen, depth + 1,kind);
    return (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && resolve(node)?.kind === kind;
  };
  let providerTainted = false;
  const markEscape = (node: ts.Expression) => {
    if(mayNamespace(node)) providerTainted=true;
    if(project && mayNamespace(node,new Set(),0,"module")) moduleObjectsUnsafe=true;
  };
  if (nodes.some(node => ts.isWithStatement(node) || (ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
    node.expression.text === "eval" && !symbol(node.expression)?.declarations?.length))) providerTainted = true;
  for (const receiver of mutations) markEscape(receiver);
  for (const node of nodes) {
    if (ts.isCallExpression(node)) for (const arg of node.arguments) {
      markEscape(arg);
    }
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
        if (declaration.initializer) markEscape(declaration.initializer);
    if (ts.isExportSpecifier(node) && namespaceBinding(checker.getExportSpecifierLocalTargetSymbol(node), new Set(), 0)) providerTainted = true;
    if (ts.isExportAssignment(node)) markEscape(node.expression);
    if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) markEscape(node.body);
  }
  if(project && moduleObjectsUnsafe) {
    providerTainted=true;
    project.issues.push({path:source.fileName,module:"<project>",reason:"module-namespace-mutation-or-escape"});
  }
  // A custom promisifier or escaped callback can change wrapper semantics.
  for(const receiver of mutations) {
    const value=resolve(receiver);
    if(value?.kind === "callee" && value.text === "generateKeyPair") promisifyUnsafe=true;
  }
  for(const node of nodes) if(ts.isCallExpression(node)) {
    for(const arg of node.arguments) {
      const value=resolve(arg);
      if(value?.kind === "callee" && value.text === "generateKeyPair" && resolve(node.expression)?.kind!=="promisifier") promisifyUnsafe=true;
    }
  }
  const result = findings.map(finding => ({ ...finding }));
  const active: Frame[] = [];
  const resolvedSites = new Set<string>();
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
  const invoke = (node: ts.CallExpression, value: Value, caller?: Frame): Value | undefined => {
    const fn = value.fn!;
    if (!fn.body || fn.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ||
      ('asteriskToken' in fn && fn.asteriskToken) || fn.parameters.some(p => !ts.isIdentifier(p.name) || p.dotDotDotToken || writes.has(symbol(p.name)!))) {
      skip('unsupported-helper-signature'); return;
    }
    if (node.arguments.some(ts.isSpreadElement)) { skip('spread-arguments'); return; }
    if (active.some(context => context.fn === fn)) {
      active.forEach(context => { context.invalid = true; }); skip('recursive-helper'); return;
    }
    if (active.length >= 8 || ++expansions > 512 * scale) { summary.limitReached = true; skip('helper-limit'); return; }
    if (ts.isBlock(fn.body) && fn.body.statements.some(statement =>
      !ts.isVariableStatement(statement) && !ts.isExpressionStatement(statement) && !ts.isReturnStatement(statement) &&
      !ts.isFunctionDeclaration(statement) && !ts.isEmptyStatement(statement))) { skip('unsupported-helper-control-flow'); return; }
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
    const args = node.arguments.map(argument => {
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
      chain: [...(caller?.chain || []), { line: trace(node, 'call').line, functionLine: trace(fn, 'function').line,
        ...(project ? {path:node.getSourceFile().fileName,functionPath:fn.getSourceFile().fileName} : {}) }] };
    fn.parameters.forEach(parameter => { context.env.set(symbol(parameter.name)!, undefined); });
    active.push(context);
    count("interproceduralCalls",node);
    try {
      fn.parameters.forEach((parameter, index) => {
        const argument = index < args.length ? args[index] : parameter.initializer ? resolve(parameter.initializer, 0, context) : undefined;
        context.env.set(symbol(parameter.name)!, argument ? { ...argument,
          evidence: [...argument.evidence, trace(node, 'argument'), trace(parameter, 'parameter')].slice(-16) } : undefined);
      });
      const calls = bodyCalls.get(fn)!;
      // Statements after a top-level return are not part of a helper expansion.
      const returned = ts.isBlock(fn.body) ? fn.body.statements.find(ts.isReturnStatement) : undefined;
      for (const call of calls) if (!returned || call.getStart() < returned.end) evaluateCall(call, context);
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
  const evaluateCall = (node: ts.CallExpression, frame?: Frame): Value | undefined => {
    if (summary.limitReached) return;
    if (evaluationDepth >= 32) { summary.limitReached = true; skip("call-evaluation-limit"); return; }
    evaluationDepth++;
    const previousFile=accountingFile;accountingFile=node.getSourceFile().fileName;
    try { return evaluateCallBody(node, frame); }
    finally { evaluationDepth--;accountingFile=previousFile; }
  };
  const evaluateCallBody = (node: ts.CallExpression, frame?: Frame): Value | undefined => {
    const factory=commonCalls.get(node);
    if(factory)return invoke(node,{kind:"function",fn:factory,text:"commonjs-factory",evidence:[]},frame);
    const callee = resolve(node.expression, 0, frame);
    if (callee?.kind === 'function') return invoke(node, callee, frame);
    if (callee?.kind !== 'callee') { count("unresolvedCalls",node); return; }
    if (providerTainted) { count("unresolvedCalls",node); skip('provider-mutation-or-escape'); return; }
    const argument = node.arguments[0] && resolve(node.arguments[0], 0, frame);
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
      "SHA-256": "SHA-256", "SHA-512": "SHA-512" } as Record<string, string>)[digest || ""] : digest;
    const rule = DETECTION_RULES.find(rule => rule.name === (observation?.rule||algorithm));
    if (!rule) { count("unresolvedCalls",node); skip(argument?.kind === "literal" ? "unsupported-algorithm" : "unknown-algorithm"); return; }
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
        keySizeStatus:observation.keySizeStatus,...(observation.keySizeBits!==undefined?{keySizeBits:observation.keySizeBits}:{})}:{}),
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
    const kdfSite=operationSource.fileName+":"+node.pos+":"+rule.name;
    const currentKdfCaller=Boolean(frame?.chain.length&&frame.rooted);
    const existing = result.find(f => f.file === operationSource.fileName && f.rule.name === rule.name &&
      !["comment","import"].includes(f.sourceContext?.kind||"") &&
      operationSource.getPositionOfLineAndCharacter(f.line - 1, (f.column || 1) - 1) >= node.getStart() &&
      operationSource.getPositionOfLineAndCharacter(f.line - 1, (f.column || 1) - 1) < node.end);
    if (existing) {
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
    else result.push({ id: `js-flow-${position.line}-${position.character}-${rule.name}`, file: operationSource.fileName,
      line: position.line + 1, column: position.character + 1, matchedText: operationSource.text.slice(node.getStart(), Math.min(node.end, node.getStart() + 512)), rule, dataFlow,
      sourceContext: { kind: "resolved-call", analyzerVersion, parserVersion: ts.version },
      assessment: isInventoryRule(rule.name) ? "inventory-only" : "needs-review",
      assessmentReason: observation?API_REVIEW_REASON:"Static bindings identify a digest call. Review purpose and runtime provider identity; no code was executed.",
      explanation: "Bounded source bindings resolve this call to " + dataFlow.resolvedCallee + "." });
    if(dataFlow.kdf)kdfCallerContexts.set(kdfSite,Boolean(kdfCallerContexts.get(kdfSite)||currentKdfCaller));
    if(observation?.operation==="aead-configuration") for(const finding of result) {
      if(finding.file===operationSource.fileName&&["AES-128","AES-192"].includes(finding.rule.name)&&
        operationSource.getPositionOfLineAndCharacter(finding.line-1,(finding.column||1)-1)>=node.getStart()&&
        operationSource.getPositionOfLineAndCharacter(finding.line-1,(finding.column||1)-1)<node.end) {
        finding.assessment="inventory-only";finding.assessmentReason="Bound authenticated-encryption configuration; key size alone does not justify a replacement. Verify nonce/tag handling and application policy separately.";
      }
    }
    const site=node.getSourceFile().fileName + ':' + node.pos + ':' + rule.name;
    if(!resolvedSites.has(site)) perFile.get(node.getSourceFile().fileName)!.resolvedCalls++;
    resolvedSites.add(site);
    summary.resolvedCalls = resolvedSites.size;
    return;
  };
  linkCommonOptions();
  flowEnabled = true;
  let calls = 0;
  for (const node of nodes) {
    if (!ts.isCallExpression(node)) continue;
    if (++calls > 2000 * scale) { summary.limitReached = true; skip('call-limit'); break; }
    evaluateCall(node);
  }
  if (summary.limitReached) { skip("partial-analysis-discarded"); summary.resolvedCalls = 0; for(const local of perFile.values()){local.resolvedCalls=0;local.limitReached=true;} return { findings, summary, fileSummaries:perFile }; }
  return { findings: result, summary, fileSummaries:perFile };
}
