// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import path from "node:path";

export type ModuleIssue = { path: string; module: string; reason: string };
export type ExportTarget = { node?: ts.Node; binding?: ts.Symbol; module?: string };
export type JavaScriptGraph = { sources: ts.SourceFile[]; checker: ts.TypeChecker; issues: ModuleIssue[];
  resolve: (from: string, specifier: string) => string | undefined;
  exported: (file: string, name: string) => ExportTarget | undefined; hash: string };
const extensions = [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cts", ".cjs"];

/** Resolve only source text supplied by the caller. No filesystem/module loading. */
export function buildJavaScriptGraph(sources: ts.SourceFile[], hash: string): JavaScriptGraph {
  const files = new Map(sources.map(source => [source.fileName, source]));
  const issues: ModuleIssue[] = [];
  const links = new Map<string, string>();
  const edges = new Map<string, Set<string>>();
  const blocked = new Set<string>();
  const issue = (file: string, module: string, reason: string) => {
    module=module.slice(0,256);
    if(issues.length>=256) {
      if(!issues.some(i=>i.reason==="module-issue-limit")) issues.push({path:"<project>",module:"",reason:"module-issue-limit"});
      return;
    }
    if (!issues.some(i => i.path === file && i.module === module && i.reason === reason)) issues.push({ path:file, module, reason });
  };
  const resolve = (from: string, specifier: string): string | undefined => {
    if(/^(?:@\/|~\/|#)/.test(specifier)) {issue(from,specifier,"unsupported-path-alias");return;}
    if (!specifier.startsWith(".")) return;
    const key = from + "\0" + specifier;
    if (links.has(key)) return links.get(key);
    if (specifier.length>512 || /[\\?#%\0]/.test(specifier)) { issue(from,specifier,"unsupported-specifier"); return; }
    const base = path.posix.normalize(path.posix.join(path.posix.dirname(from),specifier));
    if (base === ".." || base.startsWith("../") || path.posix.isAbsolute(base)) { issue(from,specifier,"outside-root-module"); return; }
    let candidates: string[];
    if (files.has(base)) candidates = [base];
    else if (/\.[cm]?js$/.test(base)) {
      const stem = base.replace(/\.[cm]?js$/, "");
      const suffixes = base.endsWith(".mjs") ? [".mts"] : base.endsWith(".cjs") ? [".cts"] : [".ts",".tsx"];
      candidates = suffixes.map(suffix=>stem+suffix).filter(candidate=>files.has(candidate));
    } else candidates = [...extensions.map(ext=>base+ext),...extensions.map(ext=>base+"/index"+ext)].filter(candidate=>files.has(candidate));
    if (candidates.length !== 1) { issue(from,specifier,candidates.length ? "ambiguous-local-module" : "missing-or-excluded-module"); return; }
    links.set(key,candidates[0]);
    if (!edges.has(from)) edges.set(from,new Set());
    edges.get(from)!.add(candidates[0]);
    return candidates[0];
  };
  const typeOnly = (node: ts.ImportDeclaration | ts.ExportDeclaration) => ts.isImportDeclaration(node)
    ? Boolean(node.importClause?.isTypeOnly || (node.importClause && !node.importClause.name &&
      node.importClause.namedBindings && ts.isNamedImports(node.importClause.namedBindings) &&
      node.importClause.namedBindings.elements.every(member=>member.isTypeOnly)))
    : Boolean(node.isTypeOnly || (node.exportClause && ts.isNamedExports(node.exportClause) && node.exportClause.elements.every(member=>member.isTypeOnly)));
  for (const source of sources) {
    // Keep classic scripts isolated as file modules; do not invent shared globals.
    const isolated = source as ts.SourceFile & { externalModuleIndicator?: ts.Node | true };
    isolated.externalModuleIndicator ||= true;
    for (const statement of source.statements) if ((ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement)) &&
      statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) && !typeOnly(statement)) resolve(source.fileName,statement.moduleSpecifier.text);
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require" &&
        node.arguments[0] && ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text.startsWith(".")) {
        resolve(source.fileName,node.arguments[0].text);
        issue(source.fileName,node.arguments[0].text,"unsupported-commonjs-module");
      }
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) issue(source.fileName,"<dynamic>","unsupported-dynamic-import");
      ts.forEachChild(node,visit);
    };
    visit(source);
  }
  const walk = (file:string, stack:string[], visited:Set<string>) => {
    if (stack.includes(file)) { stack.slice(stack.indexOf(file)).forEach(name=>blocked.add(name)); issue(file,file,"import-cycle"); return; }
    if (stack.length >= 16) { blocked.add(file);issue(file,file,"import-depth-limit");return; }
    if(visited.has(file)) return;
    visited.add(file);
    for (const next of edges.get(file) || []) walk(next,[...stack,file],visited);
  };
  for (const file of files.keys()) walk(file,[],new Set());
  const host: ts.CompilerHost = { getSourceFile:name=>files.get(name), getDefaultLibFileName:()=>"", writeFile:()=>{},
    getCurrentDirectory:()=>"", getDirectories:()=>[], fileExists:name=>files.has(name), readFile:name=>files.get(name)?.text,
    getCanonicalFileName:name=>name, useCaseSensitiveFileNames:()=>true, getNewLine:()=>"\n",
    resolveModuleNames:(names,from)=>names.map(name=>{
      // The binder may ask about type-only imports too. Only runtime links
      // discovered above are eligible, without adding new graph edges/issues.
      const target = links.get(from+"\0"+name);
      return target ? {resolvedFileName:target,extension:ts.Extension.Ts} : undefined;
    }) };
  const checker = ts.createProgram([...files.keys()],{ noLib:true,allowJs:true,target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext },host).getTypeChecker();
  const explicit = new Map<string,Map<string,ExportTarget>>();
  const stars = new Map<string,string[]>();
  for (const source of sources) {
    const exports = new Map<string,ExportTarget>(); explicit.set(source.fileName,exports);
    const add = (name:string,target:ExportTarget) => {
      if (exports.has(name)) { blocked.add(source.fileName);issue(source.fileName,name,"duplicate-export"); }
      exports.set(name,target);
    };
    for (const statement of source.statements) {
      if (ts.isExportAssignment(statement) && !statement.isExportEquals) add("default",{node:statement.expression});
      else if (ts.isExportDeclaration(statement) && !typeOnly(statement)) {
        const target = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? resolve(source.fileName,statement.moduleSpecifier.text) : undefined;
        if (!statement.exportClause) { if(target) stars.set(source.fileName,[...(stars.get(source.fileName)||[]),target]); }
        else if (ts.isNamespaceExport(statement.exportClause)) { if(target) add(statement.exportClause.name.text,{module:target}); }
        else for (const member of statement.exportClause.elements) if (!member.isTypeOnly) {
          if (target) add(member.name.text,{module:target,node:member});
          else if (!statement.moduleSpecifier) add(member.name.text,{binding:checker.getExportSpecifierLocalTargetSymbol(member)});
        }
      } else if (ts.canHaveModifiers(statement) && ts.getModifiers(statement)?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)) {
        const isDefault = ts.getModifiers(statement)?.some(m=>m.kind===ts.SyntaxKind.DefaultKeyword);
        if (ts.isFunctionDeclaration(statement)) add(isDefault?"default":statement.name?.text||"<anonymous>",{node:statement,binding:statement.name?checker.getSymbolAtLocation(statement.name):undefined});
        if (ts.isVariableStatement(statement)) for (const declaration of statement.declarationList.declarations)
          if(ts.isIdentifier(declaration.name)) add(declaration.name.text,{binding:checker.getSymbolAtLocation(declaration.name)});
      }
    }
  }
  const findExport = (file:string,name:string,seen=new Set<string>()): ExportTarget | undefined => {
    const key=file+"\0"+name;
    if(blocked.has(file)||seen.has(key)) return;
    const next=new Set(seen).add(key);
    const own=explicit.get(file)?.get(name);
    if(own?.module && own.node && ts.isExportSpecifier(own.node)) return findExport(own.module,(own.node.propertyName||own.node.name).text,next);
    if(own) return own;
    if(name==="default") return;
    const matches=(stars.get(file)||[]).map(target=>findExport(target,name,next)).filter((target):target is ExportTarget=>Boolean(target));
    const unique=[...new Set(matches.map(target=>target.binding||target.node||target.module))];
    if(unique.length>1) {issue(file,name,"ambiguous-star-export");return;}
    return matches[0];
  };
  const exported=(file:string,name:string)=>{
    const target=findExport(file,name);
    if(!target&&!blocked.has(file)) issue(file,name,"missing-or-unsupported-export");
    return target;
  };
  return {sources,checker,issues,hash,resolve:(from,specifier)=>{
    const target=resolve(from,specifier);return target&&!blocked.has(target)&&!blocked.has(from)?target:undefined;
  },exported};
}
