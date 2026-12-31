// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import { VirtualPackageAuthority } from "./virtual-package-authority";
import { JavaScriptProjectResolver } from "./javascript-project-resolver";

export type ModuleIssue = { path: string; module: string; reason: string };
export type ExportTarget = { node?: ts.Node; binding?: ts.Symbol; module?: string; provider?: "node:crypto" | "node:util"; providerName?: string; providerNamespace?: true; overloadImplementation?: true; unresolved?: true };
export type JavaScriptGraph = { sources: ts.SourceFile[]; checker: ts.TypeChecker; issues: ModuleIssue[];
  resolve: (from: string, specifier: string) => string | undefined;
  exported: (file: string, name: string) => ExportTarget | undefined; awaitedImport:(node:ts.AwaitExpression)=>string|undefined; experimentalAwaitedLiteralImport:boolean; commonJs: (file:string)=>boolean; hash: string };
const nodeProvider = (specifier:string) => ["crypto","node:crypto"].includes(specifier) ? "node:crypto" as const :
  ["util","node:util"].includes(specifier) ? "node:util" as const : undefined;
const extension = (file:string) => file.endsWith(".mts") ? ts.Extension.Mts : file.endsWith(".mjs") ? ts.Extension.Mjs :
  file.endsWith(".cts") ? ts.Extension.Cts : file.endsWith(".cjs") ? ts.Extension.Cjs :
  file.endsWith(".tsx") ? ts.Extension.Tsx : file.endsWith(".jsx") ? ts.Extension.Jsx :
  file.endsWith(".js") ? ts.Extension.Js : ts.Extension.Ts;

/** Resolve only source text supplied by the caller. No filesystem/module loading. */
export type JavaScriptGraphOptions = {experimentalAwaitedLiteralImport?: boolean; rootTsconfig?: string; reviewedPackageMetadata?: string};
export function buildJavaScriptGraph(sources: ts.SourceFile[], hash: string, options:JavaScriptGraphOptions={}, admittedPaths?: readonly string[]): JavaScriptGraph {
  const files = new Map(sources.map(source => [source.fileName, source]));
  const issues: ModuleIssue[] = [];
  const links = new Map<string, string>();
  // A rejected sibling still occupies its path. Otherwise a malformed
  // emitted file can redirect an import to an unrelated source counterpart.
  // Only parsed files in the map above may supply bindings.
  const paths = admittedPaths ? [...admittedPaths] : [...files.keys()];
  const resolver = new JavaScriptProjectResolver(paths);
  const edges = new Map<string, Set<string>>();
  const blocked = new Set<string>();
  const commonJsModules = new Map<string,Map<string,ts.Node>>();
  // A direct CJS callable has no synthetic ESM default or named export.
  // Distinguish structural admission of a closed provider-free callable
  // from the existing module-object binding/attribution lane.
  const closedDefaultCjs = new Set<string>();
  const awaitedImports = new Map<ts.AwaitExpression,string>();
  const commonJsRequests: {from:string;specifier:string;target?:string;node:ts.CallExpression|ts.ImportEqualsDeclaration}[]=[];
  const issue = (file: string, module: string, reason: string) => {
    module=module.slice(0,256);
    if(issues.length>=256) {
      if(!issues.some(i=>i.reason==="module-issue-limit")) issues.push({path:"<project>",module:"",reason:"module-issue-limit"});
      return;
    }
    if (!issues.some(i => i.path === file && i.module === module && i.reason === reason)) issues.push({ path:file, module, reason });
  };
  // Explicitly supplied root-relative path mapping. Use strict JSON,
  // reject duplicate keys, unsupported options and fallback arrays. A root
  // baseUrl of "." does not change the admitted path authority.
  let alias: [string,string]|undefined;
  if(typeof options.rootTsconfig==="string"&&options.rootTsconfig.length<=4096){
    try{
      const config=JSON.parse(options.rootTsconfig);
      const ast=ts.parseJsonText("virtual.json",options.rootTsconfig);
      let duplicate=false;
      const check=(n:ts.Node)=>{
        if(ts.isObjectLiteralExpression(n)){
          const keys=new Set<string>();
          for(const prop of n.properties)if(ts.isPropertyAssignment(prop)){
            if(!ts.isStringLiteral(prop.name)||keys.has(prop.name.text))duplicate=true;
            if(ts.isStringLiteral(prop.name))keys.add(prop.name.text);
          }
        }
        ts.forEachChild(n,check);
      };
      check(ast);
      const own=(x:unknown,allowed:string[])=>Boolean(x&&typeof x==="object"&&!Array.isArray(x)&&
        Object.keys(x).every(k=>allowed.includes(k)));
      const opts=config?.compilerOptions;
      if(!duplicate&&own(config,["compilerOptions"])&&own(opts,["baseUrl","paths"])&&
        (opts.baseUrl===undefined||opts.baseUrl===".")&&opts.paths&&typeof opts.paths==="object"&&!Array.isArray(opts.paths)){
        const entries=Object.entries(opts.paths);
        if(entries.length===1){
          const [key,values]=entries[0];
          if(/^@(?:[\w-]+)?\/\*$/.test(key)&&Array.isArray(values)&&values.length===1&&
            typeof values[0]==="string"&&/^(?:[\w-]+\/)*\*$/.test(values[0]))
            alias=[key.slice(0,-1),values[0].slice(0,-1)];
        }
      }
    }catch{/* invalid configuration never grants a local link */}
  }
  // Explicit opt-in inert reviewed metadata only. The package resolver never
  // reads package.json or target files. Require an admitted ESM source target
  // for this binder lane; CommonJS interoperability remains separately bounded.
  let packages:VirtualPackageAuthority|undefined;
  if(options.reviewedPackageMetadata!==undefined){
    const raw=options.reviewedPackageMetadata;
    if(typeof raw==="string"&&raw.length<=16384&&new TextEncoder().encode(raw).length<=16384)try{
      const value=JSON.parse(raw);
      const ast=ts.parseJsonText("package-authority.json",raw);
      let duplicate=false;
      const check=(node:ts.Node)=>{
        if(ts.isObjectLiteralExpression(node)){
          const keys=new Set<string>();
          for(const prop of node.properties)if(ts.isPropertyAssignment(prop)&&ts.isStringLiteral(prop.name)){
            if(keys.has(prop.name.text))duplicate=true;keys.add(prop.name.text);
          }else duplicate=true;
        }
        ts.forEachChild(node,check);
      };
      check(ast);
      if(!duplicate&&Array.isArray(value))packages=new VirtualPackageAuthority(paths,value,true);
    }catch{/* invalid metadata remains unsupported */}
    if(!packages)issue("<project>","<metadata>","unsupported-package-metadata");
  }
  const resolve = (from: string, specifier: string): string | undefined => {
    let request=specifier;
    if(alias && specifier.startsWith(alias[0]) && /\.[cm]?tsx?$/.test(from)){
      // A TS path mapping and reviewed package exports are separate
      // authorities. If both potentially select this package-shaped
      // specifier, do not let either silently override the other. The
      // non-package "@/" alias cannot name a reviewed scoped package.
      if(options.reviewedPackageMetadata!==undefined&&!specifier.startsWith("@/")){
        const packageStatus=packages?.resolve(from,specifier,"import").status;
        if(packageStatus!=="external"){
          issue(from,specifier,"conflicting-package-path-authority");return;
        }
      }
      const suffix=specifier.slice(alias[0].length);
      if(!/^[\w-]+(?:\/[\w-]+)*$/.test(suffix)){issue(from,specifier,"unsupported-path-alias");return;}
      request="./"+"../".repeat(from.split("/").length-1)+alias[1]+suffix;
    }else if(/^(?:@\/|~\/|#)/.test(specifier)) {issue(from,specifier,"unsupported-path-alias");return;}
    const key = from + "\0" + specifier;
    if(!request.startsWith(".")){
      // Node built-ins remain independently bound; package metadata never
      // overrides builtin authority. Do not claim package CJS interop.
      if(!packages||nodeProvider(specifier))return;
      if(links.has(key))return links.get(key);
      const result=packages.resolve(from,specifier,"import");
      if(result.status==="external")return;
      if(result.status!=="resolved"||!files.has(result.path)||!/\.m[jt]s$/.test(result.path)){
        issue(from,specifier,result.status==="ambiguous"?"ambiguous-package-module":result.status==="missing"?"missing-or-excluded-package-module":"unsupported-package-module");return;
      }
      links.set(key,result.path);
      if(!edges.has(from))edges.set(from,new Set());
      edges.get(from)!.add(result.path);
      return result.path;
    }
    if (links.has(key)) return links.get(key);
    const resolved = resolver.resolve(from,request);
    if (resolved.status !== "resolved") {
      // Distinguish an explicit root escape from unsupported syntax.
      let depth=from.split("/").length-1, outsideRoot=false;
      for (const segment of specifier.split("/")) {
        if (segment==="..") { if(depth===0){outsideRoot=true;break;} depth--; }
        else if(segment&&segment!==".") depth++;
      }
      issue(from,specifier,resolved.status==="ambiguous"?"ambiguous-local-module":
        resolved.status==="missing"?"missing-or-excluded-module":resolved.status==="budget"?"module-resolution-limit":
          outsideRoot?"outside-root-module":"unsupported-specifier");
      return;
    }
    if(!files.has(resolved.path)) {issue(from,specifier,"missing-or-excluded-module");return;}
    links.set(key,resolved.path);
    if (!edges.has(from)) edges.set(from,new Set());
    edges.get(from)!.add(resolved.path);
    return resolved.path;
  };
  const typeOnly = (node: ts.ImportDeclaration | ts.ExportDeclaration) => ts.isImportDeclaration(node)
    ? Boolean(node.importClause?.isTypeOnly || (node.importClause && !node.importClause.name &&
      node.importClause.namedBindings && ts.isNamedImports(node.importClause.namedBindings) && node.importClause.namedBindings.elements.length>0 &&
      node.importClause.namedBindings.elements.every(member=>member.isTypeOnly)))
    : Boolean(node.isTypeOnly || (node.exportClause && ts.isNamedExports(node.exportClause) && node.exportClause.elements.length>0 && node.exportClause.elements.every(member=>member.isTypeOnly)));
  for (const source of sources) {
    // Keep classic scripts isolated as file modules; do not invent shared globals.
    const isolated = source as ts.SourceFile & { externalModuleIndicator?: ts.Node | true };
    isolated.externalModuleIndicator ||= true;
    for (const statement of source.statements) if ((ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement)) &&
      statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) && !typeOnly(statement)) resolve(source.fileName,statement.moduleSpecifier.text);
    const visit = (node: ts.Node) => {
      // A TypeScript import-equals with an external module reference is a
      // potential CommonJS load unless explicitly type-only. The AST uses
      // ExternalModuleReference, not CallExpression, so the ordinary graph
      // used to omit the edge while the above-cap index recognized it.
      // Record dependencies/refusals in the existing closed-CJS lane; mere
      // presence of this edge does not authorize a value or provider.
      if(ts.isImportEqualsDeclaration(node)&&!node.isTypeOnly&&ts.isExternalModuleReference(node.moduleReference)){
        const request=node.moduleReference.expression;
        if(!request||!ts.isStringLiteral(request))issue(source.fileName,"<import-equals>","unsupported-import-equals");
        else if(request.text.startsWith("."))commonJsRequests.push({from:source.fileName,specifier:request.text,target:resolve(source.fileName,request.text),node});
        else if(/^(?:@\/|~\/|#)/.test(request.text))issue(source.fileName,request.text,"unsupported-path-alias");
        else if(!request.text||request.text.startsWith("/")||request.text.includes("\\"))issue(source.fileName,request.text,"unsupported-specifier");
      }
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require" &&
        node.arguments[0] && ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text.startsWith(".")) {
        commonJsRequests.push({from:source.fileName,specifier:node.arguments[0].text,target:resolve(source.fileName,node.arguments[0].text),node});
      }
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        // Experimental and off by default; parser integration needs native review.
        // A promise, computed argument, import attributes, parentheses around
        // the import call and arbitrary package specifiers do not authorize a namespace.
        if(ts.isAwaitExpression(node.parent)&&node.parent.expression===node&&!node.questionDotToken&&
           node.arguments.length===1&&ts.isStringLiteral(node.arguments[0])&&node.arguments[0].text==="node:crypto")return;
        if(options.experimentalAwaitedLiteralImport===true && ts.isAwaitExpression(node.parent) &&
           node.parent.expression===node && !node.questionDotToken && node.arguments.length===1 &&
           ts.isStringLiteral(node.arguments[0])){
          const specifier=node.arguments[0].text;
          const target=resolver.resolveAwaitedLiteral(source.fileName,specifier);
          if(target.status==="resolved"&&files.has(target.path)){
            awaitedImports.set(node.parent,target.path);
            links.set(source.fileName+"\0"+specifier,target.path);
            if(!edges.has(source.fileName))edges.set(source.fileName,new Set());
            edges.get(source.fileName)!.add(target.path);
          }else issue(source.fileName,"<dynamic>",target.status==="ambiguous"?"ambiguous-local-module":
            target.status==="missing"?"missing-or-excluded-module":target.status==="budget"?"module-resolution-limit":"unsupported-dynamic-import");
        }else issue(source.fileName,"<dynamic>","unsupported-dynamic-import");
      }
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
      return target ? {resolvedFileName:target,extension:extension(target)} : undefined;
    }) };
  // A deliberately small CommonJS subset: explicit named exports from
  // .cts/.cjs files whose top-level declarations are Node crypto imports,
  // literal aliases, or function declarations. No dynamic export inference.
  for(const source of sources) if(/\.(?:cts|cjs)$/.test(source.fileName)&&!blocked.has(source.fileName)){
    const allowedSpecial=new Set<ts.Node>(), names=new Set<string>(), exported=new Map<string,ts.Node>();
    let valid=true,defaultCallable=false,hasExecutable=false;
    const safeName=(name:string)=>!["module","exports","require"].includes(name)&&!names.has(name);
    // Named builtin member selection from an exact literal require is a
    // closed RHS, just like a prior const namespace's named member. Admit
    // only the require identifier itself in the full-tree special-name audit.
    const closedExportValue=(value:ts.Expression):boolean=>{
      if(ts.isArrowFunction(value)||ts.isFunctionExpression(value)||ts.isIdentifier(value))return true;
      if(!ts.isPropertyAccessExpression(value)||value.questionDotToken||
         ["__proto__","prototype","constructor"].includes(value.name.text))return false;
      if(ts.isIdentifier(value.expression))return true;
      const rhs=value.expression;
      if(!ts.isCallExpression(rhs)||rhs.questionDotToken||!ts.isIdentifier(rhs.expression)||rhs.expression.text!=="require"||
         rhs.arguments.length!==1||!ts.isStringLiteral(rhs.arguments[0])||
         !["crypto","node:crypto"].includes(rhs.arguments[0].text))return false;
      allowedSpecial.add(rhs.expression);return true;
    };
    // Erased .cts declarations cannot replace the CommonJS wrapper or
    // execute an initializer. Use one predicate for both the closed subset
    // and the last executable statement check; a trailing type declaration
    // must not make the preceding static module.exports replacement opaque.
    // Still audit special names across the whole source, including types.
    // This does not erase ordinary import-equals or any value declaration.
    const erasedCts=(statement:ts.Statement)=>source.fileName.endsWith(".cts")&&
      (ts.isTypeAliasDeclaration(statement)||ts.isInterfaceDeclaration(statement)||
       (ts.isImportDeclaration(statement)||ts.isExportDeclaration(statement))&&typeOnly(statement)||
       ts.isImportEqualsDeclaration(statement)&&statement.isTypeOnly);
    // Provider-free, side-effect-free function body. This proves a closed
    // dependency shape only, never that a call executes or returns a
    // provider, nor that the callable has any named property.
    const inertDefault=(value:ts.Expression):boolean=>{
      if(!(ts.isFunctionExpression(value)||ts.isArrowFunction(value))||value.asteriskToken||value.modifiers?.length||value.parameters.length>8)return false;
      const parameters=new Set<string>();
      for(const p of value.parameters){
        if(!ts.isIdentifier(p.name)||p.name.text==="this"||parameters.has(p.name.text)||p.initializer||p.dotDotDotToken||p.modifiers?.length)return false;
        parameters.add(p.name.text);
      }
      let result:ts.Expression|undefined=!ts.isBlock(value.body)?value.body:
        value.body.statements.length===1&&ts.isReturnStatement(value.body.statements[0])?value.body.statements[0].expression:undefined;
      for(let depth=0;result&&depth<8&&(ts.isParenthesizedExpression(result)||ts.isAsExpression(result)||ts.isTypeAssertionExpression(result)||
          ts.isNonNullExpression(result)||ts.isSatisfiesExpression(result));depth++)result=result.expression;
      return !!result&&(ts.isStringLiteralLike(result)||ts.isNumericLiteral(result)||ts.isIdentifier(result)&&parameters.has(result.text)||
        [ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(result.kind));
    };
    let lastExecutable:ts.Statement|undefined;
    for(const statement of source.statements)if(!erasedCts(statement)&&!ts.isEmptyStatement(statement))lastExecutable=statement;
    for(const statement of source.statements){
      if(erasedCts(statement))continue;
      if(ts.isEmptyStatement(statement)||ts.isExpressionStatement(statement)&&ts.isStringLiteral(statement.expression))continue;
      const firstExecutable=!hasExecutable;hasExecutable=true;
      if(ts.isVariableStatement(statement)&&!statement.modifiers?.length&&(statement.declarationList.flags&ts.NodeFlags.Const)){
        for(const d of statement.declarationList.declarations){
          if(!d.initializer){valid=false;break;}
          const n=d.initializer;
          const builtinRequire=ts.isCallExpression(n)&&!n.questionDotToken&&ts.isIdentifier(n.expression)&&
            n.expression.text==="require"&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0])&&
            ["crypto","node:crypto"].includes(n.arguments[0].text);
          if(ts.isIdentifier(d.name)){
            if(!safeName(d.name.text)){valid=false;break;}
            names.add(d.name.text);
          }else if(builtinRequire&&ts.isObjectBindingPattern(d.name)&&d.name.elements.length){
            // A closed named binding at a literal builtin require admits the
            // existing binder's own-member semantics, not arbitrary CJS objects.
            for(const part of d.name.elements){
              const key=part.propertyName||part.name;
              if(!ts.isIdentifier(part.name)||!safeName(part.name.text)||part.dotDotDotToken||part.initializer||
                 !(ts.isIdentifier(key)||ts.isStringLiteral(key))||
                 ["__proto__","prototype","constructor"].includes(key.text)){valid=false;break;}
              names.add(part.name.text);
            }
            if(!valid)break;
          }else{valid=false;break;}
          if(builtinRequire){
            allowedSpecial.add(n.expression);
            continue;
          }
          // Explicit static alias/function or literal only; no arbitrary top-level calls.
          if(ts.isIdentifier(n)||ts.isPropertyAccessExpression(n)&&!n.questionDotToken&&ts.isIdentifier(n.expression)||
             ts.isFunctionExpression(n)||ts.isArrowFunction(n)||ts.isStringLiteralLike(n)||ts.isNumericLiteral(n))continue;
          valid=false;break;
        }
        if(!valid)break;else continue;
      }
      if(ts.isFunctionDeclaration(statement)&&statement.name&&safeName(statement.name.text)&&statement.body&&!statement.modifiers?.length){
        names.add(statement.name.text);continue;
      }
      if(ts.isExpressionStatement(statement)&&ts.isBinaryExpression(statement.expression)&&statement.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken){
        const {left,right}=statement.expression;
        if(firstExecutable&&lastExecutable===statement&&ts.isPropertyAccessExpression(left)&&!left.questionDotToken&&
           ts.isIdentifier(left.expression)&&left.expression.text==="module"&&left.name.text==="exports"&&inertDefault(right)){
          allowedSpecial.add(left.expression);allowedSpecial.add(left.name);defaultCallable=true;continue;
        }
        // One complete, closed replacement in explicit CJS file forms.
        // Reject mixed/late replacement, computed keys, accessors, spreads,
        // duplicate/prototype keys and any initializer with arbitrary effects.
        // The full-tree special-name audit still rejects wrapper escapes.
        if(ts.isPropertyAccessExpression(left)&&!left.questionDotToken&&
           ts.isIdentifier(left.expression)&&left.expression.text==="module"&&left.name.text==="exports"&&
           ts.isObjectLiteralExpression(right)&&exported.size===0&&right.properties.length>0&&right.properties.length<=64){
          const fields=new Map<string,ts.Node>();
          for(const prop of right.properties){
            if(ts.isShorthandPropertyAssignment(prop)&&!prop.objectAssignmentInitializer&&
               !["__proto__","prototype","constructor"].includes(prop.name.text)&&!fields.has(prop.name.text)){
              fields.set(prop.name.text,prop.name);continue;
            }
            if(!ts.isPropertyAssignment(prop)||!(ts.isIdentifier(prop.name)||ts.isStringLiteral(prop.name))||
               ["__proto__","prototype","constructor"].includes(prop.name.text)||fields.has(prop.name.text)){
              valid=false;break;
            }
            const v=prop.initializer;
            if(!closedExportValue(v)){
              valid=false;break;
            }
            fields.set(prop.name.text,v);
          }
          if(!valid)break;
          // The replacement must be the last executable top-level statement,
          // so a subsequent export write cannot stale the closed snapshot.
          if(lastExecutable!==statement){valid=false;break;}
          allowedSpecial.add(left.expression);allowedSpecial.add(left.name);
          for(const [name,value] of fields)exported.set(name,value);
          continue;
        }
        if(ts.isPropertyAccessExpression(left)&&!left.questionDotToken&&
           !["__proto__","prototype","constructor"].includes(left.name.text)&&!exported.has(left.name.text)&&
           closedExportValue(right)){
          const receiver=left.expression;
          if(ts.isPropertyAccessExpression(receiver)&&!receiver.questionDotToken&&
             ts.isIdentifier(receiver.expression)&&receiver.expression.text==="module"&&receiver.name.text==="exports"){
            allowedSpecial.add(receiver.expression);allowedSpecial.add(receiver.name);
            exported.set(left.name.text,right);continue;
          }
          // In explicit .cjs/.cts files, a never-rebound exports wrapper
          // refers to module.exports. The full-tree special-name check
          // below still rejects every other reference, alias or assignment.
          if(ts.isIdentifier(receiver)&&receiver.text==="exports"){
            allowedSpecial.add(receiver);
            exported.set(left.name.text,right);continue;
          }
        }
      }
      valid=false;break;
    }
    const check=(node:ts.Node)=>{
      if(ts.isIdentifier(node)&&["module","exports","require","eval"].includes(node.text)&&!allowedSpecial.has(node))valid=false;
      if(ts.isWithStatement(node))valid=false;
      ts.forEachChild(node,check);
    };
    if(valid&&(exported.size||defaultCallable)){
      check(source);
      if(valid){if(defaultCallable)closedDefaultCjs.add(source.fileName);else commonJsModules.set(source.fileName,exported);}
    }
  }
  const checker = ts.createProgram([...files.keys()],{ noLib:true,allowJs:true,target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext },host).getTypeChecker();
  // A call-only consumer may admit the structural edge to an inert default
  // callable. A namespace selection, assignment, escaping alias, shadowed
  // loader or export remains unresolved. Audit each affected source at most
  // once, with a bounded lexical population; do not spend graph effort on
  // the normal module-object lane.
  const callerAudits=new Map<ts.SourceFile,Map<string,ts.Identifier[]>|null>();
  const auditedCalls=(source:ts.SourceFile)=>{
    if(callerAudits.has(source))return callerAudits.get(source);
    let fuel=50000,valid=true;
    const ids=new Map<string,ts.Identifier[]>(),todo:ts.Node[]=[source];
    while(todo.length){
      if(--fuel<0){valid=false;break;}
      const n=todo.pop()!;
      if(ts.isIdentifier(n)){
        if(n.text==="require"){
          const call=n.parent;
          if(!ts.isCallExpression(call)||call.expression!==n||call.questionDotToken||call.arguments.length!==1||
             !ts.isStringLiteral(call.arguments[0])||checker.getSymbolAtLocation(n)?.declarations?.length){valid=false;break;}
        }
        let refs=ids.get(n.text);if(!refs){refs=[];ids.set(n.text,refs);}refs.push(n);
      }
      ts.forEachChild(n,child=>{todo.push(child);});
    }
    const result=valid?ids:null;callerAudits.set(source,result);return result;
  };
  const callOnlyDefault=(request:typeof commonJsRequests[number]):boolean=>{
    const load=request.node;if(!ts.isCallExpression(load)||load.questionDotToken||!ts.isIdentifier(load.expression)||
       checker.getSymbolAtLocation(load.expression)?.declarations?.length||load.arguments.length!==1||!ts.isStringLiteral(load.arguments[0]))return false;
    const source=load.getSourceFile(),audit=auditedCalls(source);
    if(!audit)return false;
    const parent=load.parent;
    const directCall=(node:ts.Node)=>ts.isCallExpression(node.parent)&&node.parent.expression===node&&!node.parent.questionDotToken&&
      !node.parent.arguments.some(ts.isSpreadElement);
    if(directCall(load))return true;
    if(!ts.isVariableDeclaration(parent)||parent.initializer!==load||!ts.isIdentifier(parent.name)||!ts.isVariableDeclarationList(parent.parent)||
       !(parent.parent.flags&ts.NodeFlags.Const)||parent.parent.declarations.length!==1||!ts.isVariableStatement(parent.parent.parent)||
       parent.parent.parent.modifiers?.length||parent.parent.parent.parent!==source)return false;
    const binding=checker.getSymbolAtLocation(parent.name),refs=audit.get(parent.name.text)??[];
    if(!binding||binding.declarations?.length!==1||refs.length>129)return false;
    return refs.every(ref=>ref===parent.name||checker.getSymbolAtLocation(ref)===binding&&ref.getStart()>parent.getEnd()&&directCall(ref));
  };
  for(const request of commonJsRequests)if(!request.target||!/\.(?:cts|cjs)$/.test(request.from)||
     !commonJsModules.has(request.target)&&!(closedDefaultCjs.has(request.target)&&callOnlyDefault(request)))
    issue(request.from,request.specifier,"unsupported-commonjs-module");
  const explicit = new Map<string,Map<string,ExportTarget>>();
  // A TS type-only explicit name may hide an apparent runtime star candidate
  // from a TypeScript consumer (e.g. TS2693). It grants no value authority.
  // An actual explicit runtime value still wins: separate type/value exports
  // can legally share a lexical name.
  const typeNames=new Map<string,Set<string>>();
  // Repeating the same star declaration adds no export candidate. Use
  // an insertion-ordered set to prevent quadratic list copying during graph
  // construction on repeated admitted specifiers.
  const stars = new Map<string,Set<string>>();
  const unresolvedStars = new Set<string>();
  const builtinStars = new Map<string,Map<"node:crypto"|"node:util",ts.ExportDeclaration>>();
  // Exact source APIs also admitted by the flow binder. This is not an
  // exhaustive Node export inventory: unknown members of a builtin star
  // remain unresolved, including potentially competing names.
  const builtinStarCryptoMembers=new Set(["pbkdf2","pbkdf2Sync","scrypt","scryptSync","hkdf","hkdfSync",
    "createHash","createHmac","hash","generateKeyPair","generateKeyPairSync","createCipheriv","createDecipheriv",
    "randomBytes","createSign","createVerify","sign","verify"]);
  const builtinStarMember=(provider:"node:crypto"|"node:util",name:string)=>
    provider==="node:crypto"?builtinStarCryptoMembers.has(name):name==="promisify";
  for (const source of sources) {
    const exports = new Map<string,ExportTarget>(); explicit.set(source.fileName,exports);
    const erased=new Set<string>();typeNames.set(source.fileName,erased);
    let statementOrder:Map<ts.Statement,number>|undefined;
    type OverloadGroup={first:ts.FunctionDeclaration;implementation:ts.FunctionDeclaration};
    const overloadGroups=new Map<ts.Symbol,OverloadGroup|null>();
    const ambientOverloadGroups=new Map<ts.Symbol,ts.FunctionDeclaration|null>();
    // A .d.ts/.d.mts/.d.cts overload set is a declaration, not a second
    // executable definition. Recognize only one exact lexical symbol whose
    // contiguous, equally modified top-level functions all lack bodies.
    // Record its occupied export name as unresolved: a declaration-only
    // signature is never runtime authority, even if consumed elsewhere.
    const auditedAmbientOverloads=(statement:ts.FunctionDeclaration,binding:ts.Symbol|undefined):ts.FunctionDeclaration|undefined=>{
      if(!source.isDeclarationFile||!binding||!statement.name||statement.body)return;
      const declarations=binding.declarations||[];
      if(declarations.length<2||declarations.length>64)return;
      if(ambientOverloadGroups.has(binding))return ambientOverloadGroups.get(binding)||undefined;
      ambientOverloadGroups.set(binding,null);
      const order=statementOrder??=new Map(source.statements.map((node,index)=>[node,index]));
      const name=statement.name.text,flags=ts.getCombinedModifierFlags(statement);
      const allowed=ts.ModifierFlags.Export|ts.ModifierFlags.Ambient|ts.ModifierFlags.Default;
      if(!(flags&ts.ModifierFlags.Export)||(flags&~allowed)!==0)return;
      if(!declarations.every((decl):decl is ts.FunctionDeclaration=>
        ts.isFunctionDeclaration(decl)&&decl.getSourceFile()===source&&decl.parent===source&&
        decl.name?.text===name&&!decl.body&&!decl.asteriskToken&&ts.getCombinedModifierFlags(decl)===flags&&order.has(decl)))return;
      const ordered=[...declarations].sort((a,b)=>order.get(a)!-order.get(b)!);
      const firstIndex=order.get(ordered[0])!;
      if(!ordered.every((decl,index)=>order.get(decl)===firstIndex+index))return;
      ambientOverloadGroups.set(binding,ordered[0]);return ordered[0];
    };
    const auditedOverloads=(statement:ts.FunctionDeclaration,binding:ts.Symbol|undefined):OverloadGroup|undefined=>{
      if(!binding||source.isDeclarationFile||!/\.(?:[cm]?ts|tsx)$/.test(source.fileName))return;
      const declarations=binding.declarations||[];
      if(declarations.length<2||declarations.length>64||!statement.name)return;
      if(overloadGroups.has(binding))return overloadGroups.get(binding)||undefined;
      overloadGroups.set(binding,null);
      const order=statementOrder??=new Map(source.statements.map((node,index)=>[node,index]));
      const name=statement.name.text;
      const flags=ts.getCombinedModifierFlags(statement);
      const expected=flags&ts.ModifierFlags.Default?ts.ModifierFlags.Export|ts.ModifierFlags.Default:ts.ModifierFlags.Export;
      // Type declarations are erased, but not executable substitutes for an
      // implementation. Only one ordinary, contiguous top-level overload set
      // can be collapsed. Non-function symbol merges, ambient/generator/async
      // functions, modifier mismatches and multiple bodies remain unsupported.
      if(!declarations.every((decl):decl is ts.FunctionDeclaration=>
        ts.isFunctionDeclaration(decl)&&decl.getSourceFile()===source&&decl.parent===source&&
        decl.name?.text===name&&ts.getCombinedModifierFlags(decl)===expected&&!decl.asteriskToken&&order.has(decl)))return;
      const ordered=[...declarations].sort((a,b)=>order.get(a)!-order.get(b)!);
      const firstIndex=order.get(ordered[0])!;
      if(!ordered.every((decl,index)=>order.get(decl)===firstIndex+index&&
         Boolean(decl.body)===(index===ordered.length-1)))return;
      const result={first:ordered[0],implementation:ordered[ordered.length-1]};
      overloadGroups.set(binding,result);return result;
    };
    const add = (name:string,target:ExportTarget) => {
      if (exports.has(name)) { blocked.add(source.fileName);issue(source.fileName,name,"duplicate-export"); }
      exports.set(name,target);
    };
    for(const [name,node] of commonJsModules.get(source.fileName)||[])add(name,{node});
    for (const statement of source.statements) {
      if(ts.isExportDeclaration(statement)&&statement.exportClause&&ts.isNamedExports(statement.exportClause)){
        for(const member of statement.exportClause.elements)if(statement.isTypeOnly||member.isTypeOnly)erased.add(member.name.text);
      }
      if (ts.isExportAssignment(statement) && !statement.isExportEquals) add("default",{node:statement.expression});
      else if (ts.isExportDeclaration(statement) && !typeOnly(statement)) {
        const target = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? resolve(source.fileName,statement.moduleSpecifier.text) : undefined;
        const provider = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? nodeProvider(statement.moduleSpecifier.text) : undefined;
        // A named export of unknown external origin still occupies that
        // export name. Likewise an unresolved star may contribute a
        // competing name. Do not lose these candidates before testing
        // collisions with a known provider.
        if (!statement.exportClause) {
          if(target){
            let links=stars.get(source.fileName);
            if(!links)stars.set(source.fileName,links=new Set());
            links.add(target);
          }else if(provider){
            let providers=builtinStars.get(source.fileName);
            if(!providers)builtinStars.set(source.fileName,providers=new Map());
            if(!providers.has(provider))providers.set(provider,statement);
          }else unresolvedStars.add(source.fileName);
        }
        else if (ts.isNamespaceExport(statement.exportClause)) {
          add(statement.exportClause.name.text,target?{module:target}:provider?
            {provider,providerNamespace:true,node:statement.exportClause}:{unresolved:true,node:statement.exportClause});
        }
        else for (const member of statement.exportClause.elements) if (!member.isTypeOnly) {
          if (target) add(member.name.text,{module:target,node:member});
          else if (provider) {
            const name=(member.propertyName||member.name).text;
            add(member.name.text,name==="default"?{provider,providerNamespace:true,node:member}:{provider,providerName:name,node:member});
          }
          else if (!statement.moduleSpecifier) {
            const binding=checker.getExportSpecifierLocalTargetSymbol(member);
            add(member.name.text,binding?{binding}:{unresolved:true,node:member});
          }
          else add(member.name.text,{unresolved:true,node:member});
        }
      } else if (ts.canHaveModifiers(statement) && ts.getModifiers(statement)?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)) {
        const isDefault = ts.getModifiers(statement)?.some(m=>m.kind===ts.SyntaxKind.DefaultKeyword);
        if (ts.isFunctionDeclaration(statement)) {
          const binding=statement.name?checker.getSymbolAtLocation(statement.name):undefined;
          const name=isDefault?"default":statement.name?.text||"<anonymous>";
          const ambient=auditedAmbientOverloads(statement,binding);
          if(ambient){
            if(statement===ambient)add(name,{node:statement,unresolved:true});
          }else{
            const overloads=auditedOverloads(statement,binding);
            if(overloads){
              if(statement===overloads.first)add(name,{node:overloads.implementation,binding,overloadImplementation:true});
            }else add(name,{node:statement,binding});
          }
        }
        if (ts.isVariableStatement(statement)) {
          // Binding patterns export their lexical names, not property keys.
          // Preserve every occupied name even if its initializer is opaque;
          // a known star may not bypass an explicit unsupported binding.
          const bindingNames=(name:ts.BindingName):void=>{
            if(ts.isIdentifier(name)){
              const binding=checker.getSymbolAtLocation(name);
              add(name.text,binding?{binding}:{unresolved:true,node:name});
            }else for(const part of name.elements)if(ts.isBindingElement(part))bindingNames(part.name);
          };
          for(const declaration of statement.declarationList.declarations)bindingNames(declaration.name);
        }
        // Runtime exports unsupported by flow still occupy the corresponding
        // runtime name. Conservatively keep ambient/const-enum declarations
        // unresolved rather than route around a possibly competing value.
        if(ts.isClassDeclaration(statement)||ts.isEnumDeclaration(statement)||ts.isModuleDeclaration(statement)||
           ts.isImportEqualsDeclaration(statement)){
          const name=isDefault?"default":statement.name?.text;
          if(name)add(name,{unresolved:true,node:statement});
        }
        if(ts.isTypeAliasDeclaration(statement)||ts.isInterfaceDeclaration(statement))
          erased.add(isDefault?"default":statement.name.text);
      }
    }
  }
  // A star DAG can have exponentially many paths even with a small
  // admitted file count. Deduplicate successful acyclic sub-lookups within
  // this request and bound every expansion attempt (including cache hits).
  // A cached dependency set must not intersect the new path's ancestors;
  // unresolved/cycle/limited results are never cached as closed authority.
  type ExportLookup = {target?:ExportTarget;dependencies:Set<string>;height:number};
  type LookupBudget = {work:number;limited:boolean;memo:Map<string,ExportLookup>};
  const EXPORT_EXPANSION_LIMIT=512;
  const findExport = (file:string,name:string,seen:Set<string>,budget:LookupBudget): ExportLookup => {
    const key=file+"\0"+name;
    const dependencies=new Set([key]);
    let height=1;
    const unresolved=():ExportLookup=>({target:{unresolved:true},dependencies,height});
    if(budget.limited||++budget.work>EXPORT_EXPANSION_LIMIT||seen.size>=16||name.length>256){
      budget.limited=true;return unresolved();
    }
    if(blocked.has(file)||seen.has(key))return unresolved();
    const cached=budget.memo.get(key);
    if(cached&&seen.size+cached.height<=16&&![...seen].some(parent=>cached.dependencies.has(parent)))return cached;
    const next=new Set(seen).add(key);
    const take=(lookup:ExportLookup)=>{
      for(const dependency of lookup.dependencies)dependencies.add(dependency);
      height=Math.max(height,lookup.height+1);
      return lookup.target;
    };
    const complete=(target?:ExportTarget):ExportLookup=>{
      const result={target,dependencies,height};
      if(!target?.unresolved&&!budget.limited&&budget.memo.size<EXPORT_EXPANSION_LIMIT)budget.memo.set(key,result);
      return result;
    };
    const own=explicit.get(file)?.get(name);
    if(own?.module&&own.node&&ts.isExportSpecifier(own.node)){
      const target=take(findExport(own.module,(own.node.propertyName||own.node.name).text,next,budget));
      return complete(target||{unresolved:true,node:own.node});
    }
    if(own)return complete(own);
    if(typeNames.get(file)?.has(name))return unresolved();
    if(name==="default")return complete();
    const matches:ExportTarget[]=[];
    let unknown=unresolvedStars.has(file);
    for(const [provider,node] of builtinStars.get(file)||[]){
      if(++budget.work>EXPORT_EXPANSION_LIMIT){budget.limited=true;return unresolved();}
      if(builtinStarMember(provider,name))matches.push({provider,providerName:name,node});
      else unknown=true;
    }
    for(const target of stars.get(file)||[]){
      if(budget.limited)return unresolved();
      // Count an unsupported CJS star edge as an expansion as well.
      if(/\.(?:cjs|cts)$/.test(target)&&!commonJsModules.has(target)){
        if(++budget.work>EXPORT_EXPANSION_LIMIT){budget.limited=true;return unresolved();}
        unknown=true;continue;
      }
      const candidate=take(findExport(target,name,next,budget));
      if(candidate?.unresolved)unknown=true;
      else if(candidate)matches.push(candidate);
    }
    if(budget.limited)return unresolved();
    const unique=[...new Set(matches.map(target=>target.provider?JSON.stringify([target.provider,Boolean(target.providerNamespace),target.providerName]):target.binding||target.node||target.module))];
    if(unique.length>1||unknown&&unique.length>0){
      issue(file,name,"ambiguous-star-export");return unresolved();
    }
    if(unknown)return unresolved();
    return complete(matches[0]);
  };
  const exported=(file:string,name:string)=>{
    const budget:LookupBudget={work:0,limited:false,memo:new Map()};
    const target=findExport(file,name,new Set(),budget).target;
    if(budget.limited){issue(file,name,"module-export-expansion-limit");return;}
    if((!target||target.unresolved)&&!blocked.has(file))issue(file,name,"missing-or-unsupported-export");
    return target?.unresolved?undefined:target;
  };
  return {sources,checker,issues,hash,resolve:(from,specifier)=>{
    const target=resolve(from,specifier);return target&&!blocked.has(target)&&!blocked.has(from)?target:undefined;
  },exported,experimentalAwaitedLiteralImport:options.experimentalAwaitedLiteralImport===true,awaitedImport:node=>{
    const target=awaitedImports.get(node);
    return target&&!blocked.has(target)&&!blocked.has(node.getSourceFile().fileName)?target:undefined;
  },commonJs:file=>commonJsModules.has(file)&&!blocked.has(file)};
}
