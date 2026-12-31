// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
/**
 * Opt-in bounded graph scheduling. This index is a conservative dependency
 * candidate extractor only; the existing per-unit semantic binder establishes
 * all facts and its original limits remain unchanged.
 */
import { invalidSyntax } from "./javascript-syntax.mjs";
import ts from "typescript";
import { createHash } from "node:crypto";
import { annotateJavaScriptProject, type JavaScriptInput, type JavaScriptProjectResult } from "./javascript-project";
import { annotateSource } from "./source-context";
import { JavaScriptProjectResolver } from "./javascript-project-resolver";
import { canonicalTlsPath, TLS_PROJECT_GRAPH_LIMITS } from "./tls-project-graph";
import { planScaleUnits, safeScalePath, SCALE_LIMITS, compareScalePaths } from "./project-scale-plan.mjs";

const MIB=1024*1024;
const extensions=[".ts",".tsx",".js",".jsx",".mts",".mjs",".cts",".cjs"];
const runtimeExtension=/\.(?:[cm]?[tj]s|[tj]sx)$/i;
const declaration=/\.d\.[cm]?ts$/i;
const supportedPath=(p:string)=>safeScalePath(p)&&canonicalTlsPath(p)===p&&runtimeExtension.test(p);
const sourceFile=(p:string)=>runtimeExtension.test(p)&&!declaration.test(p);
const MAX_AST_FILE=50_000,MAX_AST_TOTAL=750_000;
const MAX_UNIT_FILES=64,MAX_UNIT_BYTES=4*MIB;
type Scope={
  graphAdmitted:number;graphAnalyzed:number;graphPartial:number;fileOnly:number;unavailable:number;units:number;
  workFiles:number;workBytes:number;reasonCounts:Record<string,number>;incomplete:boolean;legacyExact:boolean;
  // Internal-only ownership arrays; do not send any of these in public reports.
  graphAdmittedPaths:string[];graphPaths:string[];graphPartialPaths:string[];fallbackPaths:string[];unavailablePaths:string[];
};
export type JavaScriptScaleResult=JavaScriptProjectResult&{scope:Scope};
type Node={path:string;bytes:number;dependencies:string[];unresolved:string[];risk:boolean};

/** Construct only the bounded potential names for one syntax-confirmed local
 * request. The existing resolver confirms exact semantics against this
 * candidate set, so global ambiguity cannot disappear after partitioning.
 * No index lookup performs external filesystem or package resolution. */
function candidates(from:string,specifier:string,all:Set<string>):string[]|undefined {
  if(!/^\.{1,2}(?:\/|$)/.test(specifier)||specifier.length>TLS_PROJECT_GRAPH_LIMITS.pathLength||
     /[\\:%?#\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(specifier))return;
  const stack=from.split("/").slice(0,-1);
  const parts=specifier.split("/");
  if(parts.length>TLS_PROJECT_GRAPH_LIMITS.pathSegments)return;
  for(const part of parts){
    if(!part||part===".")continue;
    if(part===".."){if(!stack.length)return;stack.pop();}
    else{if(part.length>255||stack.length>=TLS_PROJECT_GRAPH_LIMITS.pathSegments)return;stack.push(part);}
  }
  const base=stack.join("/");
  if(base.length>TLS_PROJECT_GRAPH_LIMITS.pathLength)return;
  const directory=/(?:^|\/)(?:\.{1,2})$|\/$/.test(specifier);
  const suffix=!directory&&/[^/]\.[^./]+$/.test(base);
  if(suffix&&!sourceFile(base))return;
  let names:string[];
  if(suffix){
    const emitted=/\.(js|mjs|cjs)$/.exec(base);
    const stem=emitted?base.slice(0,-emitted[0].length):"";
    const counterparts=emitted?.[1]==="js"?[".ts",".tsx"]:emitted?.[1]==="mjs"?[".mts"]:emitted?.[1]==="cjs"?[".cts"]:[];
    names=[base,...counterparts.map(x=>stem+x)];
  }else{
    const indexed=(base?base+"/":"")+"index";
    names=extensions.flatMap(ext=>directory?[indexed+ext]:[base+ext,indexed+ext]);
  }
  return [...new Set(names.filter(n=>all.has(n)))];
}
function typeOnly(node:ts.ImportDeclaration|ts.ExportDeclaration){
  return ts.isImportDeclaration(node)
    ?Boolean(node.importClause?.isTypeOnly||(node.importClause&&!node.importClause.name&&node.importClause.namedBindings&&
      ts.isNamedImports(node.importClause.namedBindings)&&node.importClause.namedBindings.elements.length>0&&node.importClause.namedBindings.elements.every(x=>x.isTypeOnly)))
    :Boolean(node.isTypeOnly||(node.exportClause&&ts.isNamedExports(node.exportClause)&&node.exportClause.elements.length>0&&node.exportClause.elements.every(x=>x.isTypeOnly)));
}
const nativeModule=(s:string)=>["crypto","node:crypto","util","node:util"].includes(s);
const riskName=new Set(["eval","globalThis","window","self","crypto","Array","Object","Reflect","Symbol","Buffer","Uint8Array","require"]);
/** Every admitted file must be parsed and indexed before partition authority.
 * Parse or AST index budget failure means the unseen edge set is unknown. */
function indexInput(input:JavaScriptInput[]):{nodes:Node[];failure?:string} {
  const all=new Set(input.map(x=>x.path));
  const folded=new Set(input.map(x=>x.path.normalize("NFC").toLowerCase()));
  if(folded.size!==input.length||all.size!==input.length)return {nodes:[],failure:"ambiguous-path"};
  if(input.some(x=>!supportedPath(x.path)))return {nodes:[],failure:"unsafe-path"};
  let total=0,edges=0,resolutions=0;
  const nodes:Node[]=[];
  for(const file of input){
    const bytes=Buffer.byteLength(file.source);
    if(bytes>MIB)return {nodes:[],failure:"file-byte-limit"};
    let source:ts.SourceFile;
    try{source=ts.createSourceFile(file.path,file.source,ts.ScriptTarget.Latest,true);}
    catch{return {nodes:[],failure:"parse-error"};}
    if(invalidSyntax(ts,source))
      return {nodes:[],failure:"parse-error"};
    const deps=new Set<string>(),missing=new Set<string>(),requests=new Set<string>();
    let risk=false,local=0,resolutionLimited=false;
    const resolve=(request:string)=>{
      if(requests.has(request)||resolutionLimited)return;
      if(requests.size>=2048||++resolutions>SCALE_LIMITS.edges){resolutionLimited=true;return;}
      requests.add(request);
      if(nativeModule(request)){risk=true;return;}
      if(!request.startsWith(".")){
        // Only explicit root tsconfig or reviewed package metadata can grant
        // path aliases; this lane accepts neither. Bare external modules
        // remain external, not guessed local providers.
        if(/^(?:@\/|~\/|#|\/)/.test(request)||request.includes("\\"))missing.add("unsupported-path-alias");
        return;
      }
      const possible=candidates(file.path,request,all);
      if(!possible){missing.add("unsupported-specifier");return;}
      // Retain all ambiguous candidates in the *same* weak component, so a
      // later worker cannot accidentally resolve a competing spelling by cut.
      for(const p of possible)deps.add(p);
      const resolver=new JavaScriptProjectResolver([...new Set([file.path,...possible])]);
      const answer=resolver.resolve(file.path,request);
      if(answer.status!=="resolved")missing.add(answer.status==="ambiguous"?"ambiguous-local-module":"missing-or-unsupported-module");
      if(answer.status==="resolved")deps.add(answer.path);
    };
    const pending:ts.Node[]=[source];
    while(pending.length){
      const node=pending.pop()!;
      if(++local>MAX_AST_FILE||++total>MAX_AST_TOTAL)return {nodes:[],failure:"index-node-budget"};
      if(ts.isIdentifier(node)&&riskName.has(node.text))risk=true;
      if(ts.isWithStatement(node)){risk=true;missing.add("dynamic-scope");}
      // TS ambient/global module augmentation may affect the checker across
      // otherwise disconnected units; it is not a runtime provider edge.
      if(ts.isModuleDeclaration(node)&&((node.flags&ts.NodeFlags.GlobalAugmentation)!==0||ts.isStringLiteral(node.name))){
        risk=true;missing.add("ambient-shared-scope");
      }
      if(ts.isImportDeclaration(node)||ts.isExportDeclaration(node)){
        if(!typeOnly(node)&&node.moduleSpecifier&&ts.isStringLiteral(node.moduleSpecifier)){
          if(ts.isImportDeclaration(node)&&node.importClause?.namedBindings&&ts.isNamespaceImport(node.importClause.namedBindings))risk=true;
          if(ts.isExportDeclaration(node)&&node.exportClause&&ts.isNamespaceExport(node.exportClause))risk=true;
          resolve(node.moduleSpecifier.text);
        }
      }
      if(ts.isImportEqualsDeclaration(node)&&!node.isTypeOnly&&ts.isExternalModuleReference(node.moduleReference)){
        const expr=node.moduleReference.expression;
        if(expr&&ts.isStringLiteral(expr)){risk=true;resolve(expr.text);}
        else missing.add("unsupported-import-equals");
      }
      if(ts.isCallExpression(node)){
        if(ts.isIdentifier(node.expression)&&node.expression.text==="require"){
          risk=true;
          if(node.arguments.length===1&&ts.isStringLiteral(node.arguments[0]))resolve(node.arguments[0].text);
          else missing.add("unsupported-dynamic-require");
        }
        if(node.expression.kind===ts.SyntaxKind.ImportKeyword){
          risk=true;
          if(!(ts.isAwaitExpression(node.parent)&&node.parent.expression===node&&!node.questionDotToken&&node.arguments.length===1&&
             ts.isStringLiteral(node.arguments[0])&&node.arguments[0].text==="node:crypto"))missing.add("unsupported-dynamic-import");
        }
      }
      // Covers global prototype/builtin uncertainty even when a component
      // could not be submitted to the worker. The old worker is authoritative
      // on the exact unsafe flag for successfully analyzed units.
      if((ts.isPropertyAccessExpression(node)&&["prototype","__proto__","constructor"].includes(node.name.text))||
         (ts.isElementAccessExpression(node)&&node.argumentExpression&&ts.isStringLiteralLike(node.argumentExpression)&&
          ["prototype","__proto__","constructor","iterator"].includes(node.argumentExpression.text)))risk=true;
      let pendingLimited=false;
      ts.forEachChild(node,child=>{if(pending.length>=MAX_AST_FILE){pendingLimited=true;return true;}pending.push(child);});
      if(pendingLimited)return {nodes:[],failure:"index-node-budget"};
      if(resolutionLimited)return {nodes:[],failure:"index-resolution-budget"};
    }
    edges+=deps.size;
    if(edges>SCALE_LIMITS.edges)return {nodes:[],failure:"edge-budget"};
    // Declaration-only source can never confer runtime authority. A runtime
    // request to a .d.ts has no candidate and remains unresolved.
    if(declaration.test(file.path))missing.add("declaration-only");
    nodes.push({path:file.path,bytes,dependencies:[...deps].sort(compareScalePaths),unresolved:[...missing].sort(compareScalePaths),risk});
  }
  return {nodes};
}
function makeScope(admitted:string[],graph:string[],fallback:string[],unavailable:string[],units:number,workFiles:number,workBytes:number,reasonCounts:Record<string,number>,incomplete:boolean,legacyExact=false,partial:string[]=[]):Scope {
  const sorted=(p:string[])=>[...p].sort(compareScalePaths);
  return {graphAdmitted:admitted.length,graphAnalyzed:graph.length,graphPartial:partial.length,fileOnly:fallback.length,unavailable:unavailable.length,
    units,workFiles,workBytes,reasonCounts:Object.fromEntries(Object.entries(reasonCounts).sort(([a],[b])=>compareScalePaths(a,b))),incomplete,legacyExact,
    graphAdmittedPaths:sorted(admitted),graphPaths:sorted(graph),graphPartialPaths:sorted(partial),fallbackPaths:sorted(fallback),unavailablePaths:sorted(unavailable)};
}
const inc=(r:Record<string,number>,k:string,n=1)=>{r[k]=(r[k]||0)+n;};
const complete=(f:JavaScriptProjectResult["files"][number],count:number)=>f.status==="parsed"&&f.flowSummary?.project?.modules===count&&
  f.flowSummary.project.incomplete===false&&f.flowSummary.limitReached===false;
// Pending aggregate result bounds (not a new semantic worker limit).
// Estimate serialized size without allocating a giant JSON string. Object
// references are charged each time they would appear in the report.
const MAX_PENDING_FINDINGS=4096,MAX_PENDING_BYTES=16*MIB,MAX_PENDING_VISITS=250_000,MAX_PENDING_TRACES=8192;
function escapedBytes(s:string):number{
  let bytes=Buffer.byteLength(s)+2;
  for(let i=0;i<s.length;i++){
    const c=s.charCodeAt(i);
    if(c===34||c===92)bytes++;
    else if(c<32)bytes+=[8,9,10,12,13].includes(c)?1:5;
    else if(c>=0xd800&&c<=0xdbff){
      const next=s.charCodeAt(i+1);
      if(next>=0xdc00&&next<=0xdfff)i++;else bytes+=3;
    }else if(c>=0xdc00&&c<=0xdfff)bytes+=3;
  }
  return bytes;
}
class PendingBudget{
  bytes=0;findings=0;visits=0;traces=0;
  reserve(value:unknown,findings:number):boolean{
    let b=this.bytes,n=this.visits,t=this.traces;
    if(!Number.isSafeInteger(findings)||findings<0||this.findings+findings>MAX_PENDING_FINDINGS)return false;
    const visit=(v:unknown,depth:number,key=""):boolean=>{
      if(++n>MAX_PENDING_VISITS||depth>32)return false;
      if(v===null||v===undefined)b+=4;
      else if(typeof v==="string")b+=escapedBytes(v);
      else if(typeof v==="number")b+=32;
      else if(typeof v==="boolean")b+=5;
      else if(typeof v==="object"){
        b+=2;
        if(Array.isArray(v)){
          if(key==="evidence"||key==="boundSourceSites"||key==="boundCallerSites"||key==="callers"){
            t+=v.length;if(t>MAX_PENDING_TRACES)return false;
          }
          for(const item of v){b++;if(!visit(item,depth+1,key))return false;}
        }else{
          for(const [name,item] of Object.entries(v)){
            b+=escapedBytes(name)+2;
            if(!visit(item,depth+1,name))return false;
          }
        }
      }else return false;
      return b<=MAX_PENDING_BYTES;
    };
    if(!visit(value,0))return false;
    this.bytes=b;this.visits=n;this.traces=t;this.findings+=findings;return true;
  }
}
function lexicalBudgetFallback(input:JavaScriptInput[],hash:string,admitted:string[],units:number,workFiles:number,workBytes:number,prior:Record<string,number>):JavaScriptScaleResult {
  // Keep one owner row per input, never retain a partial graph or claim a
  // parser result. Only original lexical rows are retained within the cap.
  const sorted=[...input].sort((a,b)=>compareScalePaths(a.path,b.path));
  const files=sorted.map(f=>({path:f.path,status:"project-limit",findings:[] as JavaScriptInput["findings"]}));
  const budget=new PendingBudget();
  if(!budget.reserve(files,0))throw new Error("Scalable JS owner rows exceed result budget");
  let stopped=false;
  for(let i=0;i<sorted.length&&!stopped;i++){
    for(const f of sorted[i].findings){
      if(!budget.reserve([f],1)){stopped=true;break;}
      files[i].findings.push(f);
    }
  }
  const reasons={...prior,"result-budget":sorted.length};
  return {files,issues:[{path:"<project>",module:"",reason:"result-budget"}],hash,
    scope:makeScope(admitted,[],[],sorted.map(f=>f.path),units,workFiles,workBytes,reasons,true)};
}

export function annotateScalableJavaScriptProject(input:JavaScriptInput[],admissionIncomplete=false):JavaScriptScaleResult{
  // Integrator bounds retained source membership before calling this helper.
  // Keep the same old small-project path and its exact report shape.
  if(input.length>SCALE_LIMITS.files)throw new Error("Scalable JS admission limit exceeded");
  const bytes=input.reduce((sum,file)=>sum+Buffer.byteLength(file.source),0);
  if(bytes>SCALE_LIMITS.inventoryBytes)throw new Error("Scalable JS byte admission limit exceeded");
  if(!admissionIncomplete&&input.length<=MAX_UNIT_FILES&&bytes<=MAX_UNIT_BYTES&&input.every(f=>Buffer.byteLength(f.source)<=MIB)){
    if(!input.length)return {...annotateJavaScriptProject(input),scope:makeScope([],[],[],[],0,0,0,{},false,true)};
    const result=annotateJavaScriptProject(input);
    const parsed=result.files.filter(f=>f.status==="parsed");
    const attempted=parsed.filter(f=>(f.flowSummary?.project?.modules??0)>0).map(f=>f.path);
    const budget=new PendingBudget();
    if(!budget.reserve(result.files,result.files.reduce((sum,f)=>sum+f.findings.length,0)))
      return lexicalBudgetFallback(input,result.hash,attempted,attempted.length?1:0,input.length,bytes,{});
    const graph=parsed.filter(f=>complete(f,input.length));
    const graphPaths=graph.map(f=>f.path),owned=new Set(graphPaths),attemptedSet=new Set(attempted);
    // The exact legacy worker can report valid graph-linked facts alongside
    // unresolved dependencies. Separate graph-partial from real file-only
    // fallback; neither is counted as a completely graph-analyzed file.
    const partial=attempted.filter(p=>!owned.has(p));
    const fallback=parsed.filter(f=>!attemptedSet.has(f.path)).map(f=>f.path),unavailable=result.files.filter(f=>f.status!=="parsed").map(f=>f.path);
    const reasons:Record<string,number>={};
    if(fallback.length||partial.length)inc(reasons,"legacy-incomplete",fallback.length+partial.length);
    if(unavailable.length)inc(reasons,"parser-unavailable-or-limited",unavailable.length);
    return {...result,scope:makeScope(attempted,graphPaths,fallback,unavailable,attempted.length?1:0,input.length,bytes,reasons,graph.length!==input.length,true,partial)};
  }
  const ordered=[...input].sort((a,b)=>compareScalePaths(a.path,b.path));
  // This identity describes admitted text only; each actual semantic result
  // retains the *unit* graph hash produced by the old worker.
  const hash=createHash("sha256").update(JSON.stringify(ordered.map(f=>[f.path,f.source.replace(/\r\n/g,"\n")]))).digest("hex");
  const byPath=new Map(ordered.map(f=>[f.path,f]));
  const reasons:Record<string,number>={},admitted:string[]=[],graph:string[]=[],fallback:string[]=[],unavailable:string[]=[];
  const retained=new Map<string,JavaScriptProjectResult["files"][number]>();
  const omitted=new Map<string,string>();
  let workFiles=0,workBytes=0,units=0;
  let budget=new PendingBudget();
  const rejectAll=(reason:string)=>{for(const f of ordered)omitted.set(f.path,reason);retained.clear();graph.length=0;budget=new PendingBudget();};
  if(admissionIncomplete)rejectAll("admission-incomplete");
  else {
    const indexed=indexInput(ordered);
    if(indexed.failure)rejectAll(indexed.failure);
    else{
      // Overlapping diagnostics: one count per affected file and closed
      // dependency reason, separate from the disjoint terminal ownership.
      for(const node of indexed.nodes)for(const reason of node.unresolved)inc(reasons,reason);
      const plan=planScaleUnits(indexed.nodes,{maxFiles:MAX_UNIT_FILES,maxBytes:MAX_UNIT_BYTES,maxFileBytes:MIB});
      for(const f of plan.fallback)omitted.set(f.path,f.reason);
      const nodes=new Map(indexed.nodes.map(n=>[n.path,n]));
      // Any unanalysed source that could participate in worker-global
      // authority guards disallows partition evidence for the whole root.
      let isolationUnsafe=plan.fallback.some(f=>nodes.get(f.path)?.risk!==false);
      for(const unit of plan.units){
        if(isolationUnsafe)break;
        const members=unit.paths.map(p=>byPath.get(p)!);
        units++;admitted.push(...unit.paths);workFiles+=members.length;workBytes+=unit.bytes;
        try{
          const result=annotateJavaScriptProject(members,false,{},true);
          const found=new Set(result.files.map(f=>f.path));
          if(found.size!==members.length||result.files.length!==members.length||members.some(f=>!found.has(f.path))){
            isolationUnsafe=true;break;
          }
          if(result.scaleIsolationUnsafe!==false){
            // A failed/incomplete worker cannot prove its globally shared
            // risk guards. No already-pending component fact is published.
            isolationUnsafe=true;break;
          }
          if(result.issues.length||result.files.some(f=>!complete(f,members.length))){
            // Incomplete resolution can hide aliases from the global
            // guard checker itself. Abandon all pending facts if any
            // unproven unit could touch shared native authority.
            if(unit.paths.some(p=>nodes.get(p)?.risk!==false)){isolationUnsafe=true;break;}
            for(const p of unit.paths)omitted.set(p,"unit-incomplete");
            continue;
          }
          const normalizedFiles=result.files.map(f=>({
            // The project hash/modules/aggregate are for this unit only.
            ...f,flowSummary:f.flowSummary?.project?{
              ...f.flowSummary,project:{...f.flowSummary.project,countersScope:"per-file counters; project aggregate and hash describe only this dependency-closed work unit"}
            }:f.flowSummary
          }));
          if(!budget.reserve(normalizedFiles,normalizedFiles.reduce((sum,f)=>sum+f.findings.length,0)))
            return lexicalBudgetFallback(ordered,hash,admitted,units,workFiles,workBytes,reasons);
          for(const f of normalizedFiles)retained.set(f.path,f);
        }catch{isolationUnsafe=true;break;}
      }
      if(isolationUnsafe)rejectAll("cross-unit-authority-uncertain");
      else for(const f of ordered)if(!retained.has(f.path)&&!omitted.has(f.path))omitted.set(f.path,"unplanned-file");
    }
  }
  const issues:JavaScriptProjectResult["issues"]=[];
  // File-only fallback is a distinct pass, charged at most once per input
  // file. No partial project fact or cross-unit state survives failure.
  const files:JavaScriptProjectResult["files"]=[];
  for(const file of ordered){
    const found=retained.get(file.path);
    if(found){graph.push(file.path);files.push(found);continue;}
    const reason=omitted.get(file.path)||"unit-incomplete";
    inc(reasons,reason);
    const issue={path:file.path,module:"",reason};
    if(issues.length<256)issues.push(issue);
    workFiles++;workBytes+=Buffer.byteLength(file.source);
    // No authority from duplicate or invalid physical identity.
    if(reason==="ambiguous-path"||reason==="unsafe-path"){
      unavailable.push(file.path);
      const invalid={path:file.path,status:"project-error",findings:file.findings};
      if(!budget.reserve(invalid,invalid.findings.length))
        return lexicalBudgetFallback(ordered,hash,admitted,units,workFiles,workBytes,reasons);
      files.push(invalid);continue;
    }
    const local=annotateSource(file.source,file.path,file.findings);
    if(local.status==="parsed")fallback.push(file.path);else unavailable.push(file.path);
    if(local.status!=="parsed")inc(reasons,"parser-unavailable-or-limited");
    const localFile={path:file.path,...local,status:local.status==="parsed"?"project-limit":local.status,
      flowSummary:{resolvedCalls:0,unresolvedCalls:0,interproceduralCalls:0,skippedCalls:{},limitReached:false,...local.flowSummary,
        project:{hash,modules:0,issues:[issue],incomplete:true,countersScope:"file-only fallback; no project graph authority"}}};
    if(!budget.reserve(localFile,localFile.findings.length))
      return lexicalBudgetFallback(ordered,hash,admitted,units,workFiles,workBytes,reasons);
    files.push(localFile);
  }
  if(issues.length===256)issues.push({path:"<project>",module:"",reason:"module-issue-limit"});
  return {files,issues,hash,scope:makeScope(admitted,graph,fallback,unavailable,units,workFiles,workBytes,reasons,graph.length!==input.length||admissionIncomplete)};
}
