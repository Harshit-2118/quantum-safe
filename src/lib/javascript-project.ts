// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import { createHash } from "node:crypto";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "./source-context";
import { analyzeJavaScript, type BoundJavaScriptSourceSite, type BoundJavaScriptCallerSite, type JavaScriptFlowSummary } from "./javascript-flow";
import { buildJavaScriptGraph, type ModuleIssue, type JavaScriptGraphOptions } from "./javascript-project-graph";
import type { Finding } from "./crypto-rules";
import { applyFieldPurpose } from "./field-purpose";

export type JavaScriptInput = {path:string;source:string;findings:Finding[]};
export type JavaScriptProjectResult = {files:{path:string;status:string;findings:Finding[];flowSummary?:JavaScriptFlowSummary;boundSourceSites?:BoundJavaScriptSourceSite[];boundCallerSites?:BoundJavaScriptCallerSite[]}[];issues:ModuleIssue[];hash:string;scaleIsolationUnsafe?:boolean};
export function annotateJavaScriptProject(input:JavaScriptInput[], sizeLimitReached=false, options:JavaScriptGraphOptions={}, inspectScaleIsolation=false):JavaScriptProjectResult {
  const sorted=[...input].sort((a,b)=>a.path.localeCompare(b.path,"en"));
  const inputIdentity=sorted.map(file=>[file.path,file.source.replace(/\r\n/g,"\n")]);
  const hash=createHash("sha256").update(JSON.stringify(options.reviewedPackageMetadata!==undefined?
    ["reviewed-package-authority-v1",options.reviewedPackageMetadata,options.rootTsconfig??null,!!options.experimentalAwaitedLiteralImport,inputIdentity]:options.rootTsconfig!==undefined?
    ["explicit-root-tsconfig-v1",options.rootTsconfig,!!options.experimentalAwaitedLiteralImport,inputIdentity]:options.experimentalAwaitedLiteralImport===true?
    ["experimental-awaited-literal-import-v1",inputIdentity]:inputIdentity)).digest("hex");
  const issues:ModuleIssue[]=[];
  const names=new Set<string>();
  for(const file of sorted) {
    const name=file.path.toLowerCase();
    if(names.has(name)||file.path.length>1024||/^(?:[A-Za-z]:|\/)|\\/.test(file.path)||file.path.split("/").some(part=>part===".."||part==="."))
      issues.push({path:file.path,module:"",reason:"invalid-or-ambiguous-input-path"});
    names.add(name);
  }
  const limited=sizeLimitReached||sorted.length>64||sorted.reduce((sum,file)=>sum+Buffer.byteLength(file.source),0)>4*1024*1024;
  if(limited) issues.push({path:"<project>",module:"",reason:"project-size-limit"});
  const fallback=() => ({files:sorted.map(file=>{
    const local=annotateSource(file.source,file.path,file.findings);
    return {path:file.path,...local,status:limited?"project-limit":"project-error",
      flowSummary:{resolvedCalls:0,unresolvedCalls:0,interproceduralCalls:0,skippedCalls:{},limitReached:false,...local.flowSummary,
        project:{hash,modules:sorted.length,issues,incomplete:true,countersScope:"per-file fallback; project linking omitted"}}};
  }),issues,hash});
  if(limited||issues.length) return fallback();
  // Reuse validated trees only within this invocation. Binding mutates TypeScript nodes.
  const sources: ts.SourceFile[] = [];
  const annotated=sorted.map(file=>({path:file.path,...annotateSource(
    file.source,file.path,file.findings,true,source=>sources.push(source)
  )}));
  for(const file of annotated) if(file.status!=="parsed") issues.push({path:file.path,module:"",reason:file.status});
  if(!sources.length) return {files:annotated,issues,hash};
  try {
    const graph=buildJavaScriptGraph(sources,hash,options,sorted.map(file=>file.path));
    const flow=analyzeJavaScript(sources[0],annotated.flatMap(file=>file.findings),SOURCE_CONTEXT_VERSION,graph,inspectScaleIsolation);
    issues.push(...graph.issues);
    const project={hash,modules:sources.length,issues,incomplete:issues.length>0||flow.summary.limitReached,
      countersScope:"flow counters are per file; project.aggregate is the project total",aggregate:flow.summary};
    const summary:JavaScriptFlowSummary={resolvedCalls:0,unresolvedCalls:0,interproceduralCalls:0,skippedCalls:{},limitReached:flow.summary.limitReached,project};
    const anchors=new Map(flow.boundSourceSites.map(site=>[site.ordinal,site]));
    const callers=new Map(flow.boundCallerSites.map(site=>[site.ordinal,site]));
    return {files:annotated.map(file=>{
      const findings:Finding[]=[],boundSourceSites:BoundJavaScriptSourceSite[]=[],boundCallerSites:BoundJavaScriptCallerSite[]=[];
      flow.findings.forEach((finding,index)=>{
        if(finding.file!==file.path)return;
        findings.push(applyFieldPurpose(finding));
        const anchor=anchors.get(index+1);
        if(anchor)boundSourceSites.push({...anchor,ordinal:findings.length});
        const caller=callers.get(index+1);if(caller)boundCallerSites.push({...caller,ordinal:findings.length});
      });
      return {...file,findings,boundSourceSites,boundCallerSites,flowSummary:{...summary,...("fileSummaries" in flow?flow.fileSummaries?.get(file.path):undefined),project}};
    }),issues,hash,...(inspectScaleIsolation?{scaleIsolationUnsafe:!("scaleIsolationUnsafe" in flow)||flow.scaleIsolationUnsafe!==false}: {})};
  } catch {
    issues.push({path:"<project>",module:"",reason:"project-analysis-error"});
    return {files:annotated.map(file=>({...file,status:"project-error"})),issues,hash};
  }
}
