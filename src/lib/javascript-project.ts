// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from "typescript";
import { createHash } from "node:crypto";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "./source-context";
import { analyzeJavaScript, type JavaScriptFlowSummary } from "./javascript-flow";
import { buildJavaScriptGraph, type ModuleIssue } from "./javascript-project-graph";
import type { Finding } from "./crypto-rules";

export type JavaScriptInput = {path:string;source:string;findings:Finding[]};
export type JavaScriptProjectResult = {files:{path:string;status:string;findings:Finding[];flowSummary?:JavaScriptFlowSummary}[];issues:ModuleIssue[];hash:string};
export function annotateJavaScriptProject(input:JavaScriptInput[], sizeLimitReached=false):JavaScriptProjectResult {
  const sorted=[...input].sort((a,b)=>a.path.localeCompare(b.path,"en"));
  const hash=createHash("sha256").update(JSON.stringify(sorted.map(file=>[file.path,file.source.replace(/\r\n/g,"\n")]))).digest("hex");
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
  const annotated=sorted.map(file=>({path:file.path,...annotateSource(file.source,file.path,file.findings,true)}));
  const sources=sorted.filter((file,index)=>annotated[index].status==="parsed").map(file=>ts.createSourceFile(file.path,file.source,ts.ScriptTarget.Latest,true));
  for(const file of annotated) if(file.status!=="parsed") issues.push({path:file.path,module:"",reason:file.status});
  if(!sources.length) return {files:annotated,issues,hash};
  try {
    const graph=buildJavaScriptGraph(sources,hash);
    const flow=analyzeJavaScript(sources[0],annotated.flatMap(file=>file.findings),SOURCE_CONTEXT_VERSION,graph);
    issues.push(...graph.issues);
    const project={hash,modules:sources.length,issues,incomplete:issues.length>0||flow.summary.limitReached,
      countersScope:"flow counters are per file; project.aggregate is the project total",aggregate:flow.summary};
    const summary:JavaScriptFlowSummary={resolvedCalls:0,unresolvedCalls:0,interproceduralCalls:0,skippedCalls:{},limitReached:flow.summary.limitReached,project};
    return {files:annotated.map(file=>({...file,findings:flow.findings.filter(f=>f.file===file.path),flowSummary:{...summary,...flow.fileSummaries?.get(file.path),project}})),issues,hash};
  } catch {
    issues.push({path:"<project>",module:"",reason:"project-analysis-error"});
    return {files:annotated.map(file=>({...file,status:"project-error"})),issues,hash};
  }
}
