// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import {createHash} from "node:crypto";
import type {Finding} from "./crypto-rules";

export function negativeSiteResults(source:string, sites:{line:number;sourceLine:string;reason:string}[], findings:Finding[]) {
  const lines=source.split(/\r?\n/);
  return sites.map(site=>{
    if(!Number.isInteger(site.line)||site.line<1||lines[site.line-1]!==site.sourceLine) throw new Error("Negative source span changed");
    const unexpectedOperations=findings.filter(f=>f.line===site.line&&f.dataFlow).map(f=>f.rule.name);
    return {...site,passed:unexpectedOperations.length===0,unexpectedOperations};
  });
}

export function reviewQueue(sourceUrl:string,sourceBlob:string,findings:Finding[]) {
  return findings.map(f=>({
    candidateId:createHash("sha256").update(JSON.stringify([sourceBlob,f.line,f.column??1,f.rule.name,f.dataFlow?.method??null])).digest("hex"),
    sourceUrl:sourceUrl+"#L"+f.line,sourceBlob,line:f.line,column:f.column??1,rule:f.rule.name,
    proposedAssessment:f.assessment,sourceContext:f.sourceContext??null,dataFlow:f.dataFlow??null,
    reviewer:null,decision:null,purpose:null,recommendedAction:null,rationale:null,
  })).sort((a,b)=>a.line-b.line||a.column-b.column||a.rule.localeCompare(b.rule));
}
