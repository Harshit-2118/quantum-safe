// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import { TlsProjectGraph, TLS_PROJECT_GRAPH_LIMITS, canonicalTlsPath, type TlsProjectResolution } from "./tls-project-graph";

/** Reject an invalid UTF-16 scalar identity before any path normalization.
 * A dangling surrogate cannot round-trip through a UTF-8 source path and may
 * collapse to a replacement character at serialization boundaries. */
const scalarPath=(value:string):boolean=>{
  for(let i=0;i<value.length;i++){
    const first=value.charCodeAt(i);
    if(first>=0xd800&&first<=0xdbff){
      const second=value.charCodeAt(++i);
      if(!(second>=0xdc00&&second<=0xdfff))return false;
    }else if(first>=0xdc00&&first<=0xdfff)return false;
  }
  return true;
};

/** Reuse the bounded, pathname-only resolver without granting package authority.
 * General flow also abstains when an emitted path and its source counterpart
 * coexist. They may not be the same program, so selecting one is unsound. */
export class JavaScriptProjectResolver {
  private readonly graph: TlsProjectGraph;
  private readonly admitted: Set<string>;
  private readonly invalidAdmission: boolean;
  private readonly ambiguousAdmission: boolean;
  constructor(paths: readonly string[]) {
    this.graph = new TlsProjectGraph(paths);
    // The shared graph refuses oversized admission without enumerating it;
    // do not re-scan that rejected input while constructing our side guards.
    if(paths.length>TLS_PROJECT_GRAPH_LIMITS.paths){
      this.admitted=new Set();this.invalidAdmission=false;this.ambiguousAdmission=false;return;
    }
    this.admitted = new Set(paths.filter(path => typeof path==="string"&&scalarPath(path)&&canonicalTlsPath(path) === path));
    this.invalidAdmission = paths.some(path=>typeof path!=="string"||!scalarPath(path)||canonicalTlsPath(path)!==path);
    // A mixed-platform reviewed project must not silently select a spelling
    // when two admitted source identities collide by case or exact name.
    const folded=new Set(paths.filter(path=>typeof path==="string").map(path=>path.toLowerCase()));
    this.ambiguousAdmission=folded.size!==paths.length;
  }
  resolve(from: string, specifier: string): TlsProjectResolution {
    if (typeof specifier!=="string" || typeof from!=="string" || this.invalidAdmission || !scalarPath(from)||!scalarPath(specifier)||specifier.includes("\\") || canonicalTlsPath(from) !== from) return {status:"unsupported"};
    if(this.ambiguousAdmission)return {status:"ambiguous"};
    const answer = this.graph.resolveNode(from, specifier);
    if (answer.status !== "resolved") return answer;
    const emitted = /\.(js|mjs|cjs)$/.exec(specifier);
    if (!emitted) return answer;
    // Resolve the lexical spelling only after the shared resolver validates
    // the complete relative path, including intermediate root boundaries.
    const stack = from.split("/").slice(0,-1);
    for (const part of specifier.split("/")) {
      if (!part || part === ".") continue;
      if (part === "..") stack.pop();
      else stack.push(part);
    }
    const exact = stack.join("/");
    const stem = exact.slice(0,-emitted[0].length);
    const counterparts = emitted[1] === "mjs" ? [".mts"] : emitted[1] === "cjs" ? [".cts"] : [".ts",".tsx"];
    if (this.admitted.has(exact) && counterparts.some(suffix=>this.admitted.has(stem+suffix))) {
      return {status:"ambiguous"};
    }
    return answer;
  }
  /** Exact local ESM spelling for a syntactically direct awaited literal import.
   * The AST owner must establish await and literal identity first. This does not
   * model Node resolution, CJS interop, package exports or runtime execution. */
  resolveAwaitedLiteral(from:string,specifier:string):TlsProjectResolution {
    if(typeof specifier!=="string" || !/^\.{1,2}\//.test(specifier) ||
       !/\.(?:js|mjs|ts|mts)$/.test(specifier)) return {status:"unsupported"};
    const answer=this.resolve(from,specifier);
    if(answer.status==="resolved"&&!/\.(?:js|mjs|ts|mts)$/.test(answer.path))return {status:"unsupported"};
    return answer;
  }
}
