import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

type Project = { id: string; before: Record<string,string>; after: Record<string,string> };
async function main() {
const root = resolve(process.argv[3]);
const local = createRequire(join(root, "package.json"));
const ts = local("typescript") as typeof import("typescript");
const scanner = (name: string) => import(pathToFileURL(join(root,"src","lib",name+".ts")).href);
const { scanText } = await scanner("scanner") as typeof import("../src/lib/scanner");
const { annotateSource } = await scanner("source-context") as typeof import("../src/lib/source-context");
const { analyzeJavaScriptTls } = await scanner("javascript-tls") as typeof import("../src/lib/javascript-tls");
const { TlsProjectGraph } = await scanner("tls-project-graph") as typeof import("../src/lib/tls-project-graph");
const spec = JSON.parse(readFileSync(process.argv[2], "utf8")) as { version: number; projects: Project[] };
if (spec.version !== 1 || spec.projects.length !== 12) throw new Error("invalid mini-app fixture");

const evidence = spec.projects.flatMap(p => (["before", "after"] as const).map(snapshot => {
  const sources = Object.entries(p[snapshot]).filter(([path]) => /\.(?:js|ts)$/.test(path))
    .sort(([a],[b])=>a.localeCompare(b,"en")).map(([path, source]) => ({path,source}));
  const flow = sources.flatMap(({path,source}) => {
    const result = annotateSource(source,path,scanText(source,path));
    if (result.status !== "parsed") throw new Error("native Node parser did not complete");
    return result.findings.flatMap(f => f.dataFlow ? [{
      file: path, line: f.line, column: f.column, callee:f.dataFlow.resolvedCallee,
      values: Object.fromEntries(["N","r","p"].flatMap(k => {
        const value = f.dataFlow?.kdf?.parameters?.[k as "N"|"r"|"p"];
        return value !== undefined ? [["dataFlow.kdf.parameters."+k,value]] : [];
      })),
    }] : []);
  });
  const tls = analyzeJavaScriptTls(sources,{project: new TlsProjectGraph(sources.map(s=>s.path))});
  return {
    project: p.id, snapshot, flow, limited: tls.limited,
    tls: tls.observations.map(row=>({
      file: row.file,callee:row.consumer,line:row.invocation?.line??row.line,
      column:row.invocation?.column??row.column,
      caller:row.invocation?(row.callerFile??row.file):null,
      values:Object.fromEntries(row.settings.map(s=>[s.name,s.value])),
    })),
  };
}));
process.stdout.write(JSON.stringify({version:1,node:process.versions.node,typescript:ts.version,evidence})+"\n");
}
void main().catch(() => { process.stderr.write("Mini-app Node analysis failed.\n"); process.exitCode = 1; });
