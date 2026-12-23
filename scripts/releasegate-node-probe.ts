// Scanner-owned native Node/TypeScript adapter. Never executes input source.
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createRequire} from 'node:module';
import {releasegateNodeSites} from './releasegate-node-sites';
const root=resolve(process.argv[2]);
const local=createRequire(resolve(root,'package.json'));
let ts: typeof import('typescript');
try { local.resolve('typescript'); } catch { process.exit(69); }
ts=local('typescript');
const {analyzeJavaScriptTls}=local('./src/lib/javascript-tls.ts') as typeof import('../src/lib/javascript-tls');
const {TlsProjectGraph}=local('./src/lib/tls-project-graph.ts') as typeof import('../src/lib/tls-project-graph');
const inputs=JSON.parse(readFileSync(0,'utf8')) as {id:string;files:{path:string;source:string}[]; skipped:string[]}[];
const cases=inputs.map(({id,files,skipped})=>{
 const accounting: import('../src/lib/javascript-tls').JavaScriptTlsFileAccounting[]=[];
 const result=analyzeJavaScriptTls(files,{project:new TlsProjectGraph(files.map(f=>f.path)),onFile:r=>accounting.push(r)});
 const incomplete=result.limited||skipped.length>0||accounting.length!==files.length||accounting.some(r=>!r.analyzed);
 // Probe only augments analyzer output with lexical position classes; it
 // does not generate observations or inspect expected outcomes.
 const locations=new Map(files.map(({path,source})=>[
   path,releasegateNodeSites(ts,ts.createSourceFile(path,source,ts.ScriptTarget.Latest,true)),
 ]));
 const observations=result.observations.map(row=>({...row,
   siteKind:locations.get(row.file)?.get(`${row.line}:${row.column}`)??"declaration"}));
 return {id,coverage:incomplete?'partial':'complete',observations};
});
process.stdout.write(JSON.stringify({node:process.versions.node,typescript:ts.version,cases}));
