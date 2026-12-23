import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import path from "node:path";
import ts from "typescript";
import {annotateSource} from "../src/lib/source-context";
import {scanText} from "../src/lib/scanner";
import {analyzeJavaScriptTls,type JavaScriptTlsObservation} from "../src/lib/javascript-tls";
import {TlsProjectGraph} from "../src/lib/tls-project-graph";

type Spec={engine:"tls"|"crypto";files:Record<string,string>;fields:string[];where:Record<string,unknown>;
 expected:unknown[][];project?:boolean;partial?:boolean};
type Case={id:string;node:Spec};
export type Coord={source:string;file:string;consumer:string;sites:[number,number,string][]};
const fixture=path.join(__dirname,"fixtures","implementation-paired.json");
const hash=(b:Buffer)=>createHash("sha256").update(b).digest("hex");
const bytes=readFileSync(fixture);
const data=JSON.parse(bytes.toString("utf8")) as {version:1;cases:Case[];coordinates:{node:Coord;python:Coord}};
const get=(row:unknown,key:string)=>key.split(".").reduce((v,k)=>v&&typeof v==="object"?
 (v as Record<string,unknown>)[k]:undefined,row);
const order=(a:unknown,b:unknown)=>JSON.stringify(a)<JSON.stringify(b)?-1:JSON.stringify(a)>JSON.stringify(b)?1:0;
const tlsRows=(rows:readonly JavaScriptTlsObservation[])=>rows.flatMap(r=>r.settings.map(s=>({...r,value:s.value,
 setting:s.name,invoked:!!r.invocation})));
assert.equal(data.version,1);
assert.equal(new Set(data.cases.map(x=>x.id)).size,data.cases.length);
const results=data.cases.map(({id,node})=>{
 try{
  const files=Object.entries(node.files).map(([path,source])=>({path,source}));
  let rows:unknown[];
  if(node.engine==="tls"){
   const option=node.project?{project:new TlsProjectGraph(files.map(x=>x.path))}:{};
   const scanned=analyzeJavaScriptTls(files,option);
   assert.equal(scanned.limited,Boolean(node.partial));
   assert.deepEqual(scanned,analyzeJavaScriptTls([...files].reverse(),
    node.project?{project:new TlsProjectGraph(files.map(x=>x.path))}:{}));
   rows=tlsRows(scanned.observations);
  }else rows=files.flatMap(f=>{
   const r=annotateSource(f.source,f.path,scanText(f.source,f.path));
   assert.equal(r.status,"parsed");
   return r.findings;
  });
  const got=rows.filter(r=>Object.entries(node.where).every(([k,v])=>get(r,k)===v))
   .map(r=>node.fields.map(field=>get(r,field)??null)).sort(order);
  assert.deepEqual(got,[...node.expected].sort(order));
  return {id,status:"pass"};
 }catch{return {id,status:"fail",reason:"paired-evidence-or-scope-mismatch"};}
});
try{
 const {file,source,consumer,sites}=data.coordinates.node;
 const r=analyzeJavaScriptTls([{path:file,source}]);
 assert.equal(r.limited,false);
 assert.deepEqual(tlsRows(r.observations).filter(x=>x.consumer===consumer&&x.setting==="trust-chain")
  .map(x=>[x.line,x.column,x.value]),sites);
 results.push({id:"IMP-COORD-NODE-API",status:"pass"});
}catch{results.push({id:"IMP-COORD-NODE-API",status:"fail",reason:"coordinate-mismatch"});}
console.log(JSON.stringify({version:1,fixtureSha256:hash(bytes),harnessSha256:hash(readFileSync(__filename)),
 runtime:{node:process.versions.node,typescript:ts.version,platform:process.platform},results}));
if(results.some(x=>x.status!=="pass"))process.exitCode=1;
