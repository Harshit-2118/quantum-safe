import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import path from "node:path";
import ts from "typescript";
import { releasegateNodeSites } from "./releasegate-node-sites";
import { analyzeJavaScriptTls } from "../src/lib/javascript-tls";
import { annotateSource } from "../src/lib/source-context";
import { annotateJavaScriptProject } from "../src/lib/javascript-project";
import { aggregateResults, scanText } from "../src/lib/scanner";

const name=path.join(__dirname,"fixtures","evidence-node.json");
type Fixture={ id:string;description:string;files:Record<string,string>;field:"jwt"|"password"|"kdf"|"aes"|null;
  pattern:Record<string,string|number|null>|null; count:number; compare?:string; project?:boolean;partial?:boolean; lexical?:string[];callers?:[string,number,number][] };
const input=JSON.parse(readFileSync(name,"utf8")) as {version:number;cases:Fixture[]};
assert.equal(input.version,1);
assert.equal(new Set(input.cases.map(x=>x.id)).size,input.cases.length);

const read=(value:unknown,key:string):unknown=>key.split(".").reduce((a,k)=>
  a&&typeof a==="object"? (a as Record<string,unknown>)[k]:undefined,value);
const cases=input.cases.map(f=>{
 let missed=0,unexpectedDefinite=0,failed=false;
 try {
   const files=Object.entries(f.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
   if(f.callers){
     const result=analyzeJavaScriptTls(files);
     assert.equal(result.limited,false);
     const actual=result.observations.flatMap(r=>{
       const value=r.settings.find(s=>s.name==="trust-chain")?.value;
       return r.invocation&&value?[[value,r.invocation.line,r.invocation.column]]:[];
     });
     assert.deepEqual(actual,f.callers);
     assert(!result.observations.some(r=>!r.invocation&&r.settings.some(s=>s.name==="trust-chain"&&s.value!=="unknown")));
   }else if(f.lexical){
     const sf=ts.createSourceFile(files[0].path,files[0].source,ts.ScriptTarget.Latest,true);
     const sites=releasegateNodeSites(ts,sf);
     const markers=[...files[0].source.matchAll(/\/\*site\*\//g)];
     assert.equal(markers.length,f.lexical.length);
     for(const [i,m] of markers.entries()){
       const pos=sf.getLineAndCharacterOfPosition((m.index??0)+m[0].length);
       if(sites.get(`${pos.line+1}:${pos.character+1}`)!==f.lexical[i])missed++;
     }
   }else{
     const project=f.project?annotateJavaScriptProject(files):undefined;
     const results=project?.files??files.map(x=>annotateSource(x.source,x.path,x.findings));
     assert(results.every(r=>r.status==="parsed"));
     if(project)assert.equal(project.issues.length>0,Boolean(f.partial));
     const findings=results.flatMap(r=>r.findings);
     if(f.field){
       const field=f.field;
       const actual=findings.flatMap(row=>row.dataFlow?.[field]?[row.dataFlow[field]!]:[]);
       const matches=actual.filter(row=>Object.entries(f.pattern??{}).every(([k,v])=>
         v===null?read(row,k)===undefined:read(row,k)===v)).length;
       missed=Math.max(0,f.count-matches);
       unexpectedDefinite=Math.max(0,actual.length-f.count);
     }
     if(f.compare!==undefined){
       const previous=annotateSource(f.compare,"app.ts",scanText(f.compare,"app.ts"));
       assert.equal(aggregateResults(findings,1).readiness.score,aggregateResults(previous.findings,1).readiness.score);
     }
   }
 }catch{failed=true;}
 return {id:f.id,language:"node",status:failed||missed||unexpectedDefinite?"fail":"pass",missed,unexpectedDefinite};
});
process.stdout.write(JSON.stringify({runtime:{node:process.versions.node,typescript:ts.version},cases})+"\n");
if(cases.some(x=>x.status!=="pass"))process.exitCode=1;
