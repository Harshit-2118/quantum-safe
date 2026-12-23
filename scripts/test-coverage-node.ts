import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import path from "node:path";
import ts from "typescript";
import {annotateSource} from "../src/lib/source-context";
import {scanText} from "../src/lib/scanner";
import {analyzeJavaScriptTls} from "../src/lib/javascript-tls";
import {TlsProjectGraph} from "../src/lib/tls-project-graph";
import {scryptSourceLiterals} from "./coverage-scrypt-source";

type Pattern=Record<string,unknown>;
type Fixture={id:string;api:"crypto"|"tls"|"tls-project";files:Record<string,string>;
 match:Pattern;count:number;check?:Pattern;partial?:true};
const raw=readFileSync(path.join(__dirname,"fixtures","coverage-node.json"));
const sha=(v:Buffer)=>createHash("sha256").update(v).digest("hex");
const fixtureSha256=sha(raw), harnessSha256=sha(readFileSync(__filename));
const input=JSON.parse(raw.toString("utf8")) as {version:1;cases:Fixture[]};
assert.equal(input.version,1);
assert(input.cases.length>0&&input.cases.length<=80);
assert.equal(new Set(input.cases.map(c=>c.id)).size,input.cases.length);
const get=(v:unknown,k:string)=>k.split(".").reduce((a,b)=>a&&typeof a==="object"?
  (a as Record<string,unknown>)[b]:undefined,v);
const equal=(actual:unknown,want:unknown):boolean=>{
  if(want&&typeof want==="object"&&"exists" in want)return (actual!==undefined)===want.exists;
  if(want===null)return actual===undefined;
  try{assert.deepEqual(actual,want);return true;}catch{return false;}
};
const select=(v:unknown,p:Pattern)=>Object.entries(p).every(([k,want])=>equal(get(v,k),want));
const out=input.cases.map(c=>{
 let missed:number|null=null,unexpectedDefinite:number|null=null;
 let status:"pass"|"fail"|"unusable"="unusable";
 let reason:string|undefined;
 try{
  assert(Object.keys(c.match).length>0&&Number.isSafeInteger(c.count)&&c.count>=0);
  const sources=Object.entries(c.files).map(([path,source])=>({path,source}));
  let rows:unknown[];
  if(c.api==="crypto"){
    rows=[];
    for(const f of sources){
      const result=annotateSource(f.source,f.path,scanText(f.source,f.path));
      assert.equal(result.status,"parsed");
      for(const finding of result.findings)
        if(finding.dataFlow)rows.push({...finding,sourceWitness:scryptSourceLiterals(f.source,f.path,finding)});
    }
  }else{
    const result=analyzeJavaScriptTls(sources,c.api==="tls-project"?
      {project:new TlsProjectGraph(sources.map(f=>f.path))}:{});
    rows=result.observations.flatMap(row=>row.settings.map(setting=>({...row,setting:setting.name,
      value:setting.value,invoked:!!row.invocation})));
    if(result.limited!==Boolean(c.partial))reason="unexpected-coverage";
  }
  const selected=rows.filter(x=>select(x,c.match));
  const checks=c.check??{};
  const {values,...individual}=checks;
  const matched=selected.filter(x=>select(x,individual)).length;
  missed=Math.max(0,c.count-matched);
  unexpectedDefinite=Math.max(0,selected.length-c.count);
  if(values!==undefined&&!equal(selected.map(x=>get(x,"value")).sort(),values))reason="unexpected-value-set";
  if(missed||unexpectedDefinite)reason??="missing-or-extra-selected-evidence";
  status=reason?"fail":"pass";
 }catch{reason="native-analysis-or-fixture-unusable";}
 return {id:c.id,language:"node",status,missed,unexpectedDefinite,fixtureSha256,harnessSha256,...(reason?{reason}:{})};
});
process.stdout.write(JSON.stringify({version:1,fixtureSha256,harnessSha256,
  runtime:{node:process.versions.node,typescript:ts.version,platform:process.platform},cases:out})+"\n");
if(out.some(x=>x.status!=="pass"))process.exitCode=1;
