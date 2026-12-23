/** Independently authored inert evidence challenge; never evaluates fixture code. */
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { annotatePython } from "../src/lib/python-source-context";
import { identifyFindings, identifyPrivateFindings } from "../src/lib/cli-evidence";
import { scanText } from "../src/lib/scanner";
import type { Finding } from "../src/lib/crypto-rules";
import matrix from "./fixtures/evidence-mixed-challenge.json";

type Expectation={path:string;line:number;operation:string;fields:Record<string,unknown>;select:Record<string,boolean>;count:number};
const tests=matrix as unknown as {
  id:string;files:Record<string,string>;expect:Expectation[];canaries:string[];scope:{private?:boolean};
}[];
const argv=process.argv.slice(2);
const python=process.env.QS_TEST_PYTHON || (process.platform==="win32"?"python":"python3");
const mixed=argv.includes("--node");
const out=argv.indexOf("--output");
const get=(value:unknown,key:string):unknown=>typeof value==="object" && value!==null ? (value as Record<string,unknown>)[key] : undefined;
function field(row:unknown, path:string):unknown {
  const parts=path.split(".");
  function visit(value:unknown,i:number):unknown {
    if(i===parts.length)return value;
    const seg=parts[i];
    if(!seg.endsWith("[]"))return visit(get(value,seg),i+1);
    const items=get(value,seg.slice(0,-2));
    return Array.isArray(items) ? items.map(item=>visit(item,i+1)) : undefined;
  }
  return visit(row,0);
}
async function main(){
  assert.equal(new Set(tests.map(item=>item.id)).size,tests.length);
  const node=mixed ? await import("../src/lib/source-context") : undefined;
  const results: {id:string;status:string;assertionCount:number;failures:number;reasons:string[];scope:string;tlsAndReportTransport:string}[]=[];
  for(const fixture of tests){
    const observed=new Map<string,Finding[]>();
    for(const [name,source] of Object.entries(fixture.files)){
      const hits=scanText(source,name);
      const parsed=name.endsWith(".py") ? await annotatePython(source,python,hits,name) : node?.annotateSource(source,name,hits);
      if(!parsed || parsed.status!=="parsed")continue;
      const findings=identifyFindings(parsed.findings,source);
      observed.set(name,fixture.scope.private?identifyPrivateFindings(findings):findings);
    }
    let assertionCount=0,failures=0;
    const why:string[]=[];
    const check=(ok:boolean,label:string)=>{assertionCount++; if(!ok){failures++;why.push(label);}};
    for(const expectation of fixture.expect.filter(x=>mixed||x.path.endsWith(".py"))){
      check(observed.has(expectation.path),"eligible input unavailable");
      const selected=(observed.get(expectation.path)??[]).filter(row=>row.line===expectation.line &&
        row.dataFlow?.operation===expectation.operation &&
        Object.entries(expectation.select).every(([key,wanted])=>Boolean(field(row.dataFlow,key))===wanted));
      check(selected.length===expectation.count,"site cardinality");
      for(const row of selected){
        for(const [key,wanted] of Object.entries(expectation.fields)){
          const actual=field(row.dataFlow,key);
          check(Array.isArray(actual)?actual.includes(wanted):actual===wanted,key);
        }
      }
    }
    if(fixture.scope.private){
      const flat=[...observed.values()].flat().map(({file:_file,...row})=>row);
      const text=JSON.stringify(flat);
      check(!fixture.canaries.some(secret=>text.includes(secret)),"source privacy");
    }
    const status=assertionCount===0?"skipped":failures?"fail":"pass";
    results.push({id:fixture.id,status,assertionCount,failures,reasons:why,
      scope:mixed?"typed-api-projection-both-languages":"typed-api-projection-python-only",
      tlsAndReportTransport:"not-tested"});
    console.log(fixture.id,status,assertionCount,why.join(","));
  }
  if(out>=0)writeFileSync(argv[out+1],JSON.stringify({results},null,2)+"\n","utf8");
  return Number(results.some(x=>x.status==="fail"));
}
void main().then(exit=>{process.exitCode=exit;}).catch(error=>{
  console.error(error instanceof Error?error.name:"mixed-challenge failure"); process.exitCode=2;
});
