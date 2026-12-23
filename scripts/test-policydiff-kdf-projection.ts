// Scanner-owned typed consumer. Inputs are inert source strings, not modules.
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import {resolve,join} from "node:path";
import {pathToFileURL} from "node:url";
type Mini = {id:string; before:Record<string,string>; after:Record<string,string>};
type Phase = "before" | "after";
type Projection = {
  file:string;line:number;column?:number;scope:string;
  dataFlow?:{resolvedCallee:string;operation?:string;kdf?:{purpose?:string;parameters?:{iterations?:number}}};
};

export function measurePurpose(rows:readonly Projection[], wanted:{file:string;line:number;purpose:string;iterations:number}) {
  const selected=rows.filter(x=>x.file===wanted.file&&x.line===wanted.line&&
    x.dataFlow?.resolvedCallee==="hashlib.pbkdf2_hmac"&&x.dataFlow.operation==="key-derivation");
  if(selected.length!==1)throw new Error("expected exactly one provider operation at challenged site");
  const observed=selected[0];
  if(observed.scope!=="source-bound"||observed.column!==12||
     observed.dataFlow?.kdf?.purpose!==wanted.purpose||
     observed.dataFlow?.kdf?.parameters?.iterations!==wanted.iterations)
    throw new Error("wrong projected purpose, parameter, location or evidence scope");
  return {purpose:observed.dataFlow.kdf.purpose,iterations:observed.dataFlow.kdf.parameters.iterations};
}

async function main() {
  const root=resolve(process.argv[2]);
  const python=process.argv[3];
  const fixtures=JSON.parse(readFileSync(process.argv[4],"utf8")) as {version:number;projects:Mini[]};
  assert.equal(fixtures.version,1);
  const only=fixtures.projects.filter(x=>x.id==="MIN03");
  assert.equal(only.length,1);
  const file="credentials/adapter.py";
  const scanner=(mod:string)=>import(pathToFileURL(join(root,"src","lib",mod+".ts")).href);
  const {scanText} = await scanner("scanner") as typeof import("../src/lib/scanner");
  const {annotatePython} = await scanner("python-source-context") as typeof import("../src/lib/python-source-context");
  const records: Array<{
    snapshot:"before"|"after"; status:string; operation:string; context:string;
    observed:{purpose:string;iterations:number}; controls:string[]; parserVersion:string|null;
  }>=[];
  for(const snapshot of ["before","after"] satisfies Phase[]) {
    const source=only[0][snapshot][file];
    assert(typeof source==="string");
    const typed=await annotatePython(source,python,scanText(source,file),file);
    assert.equal(typed.status,"parsed");
    // This direct no-privacy-trigger scanner annotation is source-bound; its native
    // CLI evidence scope and Ajv validation are tested by the separate report lane.
    const actual:Projection[]=typed.findings.map(f=>({...f,scope:"source-bound"}));
    const wanted={file,line:4,purpose:"password-based-derivation",iterations:snapshot==="before"?200000:300000};
    const projected=measurePurpose(actual,wanted);
    const a=actual.find(x=>x.file===file&&x.line===4&&x.dataFlow?.resolvedCallee==="hashlib.pbkdf2_hmac")!;
    const alter=(replacement:Projection)=>actual.map(x=>x===a?replacement:x);
    const dataFlow=a.dataFlow!;
    const variants:Record<string,Projection[]>={
      "missing-purpose":alter({...a,dataFlow:{...dataFlow,kdf:{parameters:dataFlow.kdf!.parameters}}}),
      "contradictory-purpose":alter({...a,dataFlow:{...dataFlow,kdf:{...dataFlow.kdf,purpose:"key-expansion"}}}),
      "wrong-site":alter({...a,line:6}),
      "duplicate-site":[...actual,a],
      "different-provider":alter({...a,dataFlow:{...dataFlow,resolvedCallee:"hashlib.scrypt"}}),
      "opaque-scope":alter({...a,scope:"metadata-only"}),
    };
    for(const rows of Object.values(variants))assert.throws(()=>measurePurpose(rows,wanted));
    records.push({snapshot,status:"pass",operation:"key-derivation",context:"source-bound-typed-annotation",
      observed:projected,controls:Object.keys(variants),parserVersion:typed.findings.find(f=>f.dataFlow?.kdf)?.sourceContext?.parserVersion??null});
  }
  process.stdout.write(JSON.stringify({version:1,records})+"\n");
}
void main().catch(()=>{process.stderr.write("Typed KDF projection or control failed.\n");process.exitCode=1;});
