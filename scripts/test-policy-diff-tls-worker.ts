/** Actual CPython AST worker fed only the committed inert mini-app fixtures. */
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import path from "node:path";
import {projectTlsPolicy} from "../src/lib/policy-diff-tls";
import {TLS_SOURCE_UNVERIFIED,type TlsSourceSite} from "../src/lib/source-tls-report";

const root=path.resolve(process.argv[2]??process.cwd());
const python=process.env.QS_TEST_PYTHON||(process.platform==="win32"?"python":"python3");
const raw=readFileSync(path.join(root,"scripts","fixtures","implementation-mini-apps.json"));
assert.equal(createHash("sha256").update(raw).digest("hex"),
 "1e678040b8cd3367f54e990fba7e723a8e7202044708f042935b6da5c0b26f83");
type Snapshot=Record<string,string>;
type Mini={id:string;before:Snapshot;after:Snapshot};
type WorkerRow=Omit<TlsSourceSite,"input">&{callerFile?:string};
type WorkerRecord={file:string;limited:boolean;result:{observations:WorkerRow[]}};
const fixtures=(JSON.parse(raw.toString("utf8")) as {projects:Mini[]}).projects;
function histogram(sources:Snapshot){
 const inputs=Object.entries(sources).filter(([p])=>p.endsWith(".py")).sort(([a],[b])=>a<b?-1:a>b?1:0)
  .map(([path,source])=>({path,source}));
 const files=new Map(inputs.map(({path},i)=>[path,i+1]));
 const child=spawnSync(python,["-I","-S","-B",path.join(root,"src","lib","python-tls-flow.py"),"--batch-v1"],
  {input:JSON.stringify({version:1,project:true,inputs}),encoding:"utf8",timeout:30_000,maxBuffer:4*1024*1024});
 assert.equal(child.status,0,"committed native worker failed");
 assert.equal(child.stderr,"","native worker returned a diagnostic");
 const out=JSON.parse(child.stdout) as {version:number;status:string;counts:{returned:number};results:WorkerRecord[]};
 assert.equal(out.version,1);
 assert(["ok","partial"].includes(out.status));
 assert.equal(out.counts.returned,inputs.length);
 assert.deepEqual(out.results.map(r=>r.file),inputs.map(i=>i.path));
 const observations=out.results.flatMap(({file,result})=>result.observations.map(({callerFile,...row})=>{
  const input=files.get(file);
  assert(input);
  if(callerFile===undefined)return {...row,input};
  const caller=files.get(callerFile);
  assert(caller&&row.invocation);
  return {...row,input,invocation:{...row.invocation,input:caller}};
 }));
 const projected=projectTlsPolicy({version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
  coverage:{python:{mode:out.status==="ok"?"bounded":"partial",inputs:inputs.length,
   reasons:out.status==="ok"?[]:["bounded-analysis"]},node:{mode:"not-inspected",inputs:0,reasons:[]}},
  observations,boundaries:TLS_SOURCE_UNVERIFIED,
  projectGraph:{version:"tls-project-1",inputs:inputs.length,
   python:{members:[...files.values()],reasons:[]},node:{members:[],reasons:[]}}});
 const tally={disabled:0,enabled:0,unknown:0};
 for(const r of projected[0].facts)if(r.operation==="client"&&r.setting==="trust-chain"&&Object.hasOwn(tally,r.value))
   tally[r.value as keyof typeof tally]+=r.count;
 return {tally,coverage:projected[0].coverage};
}
const wanted=["MIN01","MIN05","MIN06","MIN08"];
for(const id of wanted){
 const item=fixtures.find(c=>c.id===id);
 assert(item);
 const before=histogram(item.before),after=histogram(item.after);
 assert.equal(after.tally.disabled,before.tally.disabled-1);
 assert.equal(after.tally.enabled,before.tally.enabled+1);
 assert.equal(after.tally.unknown,before.tally.unknown);
 assert(before.coverage!=="unavailable"&&after.coverage!=="unavailable");
 console.log(JSON.stringify({id,language:"python",fidelity:"native-worker-and-native-projection; not installed CLI",before,after}));
}
