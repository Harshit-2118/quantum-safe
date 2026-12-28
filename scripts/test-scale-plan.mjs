// Deterministic synthetic tests for bounded admission and weak components.
// Target fixture text is never executed or imported. No network activity.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { ScaleAdmission, planScaleUnits, safeScalePath, decodeScaleUtf8 } from "../src/lib/project-scale-plan.mjs";
const cases = [];
const cfg = (opts={}) => ({maxFiles:4,maxBytes:1024,maxFileBytes:1024,maxWorkFiles:1000,...opts});
const node = (p,deps=[],bytes=1,unresolved=[])=>({path:p,bytes,dependencies:deps,unresolved});
const exact = (p,n) => assert.deepEqual(p.units.map(u=>u.paths),n);
const add=(id,expected,fn)=>cases.push({id,expected,fn});
const compact = r=>({units:r.units.map(u=>u.paths.length),fallback:r.fallback.length,diagnostics:r.diagnostics});
const sandbox = async fn => {
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),"qs-scale-admission-"));
  try {return await fn(dir);} finally {await fs.rm(dir,{recursive:true,force:true});}
};
add("02-01","Path comparison is deterministic code-unit order, independent of creation order",()=>sandbox(async dir=>{
  for(const n of ["z.js","A.js","a b.js","µ.js"])await fs.writeFile(path.join(dir,n),"");
  const a=new ScaleAdmission(dir);
  assert.deepEqual((await a.entries(dir,0)).map(e=>e.name),["A.js","a b.js","z.js","µ.js"]);
  return {count:a.diagnostics.entriesRead,stableCodeUnitOrder:true};
}));
add("02-02","Depth cap refuses deeper directory traversal before enumeration",()=>sandbox(async dir=>{
  const sub=path.join(dir,"deep");await fs.mkdir(sub);await fs.writeFile(path.join(sub,"child.js"),"");
  const a=new ScaleAdmission(dir,{depth:0});
  assert.equal((await a.entries(dir,0)).length,1);
  assert.deepEqual(await a.entries(sub,1),[]);
  assert.equal(a.diagnostics.entriesRead,1);
  assert.equal(a.diagnostics.reasonCounts["depth-limit"],1);
  return a.diagnostics;
}));
add("02-03","Read returns exact bounded bytes and rejects one-over per-file size before allocating",()=>sandbox(async dir=>{
  const a=new ScaleAdmission(dir,{perFileBytes:4,inventoryBytes:16});
  const p=path.join(dir,"ok.py"), q=path.join(dir,"over.py");
  await fs.writeFile(p,"1234");await fs.writeFile(q,"12345");
  assert.equal((await a.read(p,4)).toString(),"1234");
  assert.equal(await a.read(q,4),null);
  assert.equal(a.diagnostics.bytesRead,4);
  assert.equal(a.diagnostics.reasonCounts["file-byte-limit"],1);
  return a.diagnostics;
}));
add("02-04","Overflow directory discarded as a whole; cap plus one charged sentinel; no further directory opens",()=>sandbox(async dir=>{
  for(let i=0;i<4;i++)await fs.writeFile(path.join(dir,"f"+i),"");
  const a=new ScaleAdmission(dir,{entries:2});
  assert.deepEqual(await a.entries(dir,0),[]);
  assert.equal(a.diagnostics.entriesRead,3);
  assert.deepEqual(await a.entries(dir,0),[]);
  assert.equal(a.diagnostics.entriesRead,3);
  assert.equal(a.diagnostics.reasonCounts["entry-limit"],2);
  return a.diagnostics;
}));
add("02-05","Aggregate bytes charged, including reserved growth witness; cumulative read bound and retention bound",()=>sandbox(async dir=>{
  for(const n of ["a","b","c"])await fs.writeFile(path.join(dir,n),"ab");
  const a=new ScaleAdmission(dir,{inventoryBytes:5,files:2});
  assert.equal((await a.read(path.join(dir,"a"))).length,2);
  assert.equal((await a.read(path.join(dir,"b"))).length,2);
  assert.equal(await a.read(path.join(dir,"c")),null);
  assert.equal(a.diagnostics.bytesRead,4);
  assert.equal(a.retain(2),true);assert.equal(a.retain(2),true);assert.equal(a.retain(1),false);
  return a.diagnostics;
}));
add("02-06","Oversized connected component falls back whole, disconnected sibling still planned",()=>{
  const g=[node("a",["b"]),node("b",["c"]),node("c",["d"]),node("d",["e"]),node("e"),node("z")];
  const p=planScaleUnits(g,cfg());
  exact(p,[["z"]]);assert.equal(p.fallback.length,5);assert(p.fallback.every(x=>x.reason==="component-limit"));
  return compact(p);
});
add("02-07","Empty admitted root has zero paths and zero work, not fabricated completion",()=>sandbox(async dir=>{
  const a=new ScaleAdmission(dir);assert.deepEqual(await a.entries(dir,0),[]);
  const p=planScaleUnits([],cfg());
  assert.equal(p.diagnostics.vertices,0);assert.equal(p.diagnostics.components,0);
  assert.equal(p.diagnostics.plannedFiles,0);assert.deepEqual(p.units,[]);
  return {admission:a.diagnostics,plan:compact(p)};
}));
add("02-08","Explicit reserved output is never admitted/read; policy reason separate from resource exhaustion",()=>sandbox(async dir=>{
  const out=path.join(dir,"result.json");await fs.writeFile(out,"sentinel");
  const a=new ScaleAdmission(dir);a.reserve(out);
  assert.equal(await a.read(out),null);
  assert.equal(a.diagnostics.bytesRead,0);
  assert.equal(a.diagnostics.reasonCounts["reserved-output"],1);
  assert.equal(a.diagnostics.limited,false);
  assert.equal(await fs.readFile(out,"utf8"),"sentinel");
  return a.diagnostics;
}));
add("02-09","Symbolic-link input and a linked directory are refused without payload read",()=>sandbox(async dir=>{
  const outside=path.join(dir,"outside");await fs.mkdir(outside);await fs.writeFile(path.join(outside,"source"),"sentinel");
  const alias=path.join(dir,"alias");await fs.symlink(path.join(outside,"source"),alias);
  const linked=path.join(dir,"linked");await fs.symlink(outside,linked);
  const a=new ScaleAdmission(dir);
  assert.equal(await a.read(alias),null);
  assert.deepEqual(await a.entries(linked,1),[]);
  assert.equal(await a.read(path.join(linked,"source")),null);
  assert.equal(a.diagnostics.bytesRead,0);
  assert.equal(a.diagnostics.reasonCounts["symbolic-link"],1);
  assert.equal(a.diagnostics.reasonCounts["unsafe-path"],2);
  return a.diagnostics;
}));
add("02-10","Fatal invalid UTF-8 and NUL rejected; valid UTF-8/BOM remains text",()=>{
  assert.equal(decodeScaleUtf8(Buffer.from([0xc3,0x28])),null);
  assert.equal(decodeScaleUtf8(Buffer.from([0,65])),null);
  assert.equal(decodeScaleUtf8(Buffer.from([0xef,0xbb,0xbf,0x61])),"a");
  assert.equal(decodeScaleUtf8(Buffer.from("🦉")),"🦉");
  return {invalidRejected:2,validDecoded:2};
});
add("02-11","Case collision disables both aliases and connected consumers, not unrelated paths",()=>{
  const p=planScaleUnits([node("x/a.py"),node("x/A.py"),node("y/c.py",["x/a.py"]),node("z")],cfg());
  exact(p,[["z"]]);assert.equal(p.fallback.length,3);assert(p.fallback.every(x=>x.reason==="ambiguous-path"));
  assert.equal(safeScalePath("../a"),false);assert.equal(safeScalePath("a\\x"),false);assert.equal(safeScalePath("a/CON"),false);
  return compact(p);
});
add("02-12","Missing/unreadable explicit regular path reports closed reason and does not count read bytes",()=>sandbox(async dir=>{
  const a=new ScaleAdmission(dir);
  assert.equal(await a.read(path.join(dir,"missing")),null);
  assert.equal(a.diagnostics.bytesRead,0);
  assert.equal(a.diagnostics.reasonCounts["file-unreadable"],1);
  return a.diagnostics;
}));
add("03-01","Exact index candidate joins provider and caller, no basename guessing",()=>{
  const p=planScaleUnits([node("a/provider.js"),node("z/caller.js",["a/provider.js"]),node("m/provider.js")],cfg({maxFiles:2}));
  exact(p,[["a/provider.js","z/caller.js"],["m/provider.js"]]);
  assert.equal(p.diagnostics.edges,1);return compact(p);
});
add("03-02","Component/work-unit order invariant to shuffled node and dependency order",()=>{
  const a=[node("a",["b","c"]),node("b"),node("c"),node("z"),node("y")];
  const b=a.toReversed().map(x=>({...x,dependencies:x.dependencies.toReversed()}));
  const p=planScaleUnits(a,cfg());assert.deepEqual(p,planScaleUnits(b,cfg()));
  exact(p,[["a","b","c","y"],["z"]]);return compact(p);
});
add("03-03","Disconnected isolates packed deterministically and owned exactly once",()=>{
  const p=planScaleUnits([node("a"),node("c"),node("b"),node("d"),node("e")],cfg({maxFiles:2}));
  exact(p,[["a","b"],["c","d"],["e"]]);assert.equal(p.diagnostics.components,5);
  return compact(p);
});
add("03-04","Transitive chain remains one indivisible component",()=>{
  const p=planScaleUnits([node("a",["b"]),node("b",["c"]),node("c",["d"]),node("d")],cfg());
  exact(p,[["a","b","c","d"]]);assert.equal(p.diagnostics.components,1);return compact(p);
});
add("03-05","Diamond with a shared dependency charged once and owns each result",()=>{
  const p=planScaleUnits([node("a",["b","c"],5),node("b",["d"],7),node("c",["d"],9),node("d",[],11)],cfg());
  exact(p,[["a","b","c","d"]]);assert.equal(p.units[0].bytes,32);assert.equal(p.diagnostics.edges,4);
  assert.equal(p.diagnostics.plannedFiles,4);return compact(p);
});
add("03-06","Cycle is unsplittable: exact fit planned; tighter cap falls back whole",()=>{
  const g=[node("a",["b"]),node("b",["c"]),node("c",["a"])];
  const p=planScaleUnits(g,cfg({maxFiles:3})),q=planScaleUnits(g,cfg({maxFiles:2}));
  exact(p,[["a","b","c"]]);assert.equal(q.units.length,0);assert.equal(q.fallback.length,3);
  return {fit:compact(p),cutRefused:compact(q)};
});
add("03-07","Self edge does not duplicate ownership or component",()=>{
  const p=planScaleUnits([node("a",["a","a"])],cfg());
  exact(p,[["a"]]);assert.equal(p.diagnostics.edges,1);assert.equal(p.diagnostics.edgeCandidates,2);
  return compact(p);
});
add("03-08","Identical basenames in sibling directories are distinct; only exact dependency joins",()=>{
  const p=planScaleUnits([node("a/p.py"),node("b/p.py"),node("z/c.py",["b/p.py"])],cfg({maxFiles:2}));
  exact(p,[["a/p.py"],["b/p.py","z/c.py"]]);assert.equal(p.diagnostics.components,2);
  return compact(p);
});
add("03-09","Fan-in keeps all three consumers and shared provider together exactly once",()=>{
  const p=planScaleUnits([node("z"),node("a",["z"]),node("b",["z"]),node("c",["z"])],cfg());
  exact(p,[["a","b","c","z"]]);assert.equal(p.diagnostics.plannedFiles,4);assert.equal(p.diagnostics.edges,3);
  return compact(p);
});
add("03-10","Fan-out cap charged globally before partial index; whole graph rejected on overload",()=>{
  const p=planScaleUnits([node("a",["b","c","d"]),node("b"),node("c"),node("d")],cfg({maxFanOut:2}));
  assert.equal(p.globalUnavailable,true);assert.equal(p.units.length,0);
  assert(p.fallback.every(x=>x.reason==="fan-out-budget"));return compact(p);
});
add("03-11","Missing and explicit dynamic/unresolved edges propagate fallback to known consumers only",()=>{
  const p=planScaleUnits([node("a",["missing"]),node("b",["a"]),node("c",[],1,["dynamic"]),node("z")],cfg());
  exact(p,[["z"]]);assert.equal(p.fallback.length,3);
  assert(p.fallback.every(x=>x.reason==="unresolved-import"));return compact(p);
});
add("03-12","Edge and global work budgets avoid partial components; hard planner vertex bound distinct",()=>{
  const g=[node("a",["b","c"]),node("b"),node("c"),node("z")];
  const p=planScaleUnits(g,cfg({maxEdges:1}));assert.equal(p.globalUnavailable,true);
  assert(p.fallback.every(x=>x.reason==="edge-budget"));assert.equal(p.units.length,0);
  const q=planScaleUnits(g,cfg({maxWorkFiles:2}));exact(q,[["z"]]);assert(q.fallback.every(x=>x.reason==="work-budget"));
  const r=planScaleUnits(g,cfg({maxVertices:3}));assert.equal(r.globalUnavailable,true);assert(r.fallback.every(x=>x.reason==="vertex-budget"));
  return {edge:compact(p),work:compact(q),vertex:compact(r)};
});
add("planner-10k","10,000 isolated vertices planned without exceeding worker units or duplicate ownership; one over hard cap refused",()=>{
  const nodes=Array.from({length:10000},(_,i)=>node(`f${i.toString().padStart(5,"0")}.js`));
  const start=performance.now(), p=planScaleUnits(nodes,{maxFiles:64,maxWorkFiles:10000});const elapsedMs=performance.now()-start;
  assert.equal(p.diagnostics.plannedFiles,10000);assert.equal(p.diagnostics.components,10000);
  assert(p.units.every(u=>u.paths.length<=64));assert.equal(new Set(p.units.flatMap(u=>u.paths)).size,10000);
  const over=planScaleUnits([...nodes,node("over")],{maxWorkFiles:10000});assert.equal(over.globalUnavailable,true);
  assert.equal(over.diagnostics.fallbackFiles,10001);assert.equal(over.units.length,0);assert.equal(over.fallback.length,0);
  return {vertices:10000,components:p.diagnostics.components,units:p.units.length,elapsedMs:Math.round(elapsedMs),overVertexRefusal:true,scope:"planner-only; no CLI or source parser"};
});
add("admission-read-vs-retain","One-over graph retention cap is still readable in prior default file-only size scope",()=>sandbox(async dir=>{
  const n=1024*1024+1,file=path.join(dir,"large.js");
  await fs.writeFile(file,Buffer.alloc(n,32));const a=new ScaleAdmission(dir);
  assert.equal((await a.read(file,2*1024*1024)).length,n);
  assert.equal(a.canRetain(n),false);assert.equal(a.retain(n),false);
  assert.equal(a.diagnostics.retainedFiles,0);assert.equal(a.diagnostics.bytesRead,n);
  return a.diagnostics;
}));
add("planner-prefix-alias","Ambiguous directory case and file/directory prefixes disable entire implicated groups",()=>{
  const p=planScaleUnits([node("Pkg/a.py"),node("pkg/b.py"),node("caller.py",["Pkg/a.py"]),node("conflict"),node("conflict/child.js"),node("z")],cfg());
  exact(p,[["z"]]);assert.equal(p.fallback.length,5);assert(p.fallback.every(r=>r.reason==="ambiguous-path"));
  return compact(p);
});
add("planner-invalid","Malformed/duplicate nodes or unbounded worker limit invalid",()=>{
  assert.throws(()=>planScaleUnits([node("a"),node("a")],cfg()),/duplicate/);
  assert.throws(()=>planScaleUnits([node("a",[],Infinity)],cfg()),/Malformed/);
  assert.throws(()=>planScaleUnits([node("a")],cfg({maxFiles:129})),/limit/);
  return {invalidRejected:3};
});
const argv=process.argv.slice(2),out=argv.includes("--output")?argv[argv.indexOf("--output")+1]:null;
const rows=[];
for(const {id,expected,fn} of cases){
  try {const observed=await fn();rows.push({id,state:"pass",expected,observed});}
  catch(e){rows.push({id,state:"fail",expected,observed:{error:e.name,message:String(e.message).slice(0,180)}});}
}
const result={cases:rows.length,pass:rows.filter(r=>r.state==="pass").length,fail:rows.filter(r=>r.state==="fail").length,
  runtime:process.version,tests:Object.fromEntries(rows.map(r=>[r.id,r.state]))};
if(out)await fs.writeFile(out,rows.map(r=>JSON.stringify(r)+"\n").join(""),{flag:"wx",mode:0o600});
console.log(JSON.stringify(result));process.exitCode=result.fail?1:0;
