// Native Python worker through the actual Node source-context adapter. All
// fixture strings inert; no target import or execution. Distinct assertions
// from the independent sealed challenge and CLI receipt lane.
import { annotatePythonScaleProject, annotatePythonProject } from "../src/lib/python-source-context.ts";
import { scanText } from "../src/lib/scanner.ts";
import { createHash } from "node:crypto";
import { mkdtemp,rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
const python=process.argv[2]??"python3";
const target=process.argv.slice(3);
const want=new Set(target);
const provider=['a_provider.py','from hashlib import sha512 as external_digest\n'];
const caller=['z_caller.py','from a_provider import external_digest\nresult = external_digest(b"x")\n'];
const decoy=['a_decoy.py','def external_digest(value):\n    return value\n'];
const wrong=['z_wrong.py','from a_decoy import external_digest\nresult = external_digest(b"x")\n'];
function workload(n,entries=[provider,caller,decoy,wrong]){
  const raw=new Map(entries);
  for(let i=0;raw.size<n;i++)raw.set('m'+String(i).padStart(4,'0')+'.py','value = '+i+'\n');
  return [...raw].map(([path,source])=>({path,source,findings:scanText(source,path)}));
}
const hash=files=>createHash("sha256").update(JSON.stringify(files.map(f=>[f.path,createHash("sha256").update(f.source).digest("hex")]))).digest("hex");
const bound=(res,path,line=2)=>res.files.find(f=>f.path===path)?.findings.some(f=>f.line===line&&f.dataFlow?.resolvedCallee==="hashlib.sha512")??false;
const stats=(res,files)=>({graph:res.coverage.graphAnalyzed,graphPartial:res.coverage.graphPartial,admitted:res.coverage.graphAdmitted,
 fileOnly:res.coverage.fileOnly,unavailable:res.coverage.unavailable,units:res.coverage.units,
 workFiles:res.coverage.workFiles,workBytes:res.coverage.workBytes,modules:res.summary.modules,
 incomplete:res.coverage.incomplete,caller:bound(res,"z_caller.py"),wrong:bound(res,"z_wrong.py"),
 inputDigest:hash(files)});
const results=[];
const enabled=id=>!want.size||want.has(id);
async function run(id,n,entries,expected,check){
 if(!enabled(id))return;
 const fs=workload(n,entries);const result=await annotatePythonScaleProject(fs,python);
 const observed=stats(result,fs);
 if(id==="04-07")observed.relativeCaller=bound(result,"pkg/z_caller.py");
 if(id==="04-09")observed.factoryCaller=bound(result,"z_caller.py",3);
 if(id==="04-10"){observed.parameterShadowBound=bound(result,"z_caller.py",3);observed.lateShadowBound=bound(result,"z_wrong.py",3);}
 if(id==="04-11"||id==="04-12")observed.callerState=result.files.find(f=>f.path==="z_caller.py")?.scaleState;
 observed.reasons=result.coverage.reasons;
 const pass=check(result,fs,observed);
 results.push({id,expected,observed,state:pass?"pass":"fail"});
}
for(const [id,n] of [["04-01",127],["04-02",128],["04-03",129],["04-04",250],["04-05",500]]){
 await run(id,n,undefined,`All ${n} Python members actually graph analyzed with a late imported SHA512 call and wrong-caller negative`,
  (r,f,s)=>s.graph===n&&s.admitted===n&&s.modules===n&&s.fileOnly===0&&s.unavailable===0&&s.caller&&!s.wrong&&!s.incomplete&&s.units===(n<=128?1:Math.ceil(n/128)));
}
await run("04-06",250,undefined,"Each result path uniquely owned, no duplicated dependency work, charged source bytes exactly once",
 (r,files,s)=>new Set(r.files.map(f=>f.path)).size===250&&r.files.length===250&&s.workFiles===250&&s.workBytes===files.reduce((a,f)=>a+Buffer.byteLength(f.source),0)&&r.files.every(f=>f.graphAdmitted));
await run("04-07",129,[["pkg/a_provider.py",provider[1]],["pkg/z_caller.py","from .a_provider import external_digest\nresult = external_digest(b'x')\n"]],
 "Implicit namespace relative import remains connected across old cap",
 (r,f,s)=>s.graph===129&&bound(r,"pkg/z_caller.py"));
await run("04-08",129,[["pkg/a_provider.py",provider[1]],["pkg/__init__.py","from .a_provider import external_digest as exported_digest\n"],["z_caller.py","from pkg import exported_digest\nresult=exported_digest(b'x')\n"]],
 "Package initializer retained with relative re-export and late caller", (r,f,s)=>s.graph===129&&s.caller);
await run("04-09",129,[["a_provider.py","from hashlib import sha512 as external_digest\ndef factory():\n    return external_digest\n"],["z_caller.py","from a_provider import factory as make\ndigest = make()\nresult = digest(b'x')\n"]],
 "Local aliased factory returns supported imported digest callable", (r,f,s)=>s.graph===129&&bound(r,"z_caller.py",3));
await run("04-10",129,[provider,["z_caller.py","from a_provider import external_digest\ndef use(external_digest):\n    return external_digest(b'x')\n"],["z_wrong.py","from a_provider import external_digest\nexternal_digest=lambda value: value\nresult=external_digest(b'x')\n"]],
 "Parameter and late local reassignment shadow imported callable", (r,f,s)=>s.graph===129&&!bound(r,"z_caller.py",3)&&!bound(r,"z_wrong.py",3));
await run("04-11",129,[["pkg.py",provider[1]],["pkg/__init__.py",decoy[1]],["z_caller.py","from pkg import external_digest\nresult = external_digest(b'x')\n"]],
 "Ordinary module versus package initializer ambiguous; no caller provider claim, explicit fallback",
 (r,f,s)=>!s.caller&&s.incomplete&&r.files.find(f=>f.path==="z_caller.py")?.scaleState==="file-only");
await run("04-12",129,[provider,["z_caller.py","from a_provider import *\nresult = external_digest(b'x')\n"]],
 "Star import joins possible component, but caller authority withheld and syntax-only fallback retained",
 (r,f,s)=>!s.caller&&s.incomplete&&r.files.find(f=>f.path==="z_caller.py")?.scaleState==="file-only");
await run("PY-C01-MISSING",129,[provider,caller,["z_missing.py","from missing_provider import external_digest\nresult=external_digest(b'x')\n"]],
 "Missing dependency twin remains file-only; unrelated actual caller retained", (r,f,s)=>s.graph===128&&s.caller&&!bound(r,"z_missing.py")&&s.fileOnly===1&&s.incomplete);
await run("PY-C02-SHADOW",129,[provider,caller,["hashlib.py","def sha512(value):\n    return value\n"]],
 "Admitted local hashlib root shadows standard provider even in different alphabetical unit", (r,f,s)=>!s.caller);
await run("PY-C03-NAMESPACE",129,[provider,caller,["hashlib/sub.py","value=1\n"]],
 "Namespace-only provider root remains a conservative local shadow", (r,f,s)=>!s.caller&&s.graphPartial>0&&s.graph+s.graphPartial===129&&s.incomplete);
await run("PY-C04-DYNAMIC",129,[provider,caller,["opaque.py","from importlib import import_module as load\nmodule = load(name)\n"]],
 "Dynamic dependency can escape static partition; all graph authority withheld", (r,f,s)=>s.graph===0&&s.fileOnly===129&&!s.caller&&s.incomplete);
await run("PY-C05-MUTATION",129,[provider,caller,["opaque.py","import hashlib\nhashlib.sha512 = lambda value: value\n"]],
 "Potential late provider mutation cannot disappear in another unit", (r,f,s)=>s.graph===0&&s.fileOnly===129&&!s.caller&&s.incomplete);
const ring=Array.from({length:129},(_,i)=>['ring'+String(i).padStart(3,'0')+'.py',"from ring"+String((i+1)%129).padStart(3,'0')+" import value\nvalue=1\n"]);
await run("PY-C06-CYCLE",129,ring,"Indivisible 129-member cycle not cut into falsely resolved graph slices",
 (r,f,s)=>s.graph===0&&s.admitted===0&&s.fileOnly===129&&s.incomplete);
if(enabled("PY-C07-SCOPE")){
 const fs=workload(129,[provider,caller]);const r=await annotatePythonScaleProject(fs,python,true);const observed=stats(r,fs);
 results.push({id:"PY-C07-SCOPE",expected:"Known incomplete admission prevents graph or isolated external-provider authority",observed,
  state:observed.graph===0&&observed.fileOnly===129&&!observed.caller&&observed.incomplete?"pass":"fail"});
}
if(enabled("PY-C08-PARSER")){
 const fs=workload(129,[provider,caller]);const dir=await mkdtemp(join(tmpdir(),"qs-scale-missing-parser-"));
 let r;try{r=await annotatePythonScaleProject(fs,join(dir,"not-a-parser"));}finally{await rm(dir,{recursive:true,force:true});}
 const observed=stats(r,fs);
 results.push({id:"PY-C08-PARSER",expected:"Unavailable explicit parser reports no graph or file parse, no authority",observed,
  state:observed.graph===0&&observed.unavailable===129&&!observed.caller&&observed.incomplete?"pass":"fail"});
}
if(enabled("PY-C09-LEGACY-ISSUE")){
 const fs=workload(3,[provider,caller,["missing.py","from unknown_module import unknown_symbol\nvalue=1\n"]]).sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const old=await annotatePythonProject(fs,python);
 const r=await annotatePythonScaleProject(fs,python);
 const canonical=x=>Array.isArray(x)?x.map(canonical):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
 const oldFiles=JSON.stringify(canonical(old.files));
 const nextFiles=JSON.stringify(canonical(r.files.map(({scaleState,scaleReason,graphAdmitted,...rest})=>rest)));
 const summaryEqual=JSON.stringify(canonical(old.summary))===JSON.stringify(canonical(r.summary));
 const observed={...stats(r,fs),legacyExact:r.coverage.legacyExact,legacyIssues:old.summary.issues.length,
  exactFiles:oldFiles===nextFiles,exactSummary:summaryEqual};
 results.push({id:"PY-C09-LEGACY-ISSUE",expected:"Below-cap valid legacy worker with unresolved import retains exact file results and project summary; aggregate issue remains explicit",observed,
  state:observed.legacyExact&&observed.legacyIssues>0&&observed.exactFiles&&observed.exactSummary&&observed.graph===0&&observed.graphPartial===3&&observed.incomplete&&observed.caller?"pass":"fail"});
}
for(const row of results)console.log(JSON.stringify(row));
process.exitCode=results.every(r=>r.state==="pass")?0:1;
