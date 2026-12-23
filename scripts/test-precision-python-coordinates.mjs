// Trusted test harness: each fixture is inert synthetic Python source text.
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {fileURLToPath} from "node:url";
globalThis.__dirname=fileURLToPath(new URL("../src/lib/",import.meta.url));
const {scanText,aggregateResults}=await import("../src/lib/scanner.ts");
const {annotatePython}=await import("../src/lib/python-source-context.ts");
const {buildSarif,buildCbom}=await import("../src/lib/export-formats.ts");
const {buildWebJson,buildWebCsv}=await import("../src/lib/web-scan-report.ts");
const {identifyFindings,identifyPrivateFindings,resolveFindingReview}=await import("../src/lib/cli-evidence.ts");
const {indexDevelopmentCandidates}=await import("../src/lib/development-candidate-identity.ts");
const python=process.argv[2];
if(!python)throw Error("explicit Python interpreter required");
const sourceCoord=(source,needle,occurrence=0)=>{
 let pos=-1;
 for(let i=0;i<=occurrence;i++)pos=source.indexOf(needle,pos+1);
 if(pos<0)throw Error("test fixture coordinate not found");
 const prefix=source.slice(0,pos), lines=prefix.split("\n");
 return [lines.length,lines.at(-1).length+1];
};
const cmp=(a,b)=>a[0]-b[0]||a[1]-b[1];
const cases=[
 ["PC-PY01","import hashlib\na=hashlib.md5(data)\n",["hashlib.md5("],["md5("]],
 ["PC-PY02","import hashlib as h\na=h.sha256(data); b=h.sha256(data)\n",[["h.sha256(",0],["h.sha256(",1]],[["sha256(",0],["sha256(",1]]],
 ["PC-PY03","import hashlib as h\na=h.md5(h.md5(data))\n",[["h.md5(",0],["h.md5(",1]],[["md5(",0],["md5(",1]]],
 ["PC-PY04","import hashlib as h\na=h.new(\n    'sha1', data\n)\n",["h.new("],["sha1"]],
 ["PC-PY05","import hashlib as h\n# café\na='é🙂'; b=h.sha1(data)\n",["h.sha1("],["sha1("]],
 ["PC-PY06","import hashlib as h\r\ndef run():\r\n\treturn h.sha256(data)\r\n",["h.sha256("],["sha256("]],
 ["PC-PY07","import hashlib as h\na=(\n h\n .sha512(data)\n)\n",["h\n .sha512("],["sha512("]],
 ["PC-PY08","import hashlib as h\ndef run(h):\n return h.md5(data)\n",[],[]],
 ["PC-PY09","from hashlib import md5 as f\nf(other.md5(data))\n",["f(other.md5("],["f(other.md5("]],
 ["PC-PY10","from hashlib import md5 as f\nf('MD5')\n",["f('MD5')"],["f('MD5')"]],
 ["PC-PY11","from cryptography.hazmat.primitives import hashes\nx=hashes.SHA256()\n",["hashes.SHA256("],["SHA256("]],
 ["PC-PY12","import hashlib as h\nlabel='MD5'; x=h.md5(data) # MD5\n",["h.md5("],["md5("]],
 ["PC-PY13","from hashlib import md5 as f\nf(f(data))\n",["f(f(data))",["f(data)",0]],["f(f(data))",["f(data)",0]]],
 ["PC-PY14","import hashlib as h\nmarker='🙂'; x=h.md5(data); y=h.md5(data)\r\n",[["h.md5(",0],["h.md5(",1]],[["md5(",0],["md5(",1]]],
 ["PC-PY15","import hashlib as h\n# h.md5(data)\nxs=h.new(unknown)\n",[],[]],
];
const rows=[];
let first=null;
const coord=(s,a)=>Array.isArray(a)?sourceCoord(s,...a):sourceCoord(s,a);
for(const [id,source,anchorTokens,displayTokens] of cases){
 const result=await annotatePython(source,python,scanText(source,"fixture.py"),"fixture.py");
 const bound=result.findings.flatMap((f,i)=>f.dataFlow?[{f,anchor:result.boundSourceSites?.find(s=>s.ordinal===i+1)}]:[]);
 const anchors=bound.map(({anchor})=>anchor?[anchor.line,anchor.column]:null).filter(Boolean).sort(cmp);
 const displays=bound.map(({f})=>[f.line,f.column??1]).sort(cmp);
 const expectedAnchors=anchorTokens.map(a=>coord(source,a)).sort(cmp);
 const expectedDisplay=displayTokens.map(a=>coord(source,a)).sort(cmp);
 const status=result.status==="parsed"&&bound.length===anchors.length&&
 JSON.stringify(anchors)===JSON.stringify(expectedAnchors)&&JSON.stringify(displays)===JSON.stringify(expectedDisplay)?"pass":"fail";
 rows.push({id,status,expectedAnchors,anchors,expectedDisplay,displays,parser:result.status});
 if(id==="PC-PY01")first={result,source};
}
const check=(id,fn)=>{try{fn();rows.push({id,status:"pass"});}catch{rows.push({id,status:"fail"});}};
const finding=first.result.findings.find(x=>x.dataFlow?.resolvedCallee==="hashlib.md5");
const sha=value=>createHash("sha256").update(value).digest("hex");
const src={repository:"fixture",path:"fixture.py",sourceSha256:sha(first.source),legacySourceBlob:"a".repeat(40)};
check("PC-ID01",()=>{
 const idx=indexDevelopmentCandidates([{source:src,findings:[finding]}]);
 assert.equal(idx.candidates[0].legacyCandidateId,sha(JSON.stringify([src.legacySourceBlob,finding.line,finding.column,finding.rule.name,finding.dataFlow.method])));
});
check("PC-ID02",()=>{
 const [a]=identifyFindings([finding],first.source);
 const review={findingId:a.id,evidenceHash:a.evidenceHash,evidenceScope:a.evidenceScope,decision:"accepted",reviewer:"fixture",reason:"fixture",reviewedAt:null};
 assert.equal(resolveFindingReview(a,review).decisionApplied,true);
 const [b]=identifyFindings([{...finding,dataFlow:{...finding.dataFlow,conditional:!finding.dataFlow.conditional}}],first.source);
 assert.equal(a.id,b.id);
 assert.equal(resolveFindingReview(b,review).status,"stale");
 assert.equal(resolveFindingReview(b,review).decisionApplied,false);
 assert.equal(resolveFindingReview(JSON.parse(JSON.stringify(a)),review).decisionApplied,false);
});
check("PC-ID03",()=>{
 const [a]=identifyPrivateFindings([finding]),[b]=identifyPrivateFindings([{...finding,column:finding.column+1}]);
 assert.notEqual(a.id,b.id);assert.notEqual(a.evidenceHash,b.evidenceHash);
});
const report=aggregateResults([finding],1);
check("PC-EXP01",()=>{
 const run=buildSarif(report).runs[0];
 assert.equal(run.columnKind,"utf16CodeUnits");
 assert.deepEqual(run.results[0].locations[0].physicalLocation.region,{startLine:finding.line,startColumn:finding.column});
 assert.equal(run.results[0].partialFingerprints.quantumSafeMatchId,finding.id);
});
check("PC-EXP02",()=>{
 for(const column of [undefined,0,-1,1.5,"12",Number.NaN,Number.MAX_SAFE_INTEGER+1]){
  const r=buildSarif(aggregateResults([{...finding,column}],1)).runs[0].results[0];
  assert.equal(r.locations[0].physicalLocation.region.startLine,finding.line);
  assert(!Object.hasOwn(r.locations[0].physicalLocation.region,"startColumn"));
 }
});
check("PC-EXP03",()=>{
 assert.equal(buildWebJson(report).findings[0].column,finding.column);
 assert.match(buildWebCsv(report).split("\n")[0],/"File","Line","Detected Algorithm"/);
 assert.ok(buildCbom(report).components.length>0);
});
console.log(JSON.stringify({version:1,fidelity:"native-cpython-ast-and-node-typestrip-projection",results:rows,summary:Object.fromEntries(["pass","fail"].map(s=>[s,rows.filter(r=>r.status===s).length]))}));
process.exitCode=rows.some(r=>r.status==="fail")?1:0;
