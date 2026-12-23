// Supplemental old-versus-new review evidence check; metadata-match never applies approval.
import {resolve,join} from "node:path";
import {pathToFileURL} from "node:url";
import {readFileSync} from "node:fs";
const root=resolve(process.argv[2]),python=process.argv[3],previous=process.argv[4]?JSON.parse(readFileSync(process.argv[4],"utf8")):null;
globalThis.__dirname=join(root,"src/lib");const get=n=>import(pathToFileURL(join(root,"src/lib",n)).href);
const {scanText}=await get("scanner.ts"),{annotatePython}=await get("python-source-context.ts"),{identifyFindings,identifyPrivateFindings,resolveFindingReview}=await get("cli-evidence.ts");
const fixtures=[
 ["PY09","from hashlib import md5 as f\nf(other.md5(data))\n"],
 ["PY10","from hashlib import md5 as f\nf('MD5')\n"],
 ["NEW01","import hashlib as h\na=h.new(data=other.sha1(data),name='sha1')\n"],
 ["NEW02","import hashlib as h\nselected='sha1';a=h.new(data=other.sha1(data),name=selected)\n"],
 ["HMAC01","import hmac,hashlib\na=hmac.new(key,msg='HMAC-MD5',digestmod=hashlib.md5)\n"],
];
const results=[];
for(const [id,src] of fixtures){
 const a=await annotatePython(src,python,scanText(src,"fixture.py"),"fixture.py");
 if(a.status!=="parsed")throw Error("parser failure");
 const source=identifyFindings(a.findings,src),metadata=identifyPrivateFindings(a.findings),i=a.findings.findIndex(f=>f.dataFlow);
 if(i<0)throw Error("bound finding missing");
 const record=(x)=>({findingId:x.id,evidenceHash:x.evidenceHash,evidenceScope:x.evidenceScope,decision:"accepted",reviewer:"synthetic",reason:"synthetic",reviewedAt:null});
 const row={id,oldSource:record(source[i]),oldMetadata:record(metadata[i])};
 if(previous){
  const prior=previous.results.find(x=>x.id===id);
  const prevS=source.find(x=>x.id===prior.oldSource.findingId),prevM=metadata.find(x=>x.id===prior.oldMetadata.findingId);
  const status=(candidate,old)=>candidate?resolveFindingReview(candidate,old):{status:"unmatched",decisionApplied:false};
  Object.assign(row,{sourceOldStatus:status(prevS,prior.oldSource).status,metadataOldStatus:status(prevM,prior.oldMetadata).status,
    sourceOldDecisionApplied:status(prevS,prior.oldSource).decisionApplied,metadataOldDecisionApplied:status(prevM,prior.oldMetadata).decisionApplied,
    newSourceDecisionApplied:resolveFindingReview(source[i],prior.oldSource).decisionApplied,newMetadataDecisionApplied:resolveFindingReview(metadata[i],prior.oldMetadata).decisionApplied});
  row.pass=!row.sourceOldDecisionApplied&&!row.metadataOldDecisionApplied&&!row.newSourceDecisionApplied&&!row.newMetadataDecisionApplied&&["stale","unmatched"].includes(row.sourceOldStatus)&&["stale","unmatched","scope-unknown","metadata-match"].includes(row.metadataOldStatus);
 }
 results.push(row);
}
console.log(JSON.stringify({version:1,results}));if(previous&&results.some(x=>!x.pass))process.exitCode=1;
