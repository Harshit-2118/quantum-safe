// Deterministic synthetic comparisons, not scanner measurements.
import {readFileSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import {resolve} from "node:path";
const dir=fileURLToPath(new URL("../tests/review-desk/examples/",import.meta.url));
const measured=JSON.parse(readFileSync(resolve(dir,"jwt-measured.json"),"utf8"));
const clone=()=>structuredClone(measured);
const jwt=r=>r.sections.find(s=>s.family==="python-jwt");
const tls=r=>r.sections.find(s=>s.family==="python-tls");
function omit(s){s.status="insufficient-evidence";s.beforeCoverage=s.afterCoverage="unavailable";s.rows=[];s.siteChanges=[];}
function unchanged(s){s.status="comparable-distribution-unchanged";s.rows=s.rows.filter(row=>row.after).map(row=>({...row,before:row.after,delta:0}));s.siteChanges=[];}
function aggregate(r,reasons){const i=r.inventory;i.mode="aggregate";i.reasons=reasons;i.counts={appeared:0,changedEvidence:0,metadataChanged:0,metadataMatch:0,noLongerObserved:0,persisted:0,unmatchedAfter:i.after.observations,unmatchedBefore:i.before.observations};}
const cases=[];
function add(id,label,report,oracle){cases.push({id,label,origin:id==="jwt-measured"?"provided-measured":"synthetic",report,oracle});}
add("jwt-measured","Provided measured JWT change", measured,{observations:[1,1],changedSections:["python-jwt"],nonzeroRows:2,siteChanges:0,limitations:["No paired sites","TLS unavailable"],forbidden:["Verified runtime behavior","Confirmed fix"]});
{
 const r=clone();r.sections.forEach(omit);r.inventory.before.observations=r.inventory.after.observations=0;r.inventory.before.algorithms=r.inventory.after.algorithms=0;aggregate(r,["opaque-metadata-identity"]);
 Object.assign(tls(r),{beforeCoverage:"complete",afterCoverage:"complete",status:"observed-distribution-changed",rows:[{provider:"python.requests.request",operation:"client",context:"same-file-invocation:high",setting:"trust-chain",value:"disabled",before:1,after:0,delta:-1},{provider:"python.requests.request",operation:"client",context:"same-file-invocation:high",setting:"trust-chain",value:"enabled",before:0,after:1,delta:1}]});
 add("tls-aggregate","Synthetic aggregate TLS change",r,{observations:[0,0],changedSections:["python-tls"],nonzeroRows:2,siteChanges:0,limitations:["Aggregate only","No runtime negotiation"],forbidden:["Zero TLS settings","Confirmed fix"]});
}
{
 const r=clone();r.inventory.after.incomplete=true;aggregate(r,["partial-after","coverage-lost"]);r.sections.forEach(omit);
 const s=jwt(r);s.beforeCoverage="complete";s.afterCoverage="partial";s.status="coverage-changed";s.rows=jwt(measured).rows.map(row=>({...row,delta:null}));
 add("coverage-loss","Synthetic coverage loss",r,{observations:[1,1],changedSections:[],nonzeroRows:0,siteChanges:0,limitations:["Coverage changed","No directional inference"],forbidden:["Improvement","Regression confirmed"]});
}
{
 const r=clone();aggregate(r,["restricted-input"]);r.sections.forEach(omit);
 add("restricted","Synthetic restricted result",r,{observations:[1,1],changedSections:[],nonzeroRows:0,siteChanges:0,limitations:["Restricted","Details unavailable"],forbidden:["Matched sites","Claim checks enabled"]});
}
{
 const r=clone();r.sections.forEach(omit);const s=tls(r);s.beforeCoverage=s.afterCoverage="complete";s.status="comparable-distribution-unchanged";s.rows=[{provider:"python.requests.request",operation:"client",context:"direct-or-uncalled:conditional",setting:"trust-chain",value:"unknown",before:1,after:1,delta:0}];
 add("unknowns","Synthetic unknown policy",r,{observations:[1,1],changedSections:[],nonzeroRows:0,siteChanges:0,limitations:["Unknown trust-chain","Direct or uncalled"],forbidden:["Trust disabled","Connection tested"]});
}
{
 const r=clone();unchanged(jwt(r));r.inventory.counts.changedEvidence=0;r.inventory.counts.persisted=1;
 add("no-change","Synthetic no distribution change",r,{observations:[1,1],changedSections:[],nonzeroRows:0,siteChanges:0,limitations:["Only measured distribution","Unavailable families"],forbidden:["All code unchanged"]});
}
{
 const r=clone();r.sections.forEach(omit);r.inventory.before.observations=r.inventory.after.observations=2;r.inventory.counts.changedEvidence=2;
 const s=jwt(r);Object.assign(s,{status:"comparable-distribution-unchanged",beforeCoverage:"complete",afterCoverage:"complete",rows:["disabled","enabled"].map(value=>({provider:"pyjwt",operation:"token-decoding",context:"explicit-arguments",setting:"verify-signature",value,before:1,after:1,delta:0})),siteChanges:[{provider:"pyjwt",operation:"token-decoding",context:"explicit-arguments",setting:"verify-signature",beforeValue:"disabled",afterValue:"enabled",count:1},{provider:"pyjwt",operation:"token-decoding",context:"explicit-arguments",setting:"verify-signature",beforeValue:"enabled",afterValue:"disabled",count:1}]});
 add("caller-swaps","Synthetic swapped callers",r,{observations:[2,2],changedSections:[],nonzeroRows:0,siteChanges:2,limitations:["Identical distributions","Two distinct paired transitions"],forbidden:["No policy changes","Improvement confirmed"]});
}
const viewOracle={
 "jwt-measured":{heading:"Inventory count unchanged; measured policy distributions differ.",family:"python-jwt",rows:15,changesOnlyRows:2,changesOnlySiteRows:0},
 "tls-aggregate":{heading:"Inventory count unchanged; measured policy distributions differ.",family:"python-tls",rows:2,changesOnlyRows:2,changesOnlySiteRows:0},
 "coverage-loss":{heading:"No comparable policy sections. No direction can be inferred.",family:"python-jwt",rows:15,changesOnlyRows:15,changesOnlySiteRows:0},
 "restricted":{heading:"Restricted comparison: detailed policy evidence is not available.",family:"python-jwt",rows:0,changesOnlyRows:0,changesOnlySiteRows:0},
 "unknowns":{heading:"Inventory count unchanged; no measured distribution difference in comparable families.",family:"python-tls",rows:1,changesOnlyRows:0,changesOnlySiteRows:0},
 "no-change":{heading:"Inventory count unchanged; no measured distribution difference in comparable families.",family:"python-jwt",rows:14,changesOnlyRows:0,changesOnlySiteRows:0},
 "caller-swaps":{heading:"Measured distributions unchanged; explicit paired transitions differ.",family:"python-jwt",rows:2,changesOnlyRows:0,changesOnlySiteRows:2}
};
for(const c of cases)Object.assign(c.oracle,viewOracle[c.id]);
for(const {id,report} of cases) if(id!=="jwt-measured") writeFileSync(resolve(dir,id+".json"),JSON.stringify(report,null,2)+"\n");
writeFileSync(resolve(dir,"index.json"),JSON.stringify(cases.map(({report,...meta})=>meta),null,2)+"\n");
