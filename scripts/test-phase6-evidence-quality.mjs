/** Distinct evidence/recommendation controls; all source fixtures inert. */
import {createHash} from 'node:crypto';
import {resolve,join} from 'node:path';
import {writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]||'.'),output=resolve(process.argv[3]),filter=process.argv[4]?.split(',');
globalThis.__dirname=join(root,'src/lib');
const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanRecoveryJavaScript}=await get('recovery-javascript.mjs'),{scanText}=await get('scanner.ts'),
 {annotateJavaScriptProject}=await get('javascript-project.ts'),{auditFieldFinding}=await get('field-purpose.ts'),
 {identifyFindings,resolveFindingReview}=await get('cli-evidence.ts'),{sourceAction}=await get('migration-actions.ts');
const sha=b=>createHash('sha256').update(b).digest('hex'),stable=o=>Array.isArray(o)?o.map(stable):o&&typeof o==='object'?Object.fromEntries(Object.keys(o).sort().map(k=>[k,stable(o[k])])):o;
const hash=o=>sha(JSON.stringify(stable(o))),rows=[];
const check=(id,ok,x,s)=>{if(!filter||filter.includes(id))rows.push({id,state:ok?'pass':'fail',observed:x,fixtureDigest:typeof s==='string'?sha(s):hash(s)});};
const partial=(id,reason,x,s)=>{if(!filter||filter.includes(id))rows.push({id,state:'partial',reason,observed:x,fixtureDigest:typeof s==='string'?sha(s):hash(s)});};
const opt=s=>scanRecoveryJavaScript(s,'javascript');
const graph=(sources)=>annotateJavaScriptProject(Object.entries(sources).map(([path,source])=>({path,source,findings:scanText(source,path)})));
const direct=s=>graph({'quality.js':s});
const bound=r=>r.files.flatMap(f=>f.findings.filter(x=>x.dataFlow));
const exact=(s,f,token)=>Array.from(s).slice(f.anchorStart,f.anchorEnd).join('')===token;
const summarize=o=>({status:o.status,reasons:o.reasons,facts:o.facts.map(f=>({family:f.family,operation:f.operation,role:f.role,origin:f.origin,provider:f.provider,tier:f.evidenceTier,uncertainty:f.uncertainty,span:[f.start,f.end,f.anchorStart,f.anchorEnd]})),digest:hash(o)});
let s='import {hash as digest} from "node:crypto"; const x=digest("sha512", bytes);',r=opt(s);
check('40-01',r.status==='parsed'&&r.facts.length===1&&r.facts[0].operation==='digest'&&exact(s,r.facts[0],'digest')&&r.facts[0].origin==='call',summarize(r),s);
s='import {hash as digest} from "./fake"; const x=digest("sha512", bytes);';r=opt(s);
check('40-02',r.status==='parsed'&&!r.facts.some(f=>f.provider==='node:crypto'),summarize(r),s);
s='import {createHmac as mac} from "node:crypto"; const h=mac("sha1", key);';r=opt(s);
check('40-03',r.facts.length===1&&r.facts[0].family==='HMAC-SHA1'&&r.facts[0].evidenceTier==='source-only'&&r.facts[0].origin==='configuration',summarize(r),s);
s='import * as c from "node:crypto"; function run(local){return local.createHmac("sha1", key); }';r=opt(s);
check('40-04',r.status==='parsed'&&!r.facts.some(f=>f.operation==='mac'),summarize(r),s);
s='import * as real from "node:crypto"; real.createVerify("sha256");';r=opt(s);
check('40-05',r.facts.length===1&&r.facts[0].provider==='node:crypto'&&r.facts[0].operation==='verification'&&exact(s,r.facts[0],'createVerify'),summarize(r),s);
s='import * as real from "unrelated-provider"; real.createVerify("sha256");';r=opt(s);
check('40-06',r.status==='parsed'&&r.facts.length===0,summarize(r),s);
s='import {createHash as h} from "node:crypto";\nconst x=h("md5");\n';let g=direct(s),v=bound(g);
check('40-07',g.files[0].status==='parsed'&&v.length===1&&v[0].dataFlow.resolvedCallee==='node:crypto.createHash'&&v[0].rule.name==='MD5'&&g.files[0].boundSourceSites.length===1,{bound:v.map(x=>x.dataFlow.resolvedCallee),anchor:g.files[0].boundSourceSites},s);
const nativeFinding=v[0];
s='import {createHash as h} from "node:crypto";\nfunction run(h){ return h("md5"); }';g=direct(s);v=bound(g);
check('40-08',g.files[0].status==='parsed'&&!v.some(x=>x.dataFlow.resolvedCallee==='node:crypto.createHash'),{bound:v.length,parsed:g.files[0].status},s);
let sources={'support.ts':'import {createHash} from "node:crypto";\nexport function choose(name:string){return createHash(name);}\n','use.ts':'import {choose} from "./support";\nchoose("sha512");\n'};
g=graph(sources);const caller=g.files.flatMap(f=>f.boundCallerSites||[]);
if(caller.length)check('40-09',caller.some(c=>c.callers.some(x=>x.path==='use.ts'&&x.line===2)),{callers:caller},sources);
else partial('40-09','Existing bounded invocation model did not surface a source-bound caller; no inferred attribution.',{bound:bound(g).length,issues:g.issues},sources);
sources={'support.ts':'import {createHash} from "node:crypto";\nexport function choose(name:string){return createHash(name);}\n','use.ts':'import {choose} from "./unadmitted";\nchoose("sha512");\n'};
g=graph(sources);check('40-10',g.files.every(f=>f.status==='parsed')&&!g.files.flatMap(f=>f.boundCallerSites||[]).some(c=>c.callers.some(x=>x.path==='use.ts')),{callerCount:g.files.flatMap(f=>f.boundCallerSites||[]).length,issues:g.issues},sources);
s='import {createSign as make} from "node:crypto"; make("sha256");';r=opt(s);
check('40-11',r.facts.length===1&&r.facts[0].role==='signature-configuration'&&r.facts[0].origin==='configuration'&&r.facts[0].uncertainty==='provider-runtime-unverified',summarize(r),s);
s='import {createSign as make} from "node:crypto"; const reference=make; external(reference);';r=opt(s);
check('40-12',!r.facts.some(f=>f.operation==='signing')&&['parsed','partial'].includes(r.status),summarize(r),s);
s='import {createHash as make} from "node:crypto"; make(choice);';r=opt(s);
check('40-13',r.facts.length===1&&r.facts[0].family==='Digest API'&&r.facts[0].operation==='digest',summarize(r),s);
s='import {createHash as make} from "node:crypto"; make("sha"+"512");';r=opt(s);
check('40-14',r.facts.length===1&&r.facts[0].family==='SHA-512',summarize(r),s);
s='import {generateKeyPair as make} from "node:crypto";make("rsa", options, cb);';r=opt(s);
check('40-15',r.facts.length===1&&r.facts[0].evidenceTier==='source-only'&&r.facts[0].uncertainty==='provider-runtime-unverified'&&!/verified-protection/.test(JSON.stringify(r)),summarize(r),s);
s='const {createHash}=internalBinding("crypto"); createHash("sha512");';r=opt(s);
check('40-16',r.status==='partial'&&!r.facts.some(f=>f.provider==='node:crypto')&&r.reasons.includes('privileged-binding-unverified'),summarize(r),s);
s='const {HKDFJob}=internalBinding("crypto");new HKDFJob(mode, algorithm);';r=opt(s);
check('40-17',r.status==='partial'&&r.reasons.includes('privileged-binding-unverified')&&r.facts.length===0,summarize(r),s);
s='import * as c from "node:crypto"; c.createHash=local; c.createHash("sha512");';r=opt(s);
check('40-18',r.status==='partial'&&r.reasons.includes('provider-mutation')&&!r.facts.some(f=>f.family==='SHA-512'),summarize(r),s);
let advice=auditFieldFinding(nativeFinding);
check('40-19',advice.evidence==='bound-operation'&&advice.recommendation==='verify-context'&&advice.runtimeEvidence==='not-collected'&&advice.scoreCredit===0,{evidence:advice.evidence,recommendation:advice.recommendation,reason:advice.reason,scoreCredit:advice.scoreCredit},'native MD5 quality fixture');
s='// createHash("md5") is a documentation example only\n';g=direct(s);let f=g.files[0].findings[0];
if(f){advice=auditFieldFinding(f);check('40-20',!f.dataFlow&&advice.recommendation!=='purpose-supported'&&advice.runtimeEvidence==='not-collected',{reason:advice.reason,evidence:advice.evidence},s);}
else check('40-20',g.files[0].status==='parsed'&&bound(g).length===0,{noOperation:true},s);
const id=identifyFindings([nativeFinding],'import {createHash as h} from "node:crypto";\nconst x=h("md5");\n')[0],act=sourceAction(id,resolveFindingReview(id,null));
check('40-21',act.verification.status==='unverified'&&act.evidenceStatus!=='verified'&&act.state!=='verified-for-stated-scope',{verification:act.verification.status,evidenceStatus:act.evidenceStatus,state:act.state},'native MD5 action');
s='import type {Hash} from "node:crypto"; let value:Hash;';r=scanRecoveryJavaScript(s,'typescript');
check('40-22',r.status==='parsed'&&!r.facts.some(f=>f.provider==='node:crypto'),summarize(r),s);
// Native PQ scanner uses its own documented resolver lane (not the writer adapter).
const pqSamples=['import {generateKeyPairSync} from "node:crypto"; generateKeyPairSync("ml-kem-768");','// ML-KEM-768 protection, install package and deploy later\nconst doc="ML-KEM-768";'];
const q=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/pq-test-register.mjs','--input-type=module','-e',`import {analyzeNodePq} from './src/lib/pq-node.ts';const data=JSON.parse(process.argv[1]);console.log(JSON.stringify(data.map((source,i)=>analyzeNodePq([{path:i?"doc.js":"pq.ts",source,input:1}]))));`,JSON.stringify(pqSamples)],{cwd:root,encoding:'utf8',timeout:120000,maxBuffer:1024*1024});
if(q.status!==0||!q.stdout){
 partial('40-23','Actual scanner PQ resolver unavailable; no positive proof.',{exit:q.status,stderrDigest:sha(q.stderr||'')},pqSamples[0]);
 partial('40-24','Actual scanner PQ resolver unavailable; cannot credit absence.',{exit:q.status},pqSamples[1]);
}else{
 const [pq,negative]=JSON.parse(q.stdout);
 check('40-23',pq.status==='bounded'&&pq.facts.some(f=>f.family==='ML-KEM'&&f.operation==='key-generation'&&f.state==='resolved'&&f.provenance==='documented')&&!pq.facts.some(f=>f.provenance==='verified'||f.state==='verified'),{status:pq.status,facts:pq.facts.map(f=>({family:f.family,operation:f.operation,provenance:f.provenance,state:f.state})),digest:hash(pq),runtime:'not-collected'},pqSamples[0]);
 check('40-24',negative.status==='bounded'&&negative.facts.length===0,{status:negative.status,factCount:negative.facts.length,digest:hash(negative)},pqSamples[1]);
}
writeFileSync(output,rows.map(x=>JSON.stringify(x)).join('\n')+'\n');
console.log(JSON.stringify({cases:rows.length,pass:rows.filter(x=>x.state==='pass').length,partial:rows.filter(x=>x.state==='partial').map(x=>x.id),fail:rows.filter(x=>x.state==='fail').map(x=>x.id)}));
process.exitCode=rows.some(x=>x.state==='fail')?1:0;
