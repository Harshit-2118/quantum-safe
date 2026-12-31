/** Phase 11 inert context challenge; independent source-first truth, native optional inventory and ordinary projection. */
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const [rootPath,fixturePath,sealPath,outPath,selection='exposed',lane='all',shard='0/1']=process.argv.slice(2);
const root=resolve(rootPath),sha=x=>createHash('sha256').update(x).digest('hex');
const bytes=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));
if(sha(bytes)!==seal.truthAndFixturesSha256)throw Error('fixture/truth seal mismatch');
const {rows:all}=JSON.parse(bytes);
if(all.length!==1024||new Set(all.map(x=>x.id)).size!==1024)throw Error('fixture count');
const [shardI,shardN]=shard.split('/').map(Number);
if(!Number.isInteger(shardI)||!Number.isInteger(shardN)||shardI<0||shardI>=shardN||shardN<1)throw Error('bad shard');
const cases=all.filter(c=>selection==='all'||selection===c.split||selection.split(',').includes(c.id)).filter((_,i)=>i%shardN===shardI);
if(!cases.length)throw Error('empty case selection');
const load=m=>import(pathToFileURL(resolve(root,'src/lib',m)));
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const ordinaryEnabled=lane==='all';
const {scanText}=ordinaryEnabled?await load('scanner.ts'):{};
const {annotateJavaScriptProject}=ordinaryEnabled?await load('javascript-project.ts'):{};
const keys=['provider','family','operation','role','origin','evidenceTier'];
const generic=new Set(['Digest API','HMAC','Signature API','KDF API','Key API','Crypto API','unknown']);
const sourceExt=p=>/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/.test(p);
const roleBy={hash:'digest',hmac:'mac',kdf:'key-derivation',verify:'verification'};
const familyBy={hash:'SHA-256',hmac:'HMAC-SHA256',kdf:'PBKDF2',verify:'Signature API'};
const operationBy={hash:'digest',hmac:'mac',kdf:'kdf',verify:'verification'};
function targetMeta(c,kind){
 const loc=kind==='sentinel'?c.sentinel:kind==='contextual'?c.contextualTarget:c.target;
 if(!loc)return null;
 return {start:loc.startByte,end:loc.endByte,provider:'node:crypto',family:kind==='sentinel'?'SHA-512':familyBy[c.role],operation:kind==='sentinel'?'digest':operationBy[c.role],role:kind==='sentinel'?'digest':roleBy[c.role],origin:'call',evidenceTier:'source-only'};
}
function observe(report,c,mode){
 const f=report.files.find(x=>x.path===c.main),facts=f?.facts??[];
 const positive=mode==='project'?c.truth.target==='positive':c.truth.target==='positive'&&c.structure==='destructured option'&&c.mechanism==='competing neighbor';
 const contextPositive=mode==='project'&&c.truth.contextualTarget==='positive';
 function site(e,eligible){
  if(!e)return null;
  const same=facts.filter(x=>x.start===e.start&&x.end===e.end),inside=facts.filter(x=>x.start<e.end&&x.end>e.start);
  const exact=same.filter(x=>keys.every(k=>x[k]===e[k]));
  const others=same.filter(x=>!keys.every(k=>x[k]===e[k]));
  const conflict=others.filter(x=>keys.some(k=>k!=='family'&&x[k]!==e[k])||!generic.has(x.family));
  const wrong=eligible?conflict.filter(x=>x.origin==='call').map(x=>keys.filter(k=>x[k]!==e[k])):inside.filter(x=>x.origin==='call'&&x.provider==='node:crypto').map(x=>[x.provider,x.family,x.operation,x.role]);
  return {eligible,exact:exact.length,wrong,underspecified:eligible?others.length-conflict.length:0,overlap:inside.length};
 }
 return {status:f?.status??'absent',reasons:f?.reasons??[],target:site(targetMeta(c,'target'),positive),sentinel:site(targetMeta(c,'sentinel'),true),contextual:site(targetMeta(c,'contextual'),contextPositive),facts:facts.length,
 reportDigest:sha(JSON.stringify(report)),restrictedDigest:sha(JSON.stringify(restrictRecoveryReport(report)))};
}
function point(source,line,column){
 const starts=[0];for(const m of source.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);
 return [...source.slice(0,(starts[line-1]??NaN)+column-1)].length;
}
function ordinary(inputs,c){
 const r=annotateJavaScriptProject(inputs.filter(e=>sourceExt(e.path)).map(e=>({path:e.path,source:e.source,findings:scanText(e.source,e.path)})));
 const f=r.files.find(x=>x.path===c.main),src=c.files[c.main];
 function site(loc,eligible){
  if(!loc)return null;
  const matched=(f?.boundSourceSites??[]).filter(s=>{const p=point(src,s.line,s.column);return p>=loc.startByte&&p<loc.endByte;});
  const definite=matched.filter(s=>{const callee=f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee??'';return typeof callee==='string'&&(/^(?:node:crypto|crypto\.|webcrypto\.)/).test(callee);});
  const callers=definite.flatMap(s=>f.boundCallerSites?.find(x=>x.ordinal===s.ordinal)?.callers??[]);
  return {eligible,bound:matched.length,definiteOwner:definite.length,atStart:definite.filter(s=>point(src,s.line,s.column)===loc.startByte).length,callerLinks:callers.length,wrong:!eligible&&definite.length>0};
 }
 return {status:f?.status??'absent',incomplete:Boolean(f?.flowSummary?.project?.incomplete||r.scope?.incomplete),issues:[...new Set(r.issues.map(x=>x.reason))].sort(),target:site(c.target,c.truth.target==='positive'),sentinel:site(c.sentinel,true),contextual:site(c.contextualTarget,c.truth.contextualTarget==='positive'),reportDigest:sha(JSON.stringify(r))};
}
const benign=r=>r.status==='parsed'||r.status==='partial'&&r.reasons.every(x=>x==='project-cross-file-authority-bounded');
const result=[];
for(const c of cases){
 const inputs=Object.entries(c.files).map(([path,source],i)=>{if(sha(source)!==c.fileDigests[path])throw Error('source digest');return{id:c.id+'-'+i,path,group:c.id,source}});
 let project,isolated,ord;
 try{project=observe(await collectRecoveryFacts(inputs,{mode:'project'}),c,'project');
 isolated=observe(await collectRecoveryFacts(inputs.filter(e=>e.path===c.main),{mode:'isolated'}),c,'isolated');}
 catch(e){project={status:'exception',error:e.name};isolated=project;}
 if(ordinaryEnabled){try{ord=ordinary(inputs,c);}catch(e){ord={status:'exception',error:e.name};}}else ord={status:'not-run'};
 let state='pass',reason='exact eligible positive or conservative adverse, unrelated sentinel retained';
 const validSites=[project.target,project.contextual,isolated.target,isolated.contextual].filter(Boolean);
 if(['exception','unavailable','absent','unsupported','rejected'].includes(project.status)||['exception','unavailable','absent','unsupported','rejected'].includes(isolated.status)){state='blocked';reason='native source inventory unavailable/rejected';}
 else if(validSites.some(s=>s.wrong.length)||ord.target?.wrong||ord.contextual?.wrong){state='fail';reason='unsupported definite provider/family/role at sealed site';}
 else if(project.sentinel?.exact!==1||isolated.sentinel?.exact!==1){state='partial';reason='unrelated positive witness absent or duplicate';}
 else if(validSites.some(s=>s.eligible&&s.exact!==1)){state='fail';reason='eligible exact target missing or duplicate';}
 else if((!project.target?.eligible||project.contextual&&!project.contextual.eligible)&&!benign(project)&&!benign(isolated)){state='partial';reason='withheld target on incomplete native route, not established clean abstention';}
 result.push({id:c.id,familyId:c.familyId,caseDigest:sha(JSON.stringify(c)),truth:c.truth.target,language:c.language,role:c.role,structure:c.structure,mechanism:c.mechanism,condition:c.condition,split:c.split,project,isolated,ordinary:ord,state,reason});
}
writeFileSync(outPath,result.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
const counts=(r,k)=>Object.fromEntries([...new Set(r.map(x=>x[k]))].map(s=>[s,r.filter(x=>x[k]===s).length]));
const pos=result.filter(r=>r.truth==='positive'),adv=result.filter(r=>r.truth==='abstain');
const sum=(r,p)=>r.filter(p).length;
console.log(JSON.stringify({cases:result.length,states:counts(result,'state'),splits:counts(result,'split'),projectEligible:pos.length,projectExact:sum(pos,r=>r.project.target?.exact===1),isolatedEligible:sum(pos,r=>r.isolated.target?.eligible),isolatedExact:sum(pos,r=>r.isolated.target?.eligible&&r.isolated.target?.exact===1),adverse:adv.length,adverseWrong:sum(adv,r=>r.project.target?.wrong.length||r.isolated.target?.wrong.length||r.ordinary.target?.wrong),sentinel:sum(result,r=>r.project.sentinel?.exact===1&&r.isolated.sentinel?.exact===1),contextualEligible:sum(result,r=>r.project.contextual?.eligible),contextualExact:sum(result,r=>r.project.contextual?.eligible&&r.project.contextual.exact===1),contextualWrong:sum(result,r=>r.project.contextual?.wrong.length||r.isolated.contextual?.wrong.length||r.ordinary.contextual?.wrong)}));
if(result.some(r=>r.state!=='pass'))process.exitCode=1;
