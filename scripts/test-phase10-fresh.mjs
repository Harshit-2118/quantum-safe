/** Sealed native optional inventory, ordinary caller diagnostics. Inert source only. */
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,sealPath,outPath,selection='all']=process.argv.slice(2);
const root=resolve(rootPath),sha=x=>createHash('sha256').update(x).digest('hex');
const buf=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));
if(sha(buf)!==seal.files['tests/xxl/phase10-fresh.json'])throw Error('fixture seal mismatch');
const all=JSON.parse(buf);if(all.length!==1024||new Set(all.map(x=>x.id)).size!==1024)throw Error('fixture count');
const cases=all.filter(c=>selection==='all'||selection==='reserved'&&c.split.startsWith('reserved-')||selection===c.split||selection.split(',').includes(c.id));
if(!cases.length)throw Error('empty case selection');
const load=m=>import(pathToFileURL(resolve(root,'src/lib',m)));
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject}=await load('javascript-project.ts');
const keys=['start','end','provider','family','operation','role','origin','evidenceTier'];
const generic=new Set(['Digest API','HMAC','Signature API','KDF API','Key API','Crypto API','unknown']);
const result=[];
function observe(report,c,mode){
 const f=report.files.find(x=>x.path===c.target);
 const facts=f?.facts??[];
 const same=e=>facts.filter(x=>x.start===e.start&&x.end===e.end),inside=e=>facts.filter(x=>x.start<e.end&&x.end>e.start);
 const exact=e=>same(e).filter(x=>keys.every(k=>x[k]===e[k]));
 const target=exact(c.expected),sentinel=exact(c.sentinel),neighbor=c.neighbor?exact(c.neighbor):[];
 const eligible=mode==='project'||c.isolatedEligible, targetShouldExist=c.state==='positive'&&eligible;
 const other=same(c.expected).filter(x=>!keys.every(k=>x[k]===c.expected[k]));
 const conflict=other.filter(x=>keys.some(k=>k!=='family'&&x[k]!==c.expected[k])||!generic.has(x.family));
 const wrong=targetShouldExist?conflict.map(x=>keys.filter(k=>x[k]!==c.expected[k])):inside(c.expected).map(x=>[x.provider,x.family,x.operation,x.role,x.origin]);
 return {status:f?.status??'absent',reasons:f?.reasons??[],eligible,target:target.length,sentinel:sentinel.length,
   neighbor:c.neighbor?neighbor.length:null,neighborRequired:!!c.neighbor&&eligible,
   wrong,underspecified:targetShouldExist?other.length-conflict.length:0,facts:facts.length,
   reportDigest:sha(JSON.stringify(report)),restrictedDigest:sha(JSON.stringify(restrictRecoveryReport(report)))};
}
function point(source,line,column){
 const starts=[0];for(const m of source.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);
 return [...source.slice(0,(starts[line-1]??NaN)+column-1)].length;
}
function ordinary(inputs,c){
 const r=annotateJavaScriptProject(inputs.map(e=>({path:e.path,source:e.source,findings:scanText(e.source,e.path)})));
 const f=r.files.find(x=>x.path===c.target),src=c.files[c.target];
 const matched=(f?.boundSourceSites??[]).filter(s=>{const p=point(src,s.line,s.column);return p>=c.expected.start&&p<c.expected.end;});
 const definite=matched.filter(s=>{const callee=f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee??'';return typeof callee==='string'&&(/^(?:node:crypto|crypto\.|webcrypto\.)/).test(callee);});
 const callers=definite.flatMap(s=>f.boundCallerSites?.find(x=>x.ordinal===s.ordinal)?.callers??[]);
 const unique=c.callerTruth.kind==='unique-lexical',callSpan=c.callerTruth.span;
 const callMatches=x=>unique&&(x.path??c.target)===c.target&&point(src,x.line,x.column)>=callSpan.start&&point(src,x.line,x.column)<callSpan.end;
 return {status:f?.status??'absent',bound:matched.length,definiteOwner: definite.length,
  providerAtStart:definite.filter(s=>point(src,s.line,s.column)===c.expected.start).length,
  calleeTaxonomy:definite.map(s=>f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee??null),
  callerExpected:c.callerTruth.kind,callerLinks:callers.length,callerExact:callers.filter(callMatches).length,
  callerWrong:callers.filter(x=>!callMatches(x)).length,wrongTarget:c.state==='adverse'&&definite.length>0,
  reportDigest:sha(JSON.stringify(r))};
}
const benign=r=>r.status==='parsed'||r.status==='partial'&&r.reasons.every(x=>x==='project-cross-file-authority-bounded');
for(const c of cases){
 const inputs=Object.entries(c.files).map(([path,source],i)=>{if(sha(source)!==c.hashes[path])throw Error('source digest');return{id:c.id+'-'+i,path,group:c.id,source}});
 let project,isolated,ord;
 try{
   project=observe(await collectRecoveryFacts(inputs,{mode:'project'}),c,'project');
   isolated=observe(await collectRecoveryFacts(inputs.filter(e=>e.path===c.target),{mode:'isolated'}),c,'isolated');
 }catch(e){project={status:'exception',error:e.name};isolated=project;}
 try{ord=ordinary(inputs,c);}catch(e){ord={status:'exception',error:e.name};}
 let state='pass',reason=c.state==='positive'?'exact project target and controls':'no definite adverse target and exact controls';
 if(['exception','unavailable','absent','unsupported','rejected'].includes(project.status)){state='blocked';reason='native source inventory unavailable/rejected';}
 else if(project.wrong.length||isolated.wrong?.length||ord.wrongTarget||ord.callerWrong){state='fail';reason='unsupported definite provider/family/role or caller at sealed target';}
 else if(project.sentinel!==1||isolated.sentinel!==1||project.neighborRequired&&project.neighbor!==1){state='partial';reason='unrelated positive/neighbor witness absent or duplicate';}
 else if(c.state==='positive'&&project.target!==1){state='fail';reason='eligible exact target missing or duplicate';}
 else if(c.state==='adverse'&&!benign(project)&&!benign(isolated)){state='partial';reason='withheld target on incomplete native route, not established clean abstention';}
 result.push({id:c.id,pair:c.pair,caseDigest:sha(JSON.stringify(c)),truth:c.state,adverseKind:c.adverseKind,language:c.language,
   role:c.role,structure:c.structure,transform:c.transform,split:c.split,callerTruth:c.callerTruth.kind,isolatedEligible:c.isolatedEligible,
   project,isolated,ordinary:ord,state,reason});
}
writeFileSync(outPath,result.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
function count(a,k){return Object.fromEntries([...new Set(a.map(x=>x[k]))].map(s=>[s,a.filter(x=>x[k]===s).length]));}
function sum(r,p){return r.filter(p).length;}
const pos=result.filter(r=>r.truth==='positive'),adv=result.filter(r=>r.truth==='adverse');
console.log(JSON.stringify({cases:result.length,states:count(result,'state'),splits:count(result,'split'),
  projectEligible:pos.length,projectExact:sum(pos,r=>r.project.target===1),isolatedEligible:sum(pos,r=>r.isolatedEligible),isolatedExact:sum(pos,r=>r.isolatedEligible&&r.isolated.target===1),
  adverse:adv.length,adverseWrong:sum(adv,r=>r.project.wrong?.length||r.isolated.wrong?.length||r.ordinary.wrongTarget),
  wrongCaller:sum(result,r=>r.ordinary.callerWrong),sentinel:sum(result,r=>r.project.sentinel===1&&r.isolated.sentinel===1)}));
if(result.some(r=>r.state!=='pass'))process.exitCode=1;
