// Test-only Node adapter probing the scanner-owned Python bootstraps with inert
// source. Fault wrappers mutate genuine worker responses; no target is run.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
const [root,python,scratch,target,...selected]=process.argv.slice(2);
const enabled=id=>!selected.length||selected.includes(id);
const lib=async name=>import(pathToFileURL(join(root,'src/lib',name+'.ts')).href);
const {annotatePython,annotatePythonProject}=await lib('python-source-context');
const {scanText}=await lib('scanner');
const {identifyFindings,identifyPrivateFindings,resolveFindingReview,digest}=await lib('cli-evidence');
const {sourceAction}=await lib('migration-actions');
const sha=x=>createHash('sha256').update(x).digest('hex');
const digestResult=x=>sha(JSON.stringify(x)); // full ordered private synthetic result, never emitted
const record=[];
const check=async(id,fn)=>{
 if(!enabled(id))return;
 try { const observed=await fn();assert(observed);record.push({id,state:'pass',observed}); }
 catch(e){record.push({id,state:'fail',observed:{exception:e?.name??'Error'}})}
};
const SECRET_A='P5SYNTHETIC_A_PRIVATE_271',SECRET_B='P5SYNTHETIC_B_PRIVATE_271';
const path='unit.py';
const source='from hashlib import sha512 as make\nresult = make(b"'+SECRET_A+'")\n';
const altered=source.replace(SECRET_A,SECRET_B);
const scan=(s,exe=python,name=path)=>annotatePython(s,exe,scanText(s,name),name);
const files=sources=>Object.entries(sources).map(([path,source])=>({path,source,findings:scanText(source,path)}));
const project=(sources,exe=python,bounded=false)=>annotatePythonProject(files(sources),exe,false,bounded,'auto',bounded);
const provider={'provider.py':'from hashlib import sha512 as make\n','consumer.py':'from provider import make\nresult = make(b"x")\n'};
const bound=(r,line=2)=>r.findings.filter(f=>f.line===line&&f.dataFlow?.resolvedCallee==='hashlib.sha512');
const logs=mode=>{const p=join(scratch,'witness-'+mode+'.jsonl'); return existsSync(p)?readFileSync(p,'utf8').trim().split('\n').filter(Boolean).map(JSON.parse):[]};
const exe=mode=>join(scratch,mode);
const memo=new Map();
const initial=async()=>{if(!memo.has('good'))memo.set('good',await scan(source,exe('observe'))); return memo.get('good')};
const timeoutResult=async()=>{if(!memo.has('timeout')){const start=performance.now();const r=await scan(source,exe('timeout'));memo.set('timeout',{r,ms:performance.now()-start})}return memo.get('timeout')};
await check('15-01',async()=>{const r=await initial();assert.equal(r.status,'parsed');assert.equal(bound(r).length,1);assert.equal(r.findings.find(f=>f.dataFlow?.resolvedCallee==='hashlib.sha512')?.column,10);return {status:r.status,bound:1,sha256:digestResult(r)}});
await check('15-02',async()=>{const r=await project(provider,exe('observe'));assert.equal(r.summary.status,'parsed');assert.equal(r.summary.modules,2);assert.equal(bound(r.files.find(f=>f.path==='consumer.py')).length,1);return {status:r.summary.status,modules:r.summary.modules,consumerBound:1,sha256:digestResult(r)}});
await check('15-03',async()=>{const prev=logs('observe').length;const r=await project({},exe('observe'));assert.equal(r.summary.status,'parsed');assert.equal(r.summary.modules,0);assert.equal(r.files.length,0);assert.equal(logs('observe').length,prev);return {status:r.summary.status,modules:0,workerCalls:0,sha256:digestResult(r)}});
await check('15-04',async()=>{const r=await scan('def malformed(');assert.equal(r.status,'parse-error');const q=await project(provider,exe('bad-request'),true);assert(q.files.every(f=>f.status==='parser-unavailable' && !f.findings.some(x=>x.dataFlow)));assert(logs('bad-request').some(x=>x.mutatedRequest&&x.childExit!==0));return {syntaxStatus:r.status,malformedEnvelopeRejected:true,workerExitNonzero:true,sha256:digestResult(q)}});
await check('15-05',async()=>{const prev=logs('observe').length;const r=await scan('#'+'x'.repeat(1024*1024),exe('observe'));assert.equal(r.status,'size-limit');assert.equal(logs('observe').length,prev);return {status:r.status,sourceBytes:1024*1024+1,workerCalls:0}});
await check('15-06',async()=>{const r=await project(provider,exe('wrong-id'),true);assert(r.files.every(f=>f.status==='parser-unavailable'&&!f.findings.some(x=>x.dataFlow)));assert(logs('wrong-id').some(x=>x.mutatedResponse&&x.childExit===0&&x.batchItems===2));return {statuses:r.files.map(f=>f.status),genuineMutatedBatch:true,batchItems:2,sha256:digestResult(r)}});
for(const [id,mode] of [['15-07','extra'],['15-08','truncated']]){
 await check(id,async()=>{const r=await scan(source,exe(mode));assert.equal(r.status,'parser-unavailable');assert(!r.findings.some(f=>f.dataFlow));assert(logs(mode).some(x=>x.mutatedResponse&&x.childExit===0));return {status:r.status,bound:0,mutatedGenuineOutput:true,sha256:digestResult(r)}});
}
await check('15-09',async()=>{const {r,ms}=await timeoutResult();assert.equal(r.status,'parser-unavailable');assert(!r.findings.some(f=>f.dataFlow));assert(ms>=4000&&ms<12000);return {status:r.status,bound:0,deadlineObserved:true,sha256:digestResult(r)}});
await check('15-10',async()=>{const r=await scan(source,join(scratch,'missing-python'));assert.equal(r.status,'parser-unavailable');assert(!r.findings.some(f=>f.dataFlow));return {status:r.status,bound:0,sha256:digestResult(r)}});
await check('15-11',async()=>{const a=await initial();const f=await scan(source,exe('truncated'));assert.equal(f.status,'parser-unavailable');const b=await scan(source,exe('observe'));assert.equal(b.status,'parsed');assert.equal(digestResult(a),digestResult(b));return {recovered:true,stableDigest:true,sha256:digestResult(b)}});
await check('19-01',async()=>{const s=readFileSync(join(target,'import-canary.py'),'utf8');const r=await scan(s,exe('observe'),'import-canary.py');assert.equal(r.status,'parsed');assert(bound(r,4).length>=1);assert(!existsSync(join(target,'EXECUTED-IMPORT'))&&!existsSync(join(target,'EXECUTED-MODULE')));return {status:r.status,targetImportNotExecuted:true,positive:true}});
await check('19-03',async()=>{process.env.QS_SYNTHETIC_AMBIENT='AMBIENT_CANARY_ALPHA';const a=await scan(source);process.env.QS_SYNTHETIC_AMBIENT='AMBIENT_CANARY_BETA';const b=await scan(source);delete process.env.QS_SYNTHETIC_AMBIENT;assert.equal(a.status,'parsed');assert.equal(digestResult(a),digestResult(b));assert(!JSON.stringify(a).includes('AMBIENT_CANARY'));return {status:a.status,changedAmbientCanaryDidNotChangeOutput:true,sha256:digestResult(a)}});
await check('19-06',async()=>{await initial();const l=logs('observe');assert(l.length>0&&l.every(x=>x.isolatedFlags&&x.bootstrapOnlyArg&&!x.privateArg));return {workerArgvContainsOnlyBootstrapAndFlags:true,privateArgAbsent:true}});
await check('19-07',async()=>{
 const weak='import hashlib\nhashlib.md5(b"'+SECRET_A+'")\n',changed=weak.replace(SECRET_A,SECRET_B);
 const a=await scan(weak),b=await scan(changed);
 assert.equal(a.status,'parsed');assert.equal(b.status,'parsed');const pick=r=>r.findings.filter(f=>f.dataFlow?.resolvedCallee==='hashlib.md5');const aa=pick(a),bb=pick(b);assert.equal(aa.length,1);assert.equal(bb.length,1);
 const x=identifyFindings(aa,weak)[0],y=identifyFindings(bb,changed)[0];const rec={findingId:x.id,evidenceHash:x.evidenceHash,evidenceScope:'source-bound',decision:'dismissed',reviewer:'synthetic reviewer',reason:'synthetic prior',reviewedAt:'2026-01-01T00:00:00Z'};
 const action={actionId:'qsa1-'+digest('source:'+x.id),evidenceHash:x.evidenceHash,evidenceScope:'source-bound',requestedState:'inventory-observation',owner:'synthetic owner',reason:'synthetic prior',updatedBy:'synthetic owner',updatedAt:'2026-01-01T00:00:00Z',plan:null};
 assert(resolveFindingReview(x,rec).decisionApplied);const review=resolveFindingReview(y,rec), act=sourceAction(y,review,action);assert.notEqual(x.evidenceHash,y.evidenceHash);assert(!review.decisionApplied&&!act.recordApplied);
 const p=identifyPrivateFindings(aa)[0],q=identifyPrivateFindings(bb)[0];const m=resolveFindingReview(q,{...rec,findingId:p.id,evidenceHash:p.evidenceHash,evidenceScope:'metadata-only'});assert(!m.decisionApplied);
 const farA='secret = "'+SECRET_A+'"\n'+weak,farB=farA.replace(SECRET_A,SECRET_B);const fa=identifyFindings(pick(await scan(farA)),farA)[0],fb=identifyFindings(pick(await scan(farB)),farB)[0];assert.equal(fa.id,fb.id);assert.notEqual(fa.evidenceHash,fb.evidenceHash);const farReview=resolveFindingReview(fb,{...rec,findingId:fa.id,evidenceHash:fa.evidenceHash});assert.equal(farReview.status,'stale');assert(!farReview.decisionApplied);
 return {callLineIdStable:x.id===y.id,evidenceChanged:true,unchangedCallLineIdStable:true,unchangedCallLineReviewStatus:farReview.status,reviewStatus:review.status,actionStatus:act.recordStatus,metadataReviewStatus:m.status,approvalTransfer:false};
});
await check('19-08',async()=>{const r=await initial();const rows=logs('observe');assert.equal(r.status,'parsed');assert(rows.length&&rows.every(x=>x.isolatedFlags&&x.cwdIsOwnedTemp));assert(!existsSync(join(target,'EXECUTED-MODULE'))&&!existsSync(join(target,'EXECUTED-SITE')));return {scannerRunWithUntrustedTargetCwd:true,isolatedWorkerCwd:true,targetStartupMarkersAbsent:true}});
await check('19-09',async()=>{await initial();const rows=logs('observe');assert(rows.length&&rows.every(x=>x.trustedProgramPrefix===true));return {actualWorkerPrefixByteExact:true,scannerOwnedProgram:true}});
await check('19-10',async()=>{await initial();assert.deepEqual(readdirSync(join(scratch,'tmp')),[]);return {ownedScratchFilesRemaining:0}});
await check('19-11',async()=>{await timeoutResult();const rows=logs('timeout');assert.equal(rows.length,1);let alive=true;try{process.kill(rows[0].pid,0)}catch(e){if(e.code==='ESRCH')alive=false;else throw e}assert(!alive);return {timedOutInterpreterGone:true,ownedProcessCount:1}});
await check('19-12',async()=>{const first=await project(provider),wrong=await project({...provider,'provider.py':'def make(x): return x\n'}),again=await project(provider);assert.equal(first.summary.status,'parsed');assert.equal(wrong.summary.status,'parsed');assert.equal(bound(first.files.find(f=>f.path==='consumer.py')).length,1);assert.equal(bound(wrong.files.find(f=>f.path==='consumer.py')).length,0);assert.equal(digestResult(first),digestResult(again));return {samePathNegativeBound:0,positiveBound:1,restartStable:true,sha256:digestResult(first),negativeSha256:digestResult(wrong)}});
for(const r of record) console.log(JSON.stringify(r));
process.exitCode=record.some(r=>r.state!=='pass')?1:0;
