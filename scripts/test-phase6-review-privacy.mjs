/** Synthetic source strings are parsed by actual scanner-owned code. No target execution.
 * Positive interactive lookup intentionally not simulated; actual non-TTY CLI refusals only.
 */
import {createHash} from 'node:crypto';
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]||'.'),out=resolve(process.argv[3]),filter=process.argv[4]?.split(',');
globalThis.__dirname=join(root,'src/lib');
const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await get('scanner.ts');
const {annotateJavaScriptProject}=await get('javascript-project.ts');
const {identifyFindings,identifyPrivateFindings,resolveFindingReview,digest,loadReviews}=await get('cli-evidence.ts');
const {sourceAction,actionTemplate}=await get('migration-actions.ts');
const hash=b=>createHash('sha256').update(b).digest('hex');
const stable=o=>Array.isArray(o)?o.map(stable):o&&typeof o==='object'?Object.fromEntries(Object.keys(o).sort().map(k=>[k,stable(o[k])])):o;
const sem=o=>hash(JSON.stringify(stable(o)));
const tmp=mkdtempSync(join(tmpdir(),'phase6-review-'));
const project=join(tmp,'QSP6_ROOT_CANARY'),reviewFile=join(tmp,'review.json'),actionFile=join(tmp,'actions.json');mkdirSync(project);
const canaries=['QSP6_SOURCE_CANARY','QSP6_PATH_CANARY','QSP6_ROOT_CANARY','QSP6_OPTION_CANARY','QSP6_NOTE_CANARY','QSP6_ACTOR_CANARY'];
const noCanary=t=>canaries.every(s=>!t.includes(s))&&!t.includes(tmp);
const results=[],cmds=[];
const check=(id,ok,summary={})=>{if(!filter||filter.includes(id))results.push({id,state:ok?'pass':'fail',...summary});};
const partial=(id,reason,summary={})=>{if(!filter||filter.includes(id))results.push({id,state:'partial',reason,...summary});};
const actual=async (s,path='identity.js')=>{
 const v=annotateJavaScriptProject([{path,source:s,findings:scanText(s,path)}]);
 const f=v.files[0];if(!f||f.status!=='parsed')throw Error('parser-unavailable');
 const hit=f.findings.filter(x=>x.rule.name==='MD5'&&x.dataFlow?.resolvedCallee==='node:crypto.createHash');
 if(hit.length!==1)throw Error('missing native bound fixture');
 return {raw:hit,source:identifyFindings(hit,s)[0],private:identifyPrivateFindings(hit)[0]};
};
function run(flags,label){
 const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',project,...flags],{
  cwd:root,encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024,env:{...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root,LC_ALL:'C.UTF-8',TZ:'UTC',GOPROXY:'off',NEXT_TELEMETRY_DISABLED:'1',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}
 });
 const t=p.stdout||'',err=p.stderr||'';cmds.push({id:label,exit:p.status,rawSha256:hash(t),stderrSha256:hash(err),bytes:Buffer.byteLength(t),timedOut:p.error?.code==='ETIMEDOUT',canaryAbsent:noCanary(t+err)});
 return {code:p.status,t,err,parse(){return JSON.parse(t)}};
}
const review=(f,scope=f.evidenceScope,decision='dismissed')=>({findingId:f.id,evidenceHash:f.evidenceHash,evidenceScope:scope,decision,reviewer:'QSP6_ACTOR_CANARY',reason:'QSP6_NOTE_CANARY',reviewedAt:'2026-01-01T00:00:00Z'});
const action=(f,scope=f.evidenceScope)=>({actionId:'qsa1-'+digest('source:'+f.id),evidenceHash:f.evidenceHash,evidenceScope:scope,requestedState:'inventory-observation',owner:'QSP6_ACTOR_CANARY',reason:'QSP6_NOTE_CANARY',updatedBy:'QSP6_ACTOR_CANARY',updatedAt:'2026-01-01T00:00:00Z',plan:null});
const validStore=(records,id='a'.repeat(64))=>({schemaVersion:'1.0',projectIdentity:id,records});
async function rejected(f){try{await f();return false;}catch(e){return e instanceof Error&&!canaries.some(s=>e.message.includes(s));}}
try{
 const a='import {createHash as h} from "node:crypto";\nconst token="QSP6_SECRET_A";\nh("md5");\n',
       b=a.replace('QSP6_SECRET_A','QSP6_SECRET_B'),line=a.replace('h("md5")','h("md5", {note:"QSP6_SECRET_B"})');
 const x=await actual(a), y=await actual(b), repeat=await actual(a), alt=await actual(a,'changed.js'), crlf=await actual(a.replaceAll('\n','\r\n')), onLine=await actual(line);
 const px=x.private, sx=x.source, r=review(sx), pr=review(px);
 check('33-01',px.evidenceScope==='metadata-only'&&resolveFindingReview(px,pr).status==='metadata-match',{scope:px.evidenceScope});
 check('33-02',!resolveFindingReview(px,pr).decisionApplied&&resolveFindingReview(px,r).status==='scope-unknown',{metadataNoDecision:true});
 check('33-03',sx.id===repeat.source.id&&sx.evidenceHash===repeat.source.evidenceHash,{freshRepeat:true});
 check('33-04',alt.source.id!==sx.id&&alt.private.id!==px.id,{renamedDistinct:true});
 check('33-05',crlf.source.evidenceHash===sx.evidenceHash&&crlf.source.id===sx.id,{canonicalCRLF:true});
 check('33-06',y.source.evidenceHash!==sx.evidenceHash&&y.source.id===sx.id,{changedSourceDigest:true});
 check('33-07',resolveFindingReview(y.source,r).status==='stale'&&!resolveFindingReview(y.source,r).decisionApplied,{status:'stale'});
 check('33-08',resolveFindingReview(structuredClone(sx),r).status==='scope-unknown'&&!resolveFindingReview(structuredClone(sx),r).decisionApplied,{clonedFreshnessDenied:true});
 check('33-09',y.source.id===sx.id&&!resolveFindingReview(y.source,r).decisionApplied,{otherLineChanged:true});
 check('33-10',onLine.source.id!==sx.id&&!resolveFindingReview(onLine.source,r).decisionApplied,{callLineChanged:true});
 check('33-11',!resolveFindingReview(alt.source,r).decisionApplied&&alt.source.id!==sx.id,{pathChanged:true});
 const store=join(tmp,'review-store.json');writeFileSync(store,JSON.stringify(validStore([r])));const before=hash(readFileSync(store));
 check('33-12',await rejected(()=>loadReviews(store,'b'.repeat(64)))&&hash(readFileSync(store))===before,{otherProjectDenied:true});
 writeFileSync(store,JSON.stringify(validStore([r,{...r}])));const duplicate=hash(readFileSync(store));
 check('33-13',await rejected(()=>loadReviews(store,'a'.repeat(64))),{duplicateDenied:true});
 check('33-14',hash(readFileSync(store))===duplicate,{rejectedStoreUnchanged:true});
 const sa=sourceAction(sx,resolveFindingReview(sx,r),action(sx));
 check('33-15',sa.recordApplied===true&&sa.state==='inventory-observation',{recordApplied:sa.recordApplied});
 const stale=sourceAction(y.source,resolveFindingReview(y.source,r),action(sx));
 check('33-16',stale.recordApplied===false&&stale.recordStatus==='stale'&&stale.evidenceStatus!=='reviewer-confirmed',{status:stale.recordStatus});
 const pa=sourceAction(px,resolveFindingReview(px,pr),action(px));
 check('33-19',pa.recordApplied===false&&pa.recordStatus==='metadata-match'&&pa.state==='review-required',{metadataActionDenied:true});
 const old=action(alt.source),templ=actionTemplate('a'.repeat(64),[sa],validStore([old]));
 check('33-20',templ.records.some(q=>q.actionId===old.actionId)&&!sourceAction(sx,resolveFindingReview(sx,r),old).recordApplied,{orphanRetainedNotApplied:true});
 writeFileSync(store,JSON.stringify(validStore([r,{...r,decision:'accepted'}])));
 check('33-21',await rejected(()=>loadReviews(store,'a'.repeat(64))),{conflictingDecisionDenied:true});
 const conflict=sourceAction(sx,resolveFindingReview(sx,r),action(alt.source));
 check('33-22',conflict.recordStatus==='scope-unknown'&&!conflict.recordApplied,{wrongActionDenied:true});
 // actual protected public CLI over old cap, with inert source and path canaries.
 const code='import {createHash as h} from "node:crypto";\nconst token="QSP6_SOURCE_CANARY";\nh("md5");\n';
 for(let i=0;i<65;i++)writeFileSync(join(project,'QSP6_PATH_CANARY_'+i+'.js'),code);
 writeFileSync(join(project,'QSP6_OPTION_CANARY.js'),code);
 const flags=['--exclude','QSP6_OPTION_CANARY.js'];
 // The ordinary explicit exclusions appear in its authorized options field;
 // test canary secrecy on restricted/aggregate output and actual file content separately.
 const o=run(['--format','json',...flags],'ordinary-protected'),j=o.parse();
 const txt=run(['--format','text',...flags],'ordinary-text');
 const red=run(['--format','json','--redact',...flags],'restricted'),jr=red.parse();
 const ag=run(['--format','json','--scale-project','--scale-summary',...flags],'aggregate'),ja=ag.parse();
 const agFull=run(['--format','json','--scale-project','--scale-summary'],'aggregate-unexcluded'),jf=agFull.parse();
 const locs=j.inventory.flatMap(v=>v.locations);
 const privateOk=j.summary.totalFilesScanned===65&&locs.length===65&&locs.every(l=>l.evidenceScope==='metadata-only');
 const rawWithoutOption=t=>t.replaceAll('QSP6_OPTION_CANARY.js','<explicit-exclusion>');
 const okOrd=noCanary(rawWithoutOption(o.t+o.err)),okText=noCanary(rawWithoutOption(txt.t+txt.err));
 const isRed=jr.format==='quantumsafe-redacted'&&jr.inventory.length>0;
 check('34-01',privateOk&&okOrd,{privateFindings:locs.length,sourceCanaryAbsent:!o.t.includes('QSP6_SOURCE_CANARY')});
 check('34-02',!o.t.includes(hash(code))&&locs.every(l=>l.matchedText==='Source excerpt withheld'),{rawDigestAndExcerptWithheld:true});
 check('34-03',!red.t.includes('QSP6_PATH_CANARY')&&isRed,{restricted:true});
 check('34-04',locs.every(l=>/^file-\d+$/.test(l.path))&&!o.t.includes('QSP6_PATH_CANARY'),{opaqueAliases:locs.length});
 check('34-05',!red.t.includes('QSP6_OPTION_CANARY')&&isRed,{optionWithheld:true});
 check('34-06',!ag.t.includes('QSP6_OPTION_CANARY')&&ja.totals.read===65,{aggregateOptionAbsent:true});
 check('34-07',!o.t.includes(tmp)&&!o.t.includes('QSP6_ROOT_CANARY'),{absoluteRootAbsent:true});
 check('34-08',!red.t.includes(j.provenance.projectIdentity)&&!ag.t.includes(j.provenance.projectIdentity),{projectIdentityWithheld:true});
 check('34-11',!o.t.includes(hash(code))&&privateOk,{rawSourceDigestAbsent:true});
 check('34-12',locs.every(l=>!red.t.includes(l.evidenceHash)&&!ag.t.includes(l.evidenceHash)),{evidenceHashesWithheld:true});
 check('34-13',txt.code===2&&okText&&txt.t.length>0,{textNonempty:true});
 check('34-14',!txt.t.includes('QSP6_PATH_CANARY')&&!txt.err.includes('QSP6_PATH_CANARY'),{textPathNotDisclosed:true});
 check('34-15',o.code===2&&j.summary.incomplete===true&&privateOk,{partialNotGreen:true});
 check('34-16',!o.t.includes('QSP6_SOURCE_CANARY')&&locs.every(l=>!l.sourceContext&&!l.dataFlow),{privateFlowWithheld:true});
 check('34-17',red.code===2&&isRed&&noCanary(red.t+red.err),{restrictedReportAccepted:true});
 check('34-18',!('provenance' in jr)&&!('actionRecords' in jr)&&!('reviewRecords' in jr),{restrictedFieldsAbsent:true});
 check('34-19',ag.code===2&&ja.kind==='scale-coverage'&&ja.totals.fileOnly===65&&ja.totals.skipped===1&&ja.reasons['user-exclusion']===1&&noCanary(ag.t+ag.err),{aggregatePartialHonest:true,fileOnly:ja.totals.fileOnly});
 check('34-20',agFull.code===0&&jf.totals.graphAnalyzed===66&&jf.totals.withheld===66&&!('inventory' in jf)&&noCanary(agFull.t+agFull.err),{graph:jf.totals.graphAnalyzed,withheld:jf.totals.withheld});
 // actual metadata-only review/export through CLI.
 const ex=run(['--format','json','--export-reviews',reviewFile,'--export-actions',actionFile,...flags],'private-exports');
 const template=JSON.parse(readFileSync(reviewFile,'utf8')),actions=JSON.parse(readFileSync(actionFile,'utf8'));
 const first=template.records[0];
 const selected={...first,decision:'dismissed',reviewer:'QSP6_ACTOR_CANARY',reason:'QSP6_NOTE_CANARY',reviewedAt:'2026-01-01T00:00:00Z'};
 writeFileSync(reviewFile,JSON.stringify({...template,records:[selected]}));
 const rev=run(['--format','json','--redact','--reviews',reviewFile,...flags],'restricted-review'),rj=rev.parse();
 check('33-17',rev.code===2&&rj.format==='quantumsafe-redacted'&&noCanary(rev.t+rev.err),{reviewRestricted:true});
 check('33-18',!rev.t.includes(first.findingId)&&!rev.t.includes(first.evidenceHash),{reviewIdentityWithheld:true});
 check('34-09',noCanary(rev.t+rev.err)&&!rev.t.includes('QSP6_NOTE_CANARY'),{reviewNoteAbsent:true});
 check('34-10',!rev.t.includes('QSP6_ACTOR_CANARY')&&template.records.length===65&&actions.records.length===65,{exportCounts:[template.records.length,actions.records.length]});
 // No TTY fabricated. Production lookup with stdin/stdout pipes and bogus selectors rejects.
 const bad=run(['--lookup-private-site',first.findingId,...flags],'noninteractive-lookup');
 partial('33-23','Actual positive lookup needs genuine trusted interactive terminal; fabricated TTY forbidden.',{verifiedNoninteractive:false});
 check('33-24',bad.code===2&&bad.t.length===0&&noCanary(bad.err)&&!bad.err.includes(first.findingId),{lookupRefused:true});
 const malformed=run(['--lookup-private-site','QSP6_SOURCE_CANARY'],'malformed-selector');
 check('34-21',malformed.code===2&&malformed.t.length===0&&noCanary(malformed.err),{malformedDenied:true});
 const dup=run(['--lookup-private-site',first.findingId,'--lookup-private-site',first.findingId],'repeated-selector');
 check('34-22',dup.code===2&&dup.t.length===0&&!dup.err.includes(first.findingId),{duplicateRefused:true});
 check('34-23',[o,txt,red,ag,ex,rev].every(p=>p.err.length===0),{debugStderrEmpty:true});
 const conflictFlags=run(['--scale-summary','--format','json','--redact'],'invalid-aggregate-flags');
 check('34-24',conflictFlags.code===2&&conflictFlags.t.length===0&&noCanary(conflictFlags.err),{invalidFlagsRefused:true});
 writeFileSync(out,results.map(x=>JSON.stringify({...x,fixtureSha256:hash(code),commandReceiptSha256:sem(cmds)})).join('\n')+'\n');
 writeFileSync(out+'.commands.json',JSON.stringify(cmds));
 console.log(JSON.stringify({cases:results.length,passed:results.filter(x=>x.state==='pass').length,partials:results.filter(x=>x.state==='partial').map(x=>x.id),failures:results.filter(x=>x.state==='fail').map(x=>x.id)}));
 process.exitCode=results.some(x=>x.state==='fail')?1:0;
}finally{rmSync(tmp,{recursive:true,force:true});}
