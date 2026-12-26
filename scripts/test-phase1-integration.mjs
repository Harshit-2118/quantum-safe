/**
 * Phase 1 track 11. Actual scanner CLI subprocesses with native Node TS stripping
 * and the verified offline parser/validator kit; direct standard-Web route calls
 * (historical baseline route alone needs a NextResponse-to-Response test shim).
 * Browser-facing helpers are real code; no React/Next/browser render is claimed.
 * No fixture source is executed and no TLS or provider request leaves this process.
 */
import assert from 'node:assert/strict';
import { mkdtempSync,mkdirSync,readFileSync,writeFileSync,readdirSync,rmSync,existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { fileURLToPath,pathToFileURL } from 'node:url';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root=path.resolve(fileURLToPath(new URL('../',import.meta.url)));
const runtime=path.resolve(process.env.QS_PHASE1_RUNTIME || '');
assert(existsSync(path.join(runtime,'node_modules','ajv','package.json')));
assert(existsSync(path.join(runtime,'node_modules','typescript','package.json')));
const baseline=process.argv.includes('--baseline');
const subset=process.argv.find(v=>v.startsWith('--subset='))?.split('=')[1]||'all';
assert(['all','cli','web','ui'].includes(subset));
const requireKit=createRequire(pathToFileURL(path.join(runtime,'phase1-test.cjs')));
const Ajv=requireKit('ajv'),ts=requireKit('typescript');
const validators=new Map();
function validate(name,data){
  if(!validators.has(name)) validators.set(name,new Ajv({allErrors:true}).compile(
    JSON.parse(readFileSync(path.join(root,'schemas',name+'.schema.json'),'utf8'))));
  return !!validators.get(name)(data);
}
const temp=mkdtempSync(path.join(tmpdir(),'phase1-integration-')), rows=[];
const sha=value=>createHash('sha256').update(value).digest('hex');
const safeEnv={ ...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot,TEMP:temp,TMP:temp}:{}), PATH:process.env.PATH||'', HOME:temp, LANG:'C.UTF-8',
  QS_PHASE1_SOURCE_ROOT:root, QS_PHASE1_RUNTIME:runtime, NODE_NO_WARNINGS:'1', PYTHONNOUSERSITE:'1' };
const fingerprint=report=>sha(JSON.stringify(report.inventory.flatMap(item=>item.locations.map(location=>
  [item.algorithm,location.id,location.evidenceHash,location.assessment,location.evidenceScope]))));
const createProject=(name,text,file='toy.py')=>{const d=path.join(temp,name);mkdirSync(d);writeFileSync(path.join(d,file),text);return d;};
function cli(project,...args){
  const run=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',
    'tsx',path.join(root,'scripts','cli.ts'),project,...args],
    {cwd:root,env:safeEnv,encoding:'utf8',maxBuffer:16*1024*1024,timeout:60_000});
  assert(!run.error, 'CLI subprocess failed or timed out');
  return run;
}
function expectExit(run,code) {
  assert.equal(run.status,code, 'Unexpected CLI exit '+String(run.status)+'; stdout/err sha '+sha(run.stdout||'')+'/'+sha(run.stderr||''));
  return run;
}
async function test(id,expected,fn,scope='installed tsx CLI'){
  try {
    const observation=await fn();
    rows.push({id,state:'pass',expected,observed:observation,scope});
  } catch(e) {
    // Our own messages contain no raw source or user data. Failed assertions
    // include only stable codes/summary (not stack traces or raw values).
    rows.push({id,state:'fail',expected,observed:{name:e?.name||'Error',message:String(e?.message||'').slice(0,350)},scope});
  }
}
let fetchAttempts=0;
const savedFetch=globalThis.fetch;
// This trap also prevents a regression accidentally making an external request.
globalThis.fetch=async()=>{fetchAttempts++;throw Error('External transport forbidden in test');};
function scanForm(file,text,staticTls=false){
  const form=new FormData();
  if(text!==undefined) form.append('text',text);
  if(file) form.append('files',file);
  if(staticTls) form.append('sourceTls','1');
  return form;
}
const scanUrl='http://localhost.invalid/api', analystUrl='http://localhost.invalid/api/ai-analyst';
const routeRequest=(url,init)=>new Request(url,init);
const jsonForm=body=>routeRequest(analystUrl,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
const weak='import hashlib\nhashlib.md5(data)\n';
try {
  if(subset==='all'||subset==='cli') {
    await test('11-01','actual JSON inventory and restricted schema accept valid scan and reject malformed version',()=>{
      const p=createProject('json',weak,'private-path-canary.py');
      const ordinary=expectExit(cli(p,'--format','json'),0);
      const result=JSON.parse(ordinary.stdout);
      assert(validate('inventory-1.13',result));
      assert(!validate('inventory-1.13',{...result,schemaVersion:'invalid'}));
      const restricted=expectExit(cli(p,'--format','json','--redact'),0);
      const privateReport=JSON.parse(restricted.stdout);
      assert(validate('redacted-1.0',privateReport));
      assert.equal(privateReport.summary.totalFindings,result.summary.totalFindings);
      assert(!restricted.stdout.includes('private-path-canary'));
      assert(result.inventory.some(item=>item.algorithm==='MD5'&&item.locations.length>0));
      return {exit:0,schema:result.schemaVersion,findings:result.summary.totalFindings,identityDigest:fingerprint(result),
        restrictedExit:0,restrictedSchema:privateReport.schemaVersion,redactionPassed:true,negativeSchemaRejected:true};
    });
    await test('11-02','text stdout contains expected algorithm inventory without a private artifact',()=>{
      const p=createProject('text',weak), run=expectExit(cli(p,'--format','text'),0);
      assert.match(run.stdout,/MD5/);
      assert.doesNotMatch(run.stdout.trimStart(),/^\{/);
      assert.equal(readdirSync(p).length,1);
      return {exit:run.status,stdoutBytes:Buffer.byteLength(run.stdout),textAlgorithm:true};
    });
    await test('11-03','complete small default scan exits zero',()=>{
      const p=createProject('zero','sha256(data)\n');
      const run=expectExit(cli(p,'--format','json'),0), result=JSON.parse(run.stdout);
      assert.equal(result.summary.incomplete,false);
      assert.equal(result.summary.totalFilesScanned,1);
      return {exit:run.status,incomplete:result.summary.incomplete,files:result.summary.totalFilesScanned,
        findings:result.summary.totalFindings,identityDigest:fingerprint(result)};
    });
    await test('11-04','line omission yields incomplete exit 2 and no omitted-source canary',()=>{
      const p=createProject('partial',weak+'synthetic-omitted-canary-'+'a'.repeat(2050)+'\n');
      const run=expectExit(cli(p,'--format','json'),2), result=JSON.parse(run.stdout);
      assert(validate('inventory-1.13',result));
      assert.equal(result.summary.incomplete,true);
      const omitted=result.coverage.longLines.reduce((n,line)=>n+line.count,0);
      assert(omitted>=1);
      assert(!run.stdout.includes('synthetic-omitted-canary-'));
      return {exit:run.status,incomplete:true,omittedLines:omitted};
    });
    await test('11-05','complete weak scan reaches policy threshold (exit 1)',()=>{
      const p=createProject('policy',weak);
      const run=expectExit(cli(p,'--format','json','--fail-on','high'),1), result=JSON.parse(run.stdout);
      assert.equal(result.summary.incomplete,false);
      assert(result.summary.reviewRequired>=1);
      return {exit:1,incomplete:false,reviewRequired:result.summary.reviewRequired};
    });
    await test('11-06','create review template, import matching reviewed identity, apply decision',()=>{
      const p=createProject('review','endpoint = "http://fixture.invalid"\n');
      const output=path.join(temp,'review.json');
      const created=expectExit(cli(p,'--format','json','--export-reviews',output),0);
      const before=JSON.parse(created.stdout), template=JSON.parse(readFileSync(output,'utf8'));
      assert(validate('reviews-1.0',template));
      assert(template.records.length>=1);
      const originalIds=new Set(before.inventory.flatMap(item=>item.locations.map(location=>location.id)));
      for(const record of template.records) {
        assert(originalIds.has(record.findingId));
        Object.assign(record,{decision:'dismissed',reviewer:'Synthetic reviewer',reason:'Controlled fixture',reviewedAt:'2020-01-01T00:00:00.000Z'});
      }
      // Modify only a test-owned, newly created artifact.
      writeFileSync(output,JSON.stringify(template));
      const originalBytes=readFileSync(output);
      const imported=expectExit(cli(p,'--format','json','--reviews',output,'--fail-on','high'),0);
      const result=JSON.parse(imported.stdout), locations=result.inventory.flatMap(item=>item.locations);
      assert(locations.every(location=>originalIds.has(location.id)));
      assert(locations.some(location=>location.review.status==='current'&&location.review.decisionApplied===true));
      assert.equal(result.summary.reviewRequired,0);
      const duplicate=expectExit(cli(p,'--export-reviews',output),2);
      assert(readFileSync(output).equals(originalBytes));
      return {createExit:0,importExit:0,duplicateExit:duplicate.status,records:template.records.length,
        applied:locations.filter(item=>item.review.decisionApplied).length,retainedIdentityDigest:fingerprint(result)};
    });
    await test('11-07','collect snapshot in fresh isolated Python venv, export then import exact schema',()=>{
      const python=process.env.QS_PHASE1_PYTHON||'python3', envpath=path.join(temp,'empty-python');
      const venv=spawnSync(python,['-I','-B','-m','venv','--without-pip',envpath],{env:safeEnv,encoding:'utf8',timeout:60_000});
      assert.equal(venv.status,0,'Empty Python environment could not be created offline.');
      const executable=path.join(envpath,process.platform==='win32'?'Scripts':'bin',process.platform==='win32'?'python.exe':'python');
      assert(existsSync(executable));
      const p=createProject('runtime',weak);
      const output=path.join(temp,'runtime.json');
      // The actual scanner-owned collector receives an empty venv with no
      // system-site-packages and no pip; never inspect the host package set.
      const collect=expectExit(cli(p,'--format','json','--python',executable,'--environment-id','phase1-empty-fixture','--export-python-snapshot',output),0);
      const report=JSON.parse(collect.stdout), snapshot=JSON.parse(readFileSync(output,'utf8'));
      assert(validate('python-snapshot-1.0',snapshot));
      assert.equal(snapshot.packages.length,0);
      assert.equal(snapshot.origin,'local');
      assert.equal(report.python.runtime.source,'collected');
      const imported=expectExit(cli(p,'--format','json','--python-snapshot',output),0);
      const replay=JSON.parse(imported.stdout);
      assert.equal(replay.python.runtime.source,'imported');
      assert.equal(replay.python.deployedRuntimeStatus,'unknown');
      assert.deepEqual(replay.python.runtime.snapshot,snapshot);
      return {collectExit:0,importExit:0,snapshotSchema:snapshot.schemaVersion,packages:0,origin:snapshot.origin,
        importedExact:true,pythonVersion:snapshot.pythonVersion};
    });
  }
  if(subset==='all'||subset==='web'||subset==='ui'){
    const {POST}=await import('../src/app/api/route.ts');
    const {readWebReport}=await import('../src/lib/web-scan-report.ts');
    const scope=baseline?'actual historical route + Web API / NextResponse test shim':'actual standard-Web route + supplied TS';
    let client;
    if(!baseline) client=await import('../src/lib/phase1-web-client.ts');
    const dispatch=async (url,init)=>{assert.equal(url,'/api');return POST(routeRequest(scanUrl,init));};
    if(subset==='all'||subset==='web') {
      await test('11-08','actual regular upload route returns schema-valid complete report',async()=>{
        const form=scanForm(undefined,'hashlib.md5(data)');
        let view, status;
        if(baseline){
          const response=await POST(routeRequest(scanUrl,{method:'POST',body:form}));
          status=response.status; view=readWebReport(await response.json());
        }else{
          view=await client.requestWebScan({text:'hashlib.md5(data)',files:[],staticTls:false},new AbortController().signal,
            async(url,init)=>{const response=await dispatch(url,init);status=response.status;assert.equal(response.headers.get('cache-control'),'no-store');return response;});
        }
        assert.equal(status,200);
        assert(view&&validate('web-scan-coverage-1.0',view.coverage));
        assert.equal(view.coverage.status,'complete');
        assert.equal(view.coverage.inputsAttempted,1);
        assert.equal(view.coverage.entries[0].mode,'regex-only');
        assert(view.findings.length>0&&view.readiness);
        return {status,coverage:view.coverage.status,attempted:view.coverage.inputsAttempted,findings:view.findings.length,score:view.readiness.score};
      },scope);
      await test('11-09','actual TLS opt-in route returns static, nondeployed, restricted report',async()=>{
        const file=new File(["import { request } from 'node:https';\nrequest({ rejectUnauthorized: false, ca: 'tls-source-canary' });\n"],'tls-path-canary.ts');
        const response=await POST(routeRequest(scanUrl,{method:'POST',body:scanForm(file,undefined,true)}));
        assert.equal(response.status,200);
        if(!baseline) assert.equal(response.headers.get('cache-control'),'no-store');
        const raw=await response.text(), view=readWebReport(JSON.parse(raw));
        assert(view&&validate('web-scan-coverage-1.0',view.coverage));
        assert(view.sourceTls&&validate('source-tls-1.0',view.sourceTls));
        assert.equal(view.sourceTls.scope,'web-upload');
        assert(view.sourceTls.observations.some(row=>row.consumer==='node.https.request'&&row.input===1));
        assert(!raw.includes('tls-path-canary')&&!raw.includes('tls-source-canary'));
        assert.equal(fetchAttempts,0);
        return {status:response.status,coverage:view.coverage.status,observations:view.sourceTls.observations.length,
          staticScope:view.sourceTls.scope,canariesAbsent:true,egressAttempts:fetchAttempts};
      },scope);
    }
    if(subset==='all'||subset==='ui'){
      const {POST:analyst}=await import('../src/app/api/ai-analyst/route.ts');
      const {DETECTION_RULES}=await import('../src/lib/crypto-rules.ts');
      const rule=DETECTION_RULES.find(rule=>rule.name==='MD5')||DETECTION_RULES[0];
      const historical={ruleName:rule.name,matchedText:rule.name,recommendation:rule.recommendation,
        file:'private-fixture-path-canary',line:120,codeContext:'private-context-canary',useProvider:false};
      const {createWebScanSession}=await import('../src/lib/web-scan-session.ts');
      if(baseline){
        await test('04-12','historical dialog serialization includes caller details (observational source baseline)',()=>{
          const dialog=readFileSync(path.join(root,'src/components/ai-analyst-dialog.tsx'),'utf8');
          for(const field of ['useProvider','file: finding.file','line: finding.line','matchedText: finding.matchedText','codeContext: contextText'])
            assert(dialog.includes(field));
          return {oldRichClientShape:true,includesFileLineMatchAndContext:true};
        },'historical component source; no browser render');
        await test('11-10','historical offline client payload accepted by route (observational baseline)',async()=>{
          const response=await analyst(jsonForm(historical));
          assert.equal(response.status,200);const value=await response.json();
          assert.equal(value.mode,'offline');assert(value.riskNarrative.includes('private-fixture-path-canary'));
          const dialog=readFileSync(path.join(root,'src/components/ai-analyst-dialog.tsx'),'utf8');
          assert(dialog.includes('codeContext: contextText'));
          return {status:200,mode:value.mode,legacyCallerFieldsAccepted:true,callerPathInNarrative:true};
        },'historical UI source + direct route with NextResponse shim; no browser render');
        await test('11-11','historical provider requested without config returns unavailable, no egress',async()=>{
          const response=await analyst(jsonForm({...historical,useProvider:true}));
          assert.equal(response.status,503);assert.equal(fetchAttempts,0);
          return {status:503,egressAttempts:0};
        },'historical direct route (empty environment, no browser render)');
        await test('11-12','historical oversized but small finite paste reaches route without phase1 byte admission',async()=>{
          const response=await POST(routeRequest(scanUrl,{method:'POST',body:scanForm(undefined,'x'.repeat(256*1024+1))}));
          assert.notEqual(response.status,413);
          return {status:response.status,actualTextBytes:256*1024+1,notRejectedByPhase1Budget:true};
        },'historical direct route, finite invented long line');
      }else {
        const {catalogAnalystFinding}=await import('../src/app/analyst-catalog.ts');
        const {UPLOAD_LIMITS}=await import('../src/lib/web-upload-limits.ts');
        const analystDispatch=async(url,init)=>{assert.equal(url,'/api/ai-analyst');return analyst(routeRequest(analystUrl,init));};
        const catalog=catalogAnalystFinding({rule,line:120,file:'fixture-path',matchedText:'fixture-source',id:'opaque'});
        assert(catalog);
        await test('04-12','both actual catalog actions serialize the closed version/ID/action payload and reject an unknown ID locally',async()=>{
          const payloads=[], candidates=[];
          const stub=async(url,init)=>{
            assert.equal(url,'/api/ai-analyst');
            const body=JSON.parse(init.body);payloads.push(body);
            assert.deepEqual(Object.keys(body).sort(),['action','catalogId','version']);
            assert.equal(body.version,1);assert.equal(body.catalogId,rule.name);
            const mode=body.action==='offline'?'offline':'llm';
            return Response.json({verdict:'needs-review',quantumImpact:'Catalog guidance',migrationPlan:'Review',riskNarrative:'Advisory',
              signals:[],model:'fixture-model',mode,analyzedAt:'2020-01-01T00:00:00.000Z'});
          };
          const session=client.createCatalogAnalysisSession(state=>candidates.push(state));
          session.reset(catalog.rule.name);
          assert(await session.run(catalog.rule.name,'offline',stub));
          assert(await session.run(catalog.rule.name,'provider',stub));
          assert.equal(candidates.at(-1).phase,'complete');
          assert.equal(candidates.at(-1).result.analysis.mode,'llm');
          assert(!JSON.stringify(payloads).includes('fixture-path')&&!JSON.stringify(payloads).includes('fixture-source'));
          assert.deepEqual(payloads.map(item=>item.action),['offline','provider']);
          assert(!(await session.run('unknown-fixture-catalog-id','provider',stub)));
          await assert.rejects(client.requestCatalogAnalysis('unknown-fixture-catalog-id','offline',new AbortController().signal,stub));
          assert.equal(payloads.length,2);
          const page=readFileSync(path.join(root,'src/app/page.tsx'),'utf8');
          const dialog=readFileSync(path.join(root,'src/components/ai-analyst-dialog.tsx'),'utf8');
          assert(page.includes('catalogAnalystFinding(finding)')&&dialog.includes('createCatalogAnalysisSession(setState)')&&!dialog.includes('codeContext:'));
          return {actions:payloads.map(item=>item.action),keys:Object.keys(payloads[0]).sort(),unknownIDNotSent:true,
            payloads:payloads.length,canariesAbsent:true,componentWiring:true};
        },'actual client serialization and dialog session with mock transport; static component wiring (no native browser render)');
        await test('11-10','actual client catalog helper posts only version, ID and offline action to real route',async()=>{
          const controller=new AbortController();let calls=0, payload,status;
          const result=await client.requestCatalogAnalysis(catalog.rule.name,'offline',controller.signal,async(url,init)=>{
            calls++;payload=JSON.parse(init.body);assert.equal(init.signal,controller.signal);assert.equal(init.redirect,'error');
            const response=await analystDispatch(url,init);status=response.status;assert.equal(response.headers.get('cache-control'),'no-store');return response;
          });
          assert.deepEqual(payload,{version:1,catalogId:rule.name,action:'offline'});
          assert.equal(status,200);assert.equal(calls,1);assert.equal(result.mode,'offline');assert.equal(result.verdict,'needs-review');
          assert(!JSON.stringify(result).includes('fixture-path')&&!JSON.stringify(result).includes('fixture-source'));
          assert.equal(fetchAttempts,0);
          // Compile only for syntax (not React/Next typecheck or render).
          for(const file of ['src/app/page.tsx','src/components/ai-analyst-dialog.tsx']){
            const source=readFileSync(path.join(root,file),'utf8');
            const transpiled=ts.transpileModule(source,{fileName:file,reportDiagnostics:true,compilerOptions:{jsx:ts.JsxEmit.ReactJSX,target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}});
            assert(!transpiled.diagnostics?.some(d=>d.category===ts.DiagnosticCategory.Error));
          }
          const dialog=readFileSync(path.join(root,'src/components/ai-analyst-dialog.tsx'),'utf8');
          assert(dialog.includes('session.run(catalogId, action)')&&!dialog.includes('codeContext:'));
          const invalid=await client.requestCatalogAnalysis(rule.name,'offline',new AbortController().signal,async()=>Response.json({
            ...result, verdict:'confirmed', riskNarrative:'private-result-canary'})).then(()=>null,e=>e);
          assert(invalid instanceof Error&&!invalid.message.includes('private-result-canary'));
          return {status:200,mode:result.mode,fields:Object.keys(payload).sort(),calls,canariesAbsent:true,
            catalogOnlyVerdictEnforced:true,componentSyntax:'transpiled'};
        },'real client helper + actual route + static component syntax; no React/browser rendering');
        await test('11-11','disabled/denied provider is distinct; actual dialog session blocks repeats and retains explicit offline',async()=>{
          let sends=0,providerStatus;
          const states=[], session=client.createCatalogAnalysisSession(state=>states.push(state));
          session.reset(rule.name);
          assert(await session.run(rule.name,'provider',async(url,init)=>{
            sends++;const response=await analystDispatch(url,init);providerStatus=response.status;return response;
          }));
          assert.equal(providerStatus,503);assert.equal(sends,1);assert.equal(fetchAttempts,0);
          assert.equal(states.at(-1).phase,'error');assert(states.at(-1).providerBlocked);
          assert.match(states.at(-1).message,/disabled/i);
          const unexpected=async()=>{sends++;throw Error('Blocked retry must not be dispatched');};
          assert(!(await session.run(rule.name,'provider',unexpected)));
          assert.equal(sends,1);
          assert(await session.run(rule.name,'offline',async(url,init)=>{sends++;return analystDispatch(url,init);}));
          assert.equal(states.at(-1).phase,'complete');assert.equal(states.at(-1).result.analysis.mode,'offline');
          assert(states.at(-1).providerBlocked);assert.equal(sends,2);
          const deniedStates=[], denied=client.createCatalogAnalysisSession(state=>deniedStates.push(state));
          denied.reset(rule.name);
          let denialCalls=0;
          assert(await denied.run(rule.name,'provider',async()=>{
            denialCalls++;return Response.json({error:'provider-secret-canary',code:'provider-denied'},{status:403});
          }));
          assert(deniedStates.at(-1).providerBlocked&&/denied/i.test(deniedStates.at(-1).message));
          assert(!deniedStates.at(-1).message.includes('provider-secret-canary'));
          assert(!(await denied.run(rule.name,'provider',unexpected)));assert.equal(denialCalls,1);
          // Quota is a temporary explicit status, not authorization denial.
          let quotaCalls=0;
          denied.reset(rule.name);
          const quota=async()=>{quotaCalls++;return Response.json({error:'opaque-quota-canary',code:'quota'},{status:429});};
          assert(await denied.run(rule.name,'provider',quota));
          assert.match(deniedStates.at(-1).message,/usage limit/i);assert(!deniedStates.at(-1).providerBlocked);
          assert.equal(quotaCalls,1);
          // No second action while an existing request remains active. On close
          // or catalog replacement abort and suppress old errors even if a mock
          // transport deliberately ignores AbortSignal.
          let late,oldSignal,calls=0;
          const other=DETECTION_RULES.find(entry=>entry.name!==rule.name);
          assert(other);
          const pending=denied.run(rule.name,'provider',async(_url,init)=>{
            calls++;oldSignal=init.signal;return new Promise(resolve=>late=resolve);
          });
          assert(oldSignal);
          assert(!(await denied.run(rule.name,'offline',unexpected)));assert.equal(calls,1);
          denied.reset(other.name);assert(oldSignal.aborted);
          assert(!(await denied.run(rule.name,'provider',unexpected)));
          assert(await denied.run(other.name,'offline',analystDispatch));
          const current=deniedStates.at(-1);assert.equal(current.phase,'complete');assert.equal(current.result.catalogId,other.name);
          late(Response.json({error:'late-error-canary',code:'provider-disabled'},{status:503}));await pending;
          assert.equal(deniedStates.at(-1),current);assert(!current.providerBlocked);
          denied.reset(null);assert(!(await denied.run(other.name,'offline',unexpected)));
          const dialog=readFileSync(path.join(root,'src/components/ai-analyst-dialog.tsx'),'utf8');
          assert(dialog.includes('disabled={loading || providerBlocked}')&&dialog.includes('role="alert"')&&dialog.includes('session.reset(null)'));
          return {providerStatus,denialStatus:403,quotaStatus:429,explicitOfflineMode:'offline',sends,
            egressAttempts:0,blockedRetrySuppressed:true,catalogCancelAndStaleSuppressed:true,providerBlockWired:true};
        },'real client/session + actual disabled route + mock denial/quota and abort handling + static component semantics; no browser render');
        await test('11-12','UTF-8/file preflight, actual server 413 and safe busy/malformed errors, stale state discarded',async()=>{
          let sends=0;
          const send=async()=>{sends++;throw Error('Should not dispatch preflight rejection');};
          await assert.rejects(client.requestWebScan({text:'ðŸ˜€'.repeat(Math.floor(UPLOAD_LIMITS.textBytes/4)+1),files:[],staticTls:false},new AbortController().signal,send),/too large/i);
          await assert.rejects(client.requestWebScan({text:'x\n'.repeat(UPLOAD_LIMITS.logicalLineCount),files:[],staticTls:false},new AbortController().signal,send),/too large/i);
          await assert.rejects(client.requestWebScan({text:'x\r'.repeat(UPLOAD_LIMITS.logicalLineCount),files:[],staticTls:false},new AbortController().signal,send),/too large/i);
          await assert.rejects(client.requestWebScan({text:'x'.repeat(UPLOAD_LIMITS.textBytes-1)+'\n',files:[],staticTls:false},new AbortController().signal,send),/too large/i);
          assert.equal(client.scanInputError({text:'x'.repeat(UPLOAD_LIMITS.textBytes-2)+'\n',files:[],staticTls:false}),null);
          const oversized=new File([new Uint8Array(UPLOAD_LIMITS.fileBytes+1)],'toy.txt');
          await assert.rejects(client.requestWebScan({text:'',files:[oversized],staticTls:false},new AbortController().signal,send),/too large/i);
          assert.equal(sends,0);
          const rejected=await POST(routeRequest(scanUrl,{method:'POST',body:scanForm(oversized)}));
          assert.equal(rejected.status,413);
          // Route returns rejection before any previous partial report could be shown.
          const actual=await rejected.json();assert(!('findings' in actual));
          for(const [status,pattern] of [[400,/could not read/i],[413,/too large/i],[503,/busy/i],[500,/unavailable/i]]){
            let calls=0;
            const error=await client.requestWebScan({text:'MD5',files:[],staticTls:false},new AbortController().signal,async()=>{
              calls++;return Response.json({error:'opaque-secret-canary'},{status});
            }).then(()=>null,e=>e);
            assert(error instanceof Error&&pattern.test(error.message));
            assert(!error.message.includes('opaque-secret-canary'));assert.equal(calls,1);
          }
          // A malicious/synthetic stream of empty chunks cannot evade the
          // response byte budget with zero progress. Cancellation must propagate
          // to a pending native ReadableStream read even with a mock transport.
          let pulls=0,cancelled=0;
          const noProgress=new Response(new ReadableStream({pull(c){pulls++;c.enqueue(new Uint8Array());},cancel(){cancelled++;}}));
          await assert.rejects(client.requestWebScan({text:'MD5',files:[],staticTls:false},new AbortController().signal,async()=>noProgress),/invalid report/i);
          assert(pulls<=20&&cancelled===1);
          let streamCancelled=0;
          const ac=new AbortController();
          const hung=new Response(new ReadableStream({pull(){return new Promise(()=>{});},cancel(){streamCancelled++;}}));
          const aborted=client.requestWebScan({text:'MD5',files:[],staticTls:false},ac.signal,async()=>hung).then(()=>false,()=>true);
          await new Promise(resolve=>setTimeout(resolve,5));ac.abort();
          let timer;
          try{
            assert(await Promise.race([aborted,new Promise(resolve=>{timer=setTimeout(()=>resolve(false),1000);})]));
          }finally{clearTimeout(timer);}
          assert.equal(streamCancelled,1);
          const states=[], session=createWebScanSession(state=>states.push(state));
          let lateResolve,oldSignal;
          const old=session.run(signal=>{oldSignal=signal;return new Promise(resolve=>lateResolve=resolve);});
          session.invalidate();
          assert(oldSignal.aborted);
          await session.run(signal=>client.requestWebScan({text:'hashlib.md5(data)',files:[],staticTls:false},signal,dispatch));
          const current=states.at(-1);assert.equal(current.phase,'complete');
          lateResolve({old:true});
          await old;assert.equal(states.at(-1),current);
          session.invalidate();assert.equal(states.at(-1).phase,'idle');
          const page=readFileSync(path.join(root,'src/app/page.tsx'),'utf8');
          assert(page.includes('scanSession.run(signal => requestWebScan')&&page.includes('role="alert"')&&page.includes('aria-busy={isScanning}'));
          return {preflightSends:0,actualRejectedStatus:413,wireCRLFAtCap:true,logicalLinePreflight:true,syntheticStatuses:[400,413,503,500],staleResponseSuppressed:true,
            aborted:true,boundedZeroProgress:true,abortedPendingResponse:true,accessibleMarkup:true,egressAttempts:fetchAttempts};
        },'real client helper + actual 413 route + simulated safe status responses + session lifecycle; no browser render');
      }
    }
  }
} finally {
  globalThis.fetch=savedFetch;
  rmSync(temp,{recursive:true,force:true});
}
console.log(JSON.stringify({baseline,subset,node:process.versions.node,typescript:ts.version,
  ajv:requireKit('ajv/package.json').version,checks:rows.length,fail:rows.filter(r=>r.state==='fail').length,rows}));
if(rows.some(row=>row.state==='fail'))process.exitCode=1;
