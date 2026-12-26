// Baseline only: actual pinned route, native Request/Response and fake transport.
// NextResponse.json alone is a framework adapter; no installed Next claimed.
import assert from 'node:assert/strict';
import {registerAnalystTestRoot} from './phase1-analyst-test-loader.mjs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]||'../p1-clean');
registerAnalystTestRoot(root,{baselineFrameworkAdapter:true});
process.env.AI_API_KEY='BASELINE_FAKE_CREDENTIAL';process.env.AI_BASE_URL='https://mock.invalid/v1';process.env.AI_MODEL='mock-only';
const records=[];let calls=0,body;
globalThis.fetch=async (url,opts)=>{calls++;body=JSON.parse(opts.body);assert.ok(String(url).startsWith('https://mock.invalid/'));return Response.json({choices:[{message:{content:'{"verdict":"needs-review","quantumImpact":"Synthetic","migrationPlan":"Synthetic","riskNarrative":"Synthetic"}'}}]});};
const {POST}=await import(pathToFileURL(resolve(root,'src/app/api/ai-analyst/route.ts')).href);
const req=(obj)=>new Request('http://local.invalid/api/ai-analyst',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(obj)});
const raw={ruleName:'MD5',matchedText:'SYNTHETIC_MATCH_SENTINEL',file:'SYNTHETIC_PATH_SENTINEL',line:1,codeContext:'SYNTHETIC_SOURCE_SENTINEL',recommendation:'SYNTHETIC_RECOMMENDATION_SENTINEL'};
const run=async(id,fn)=>{try{records.push({id,state:'pass',observed:await fn()});}catch{records.push({id,state:'fail'});}};
await run('old-ui-catalog-payload',async()=>{const r=await POST(req({ruleName:'MD5',matchedText:'MD5',file:'Scanned input',line:1}));const a=await r.json();assert.equal(r.status,200);assert.equal(a.mode,'offline');return {status:r.status,mode:a.mode};});
await run('old-minimal-contract-rejected',async()=>{const r=await POST(req({version:1,catalogId:'MD5',action:'offline'}));assert.equal(r.status,400);return {status:r.status};});
await run('old-arbitrary-offline-request',async()=>{const r=await POST(req(raw));const a=await r.json();assert.equal(r.status,200);assert.ok(a.riskNarrative.includes(raw.file));return {status:r.status,pathReflected:true,mode:a.mode};});
await run('old-client-boolean-triggered-provider',async()=>{const r=await POST(req({...raw,useProvider:true}));assert.equal(r.status,200);assert.equal(calls,1);const message=body.messages[1].content;assert.ok([raw.codeContext,raw.matchedText,raw.file,raw.recommendation].every(x=>message.includes(x)));return {status:r.status,mockProviderCalls:calls,sourceForwarded:true,pathForwarded:true,matchForwarded:true,arbitraryRecommendationForwarded:true};});
await run('old-malformed-json',async()=>{const r=await POST(new Request('http://local.invalid/api/ai-analyst',{method:'POST',body:'{'}));assert.equal(r.status,400);return {status:r.status};});
await run('old-config-missing',async()=>{delete process.env.AI_API_KEY;const r=await POST(req({...raw,useProvider:true}));assert.equal(r.status,503);assert.equal(calls,1);return {status:r.status,mockProviderCalls:0};});
console.log(JSON.stringify({mode:'baseline-source-route-with-native-Request-Response-adapter',runtime:process.version,records}));
if(records.some(r=>r.state==='fail'))process.exitCode=1;
