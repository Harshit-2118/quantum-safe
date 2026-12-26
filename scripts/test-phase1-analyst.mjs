// Native Node Request/Response, actual production route/service, inert fake
// identities and mocked provider transport only. No Next installation claim.
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {registerAnalystTestRoot} from './phase1-analyst-test-loader.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));registerAnalystTestRoot(root);
const {POST}=await import('../src/app/api/ai-analyst/route.ts');
const {createAnalystHandler,ANALYST_LIMITS}=await import('../src/lib/ai-analyst-service.ts');
const {DETECTION_RULES}=await import('../src/lib/crypto-rules.ts');
for (const key of ['AI_ANALYST_PROVIDER_ENABLED','AI_API_KEY','AI_BASE_URL','AI_MODEL','AI_ANALYST_APPROVED_ORIGINS'])delete process.env[key];
let unsafeFetches=0;
globalThis.fetch=async()=>{unsafeFetches++;throw Error('No real egress permitted');};
const key='SYNTHETIC_BEARER_91822';
const sourceSecret='SYNTHETIC_SOURCE_91822',pathSecret='SYNTHETIC_PATH_91822';
const deployment=()=>({enabled:true,apiKey:key,baseUrl:'https://mock.invalid/v1/',model:'INERT-MODEL',approvedOrigins:['https://mock.invalid']});
const validCore=()=>({verdict:'needs-review',quantumImpact:'Catalog guidance only.',migrationPlan:'Check supported usage.',riskNarrative:'Independent review is required.'});
const packet=(core=validCore())=>Response.json({id:'synthetic',choices:[{message:{role:'assistant',content:JSON.stringify(core)}}],usage:{total_tokens:20}});
const payload=(action='offline',catalogId='MD5')=>({version:1,catalogId,action});
function req(input=payload(),opts={}) {
  const {headers={},signal,url='http://local.invalid/api/ai-analyst',...other}=opts;
  const stream=input instanceof ReadableStream;
  return new Request(url,{method:'POST',headers:{'content-type':'application/json',...headers},
    signal,body:typeof input==='string'||stream||input instanceof Uint8Array?input:JSON.stringify(input),
    ...(stream?{duplex:'half'}:{}),...other});
}
function service(options={}) {
  const calls=[];const stats={auth:0};const {transport,authorize,...rest}=options;
  const handler=createAnalystHandler({deployment,authorize: Object.hasOwn(options,'authorize') ?
    (authorize===undefined?undefined:(r,s)=>{stats.auth++;return authorize(r,s);}) : ()=>{stats.auth++;return 'server-test-principal';},
    ...rest,transport:async(url,init)=>{calls.push({url,method:init.method,headers:new Headers(init.headers),body:JSON.parse(init.body),redirect:init.redirect,cache:init.cache,credentials:init.credentials,signal:init.signal});return transport?transport(url,init):packet();}});
  return {handler,calls,stats,send:(input=payload(),opts)=>handler(req(input,opts))};
}
async function ok(r,mode) {
  assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');
  const v=await r.json();assert.equal(v.mode,mode);assert.equal(v.verdict,'needs-review');
  assert.deepEqual(Object.keys(v).sort(),['analyzedAt','migrationPlan','mode','model','quantumImpact','riskNarrative','signals','verdict'].sort());
  assert.ok([v.quantumImpact,v.migrationPlan,v.riskNarrative,v.model,v.analyzedAt].every(x=>typeof x==='string'&&x.length>0));
  assert.ok(Array.isArray(v.signals)&&v.signals.every(x=>typeof x==='string'));
  assert.ok(!JSON.stringify(v).includes(key));return v;
}
async function denied(r,status,code) {
  assert.equal(r.status,status);assert.equal(r.headers.get('cache-control'),'no-store');
  const v=await r.json();assert.deepEqual(Object.keys(v).sort(),['code','error']);assert.equal(v.code,code);
  assert.equal(typeof v.error,'string');assert.ok(v.error.length>0);
  assert.ok([key,sourceSecret,pathSecret].every(x=>!JSON.stringify(v).includes(x)));
  return {status,code};
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function defer(){let resolve,reject;const p=new Promise((r,j)=>{resolve=r;reject=j;});return {p,resolve,reject};}
function streaming({chunks,never=false}={}) {
  let position=0,cancelled=false,pulls=0;
  const stream=new ReadableStream({pull(controller){pulls++;if(chunks&&position<chunks.length){controller.enqueue(chunks[position++]);return;}if(never)return new Promise(()=>{});controller.close();},cancel(){cancelled=true;}});
  return {stream,cancelled:()=>cancelled,pulls:()=>pulls};
}
const text=x=>new TextEncoder().encode(x);
const results=[];
async function test(id,fn){
 const start=performance.now();let observed;
 try{observed=await fn();results.push({id,state:'pass',observed,durationMs:Math.round((performance.now()-start)*1000)/1000});}
 catch(e){results.push({id,state:'fail',failure:e?.code??e?.name??'unknown',durationMs:Math.round((performance.now()-start)*1000)/1000});}
}
await test('04-01',async()=>{
 const a=await ok(await POST(req()),'offline');assert.ok(a.riskNarrative.includes('MD5'));assert.equal(unsafeFetches,0);
 return {status:200,mode:a.mode,catalog:true,providerCalls:0};
});
await test('04-02',async()=>{
 const s=service();for(const action of ['offline','provider'])await denied(await s.send(payload(action,'Not-A-Rule')),400,'invalid-request');
 assert.equal(s.calls.length,0);return {rejects:2,providerCalls:0};
});
await test('04-03',async()=>{
 const s=service();for(const id of [42,{},[],true,null])await denied(await s.send(payload('provider',id)),400,'invalid-request');
 assert.equal(s.calls.length,0);return {rejects:5,providerCalls:0};
});
await test('04-04',async()=>{
 const s=service();for(const id of ['constructor','toString','__proto__','hasOwnProperty'])await denied(await s.send(payload('provider',id)),400,'invalid-request');
 await ok(await s.send(payload()),'offline');assert.equal(s.calls.length,0);return {inheritedRejects:4,ownAccepted:1,providerCalls:0};
});
await test('04-05',async()=>{
 const s=service();await denied(await s.send({...payload('provider'),codeContext:sourceSecret}),400,'invalid-request');
 assert.equal(s.calls.length,0);return {status:400,providerCalls:0};
});
await test('04-06',async()=>{
 const s=service();await denied(await s.send({...payload('provider'),matchedText:sourceSecret}),400,'invalid-request');
 assert.equal(s.calls.length,0);return {status:400,providerCalls:0};
});
await test('04-07',async()=>{
 const s=service();await denied(await s.send({...payload('provider'),file:pathSecret}),400,'invalid-request');
 assert.equal(s.calls.length,0);return {status:400,providerCalls:0};
});
await test('04-08',async()=>{
 const s=service();const input=streaming({chunks:[text('{'),new Uint8Array(ANALYST_LIMITS.bodyBytes)],never:true});
 await denied(await s.send(input.stream),413,'body-too-large');assert.equal(input.cancelled(),true);assert.equal(s.calls.length,0);
 return {max:ANALYST_LIMITS.bodyBytes,attempted:ANALYST_LIMITS.bodyBytes+1,status:413,cancelled:true,providerCalls:0};
});
await test('04-09',async()=>{
 const s=service();for(const raw of ['{','{"version":1,"catalogId":"MD5","action":"offline",}','{"version":1,"catalogId":"MD5","action":"provider"} null',new Uint8Array([0xff])])await denied(await s.send(raw),400,'invalid-request');
 assert.equal(s.calls.length,0);return {rejects:4,providerCalls:0};
});
await test('04-10',async()=>{
 const s=service();const cases=[{...payload('provider'),extra:'x'},{...payload('provider'),recommendation:'x'},{...payload('provider'),useProvider:true},{...payload(),version:2},{...payload(),action:'PROVIDER'},'{"version":1,"catalogId":"MD5","catalog\\u0049d":"SHA-1","action":"provider"}'];
 for(const x of cases)await denied(await s.send(x),400,'invalid-request');
 await ok(await s.send(' { "action":"offline", "catalogId":"MD5", "version":1 } '),'offline');assert.equal(s.calls.length,0);
 return {rejects:cases.length,validWhitespaceAccepted:1,providerCalls:0};
});
await test('04-11',async()=>{
 await denied(await POST(req(payload('provider'))),503,'provider-disabled');
 const a=await ok(await POST(req(payload())),'offline');assert.equal(a.model,'quantumsafe-offline-analyst');assert.equal(unsafeFetches,0);
 return {offline:200,external:503,providerCalls:0};
});
await test('05-01',async()=>{
 const s=service({deployment:()=>({enabled:true,baseUrl:'https://mock.invalid'})});
 await denied(await s.send(payload('provider')),503,'provider-unavailable');assert.equal(s.calls.length,0);assert.equal(s.stats.auth,0);
 return {status:503,providerCalls:0,authCalls:0};
});
await test('05-02',async()=>{
 Object.assign(process.env,{AI_ANALYST_PROVIDER_ENABLED:'true',AI_API_KEY:key,AI_BASE_URL:'https://mock.invalid/v1',AI_MODEL:'TEST-ONLY',AI_ANALYST_APPROVED_ORIGINS:'https://mock.invalid'});
 try{await denied(await POST(req(payload('provider'),{headers:{'x-principal':'caller','x-user':'claimed','authorization':'Bearer forged'}})),403,'provider-denied');
 assert.equal(unsafeFetches,0);return {status:403,providerCalls:0,productionRouteWithoutTrustSeam:true};}
 finally{for(const k of ['AI_ANALYST_PROVIDER_ENABLED','AI_API_KEY','AI_BASE_URL','AI_MODEL','AI_ANALYST_APPROVED_ORIGINS'])delete process.env[k];}
});
await test('05-03',async()=>{
 const s=service({authorize:undefined});
 await denied(await s.send(payload('provider')),403,'provider-denied');await ok(await s.send(),'offline');assert.equal(s.calls.length,0);
 return {external:403,offline:200,providerCalls:0};
});
await test('05-04',async()=>{
 for(const auth of [()=>null,()=>{throw Error(key);},()=>({role:'admin'}),()=> 'x'.repeat(129)]){
  const s=service({authorize:auth});await denied(await s.send(payload('provider'),{headers:{'x-principal':'claimed-admin'}}),403,'provider-denied');assert.equal(s.calls.length,0);
 }
 return {denials:4,providerCalls:0};
});
await test('05-05',async()=>{
 const s=service();const a=await ok(await s.send(payload('provider')),'llm');assert.equal(s.calls.length,1);assert.equal(s.stats.auth,1);
 const c=s.calls[0];assert.equal(c.url,'https://mock.invalid/v1/chat/completions');assert.equal(c.method,'POST');assert.equal(c.headers.get('authorization'),'Bearer '+key);assert.equal(c.credentials,'omit');
 return {status:200,mode:a.mode,authorized:1,mockProviderCalls:1,approvedEndpoint:true,bearerHeaderOnly:true};
});
await test('05-06',async()=>{
 const s=service({limits:{principalQuota:2,principalRate:2}});
 for(let n=0;n<2;n++)await ok(await s.send(payload('provider')),'llm');
 assert.equal(s.calls.length,2);return {boundary:2,accepted:2,mockProviderCalls:2};
});
await test('05-07',async()=>{
 const s=service({limits:{principalQuota:2,principalRate:4}});
 for(let n=0;n<2;n++)await ok(await s.send(payload('provider')),'llm');
 await denied(await s.send(payload('provider')),429,'quota');assert.equal(s.calls.length,2);
 let principal='a';const g=service({authorize:()=>principal,limits:{globalQuota:2,globalRate:4}});
 for(const p of ['a','b']){principal=p;await ok(await g.send(payload('provider')),'llm');}
 principal='c';await denied(await g.send(payload('provider')),429,'quota');assert.equal(g.calls.length,2);
 return {principalBoundary:2,aggregateBoundary:2,denials:2,noExtraDispatch:true};
});
await test('05-08',async()=>{
 let principal='a';const entered=defer(),hold=defer();let calls=0;
 const s=service({authorize:()=>principal,limits:{globalConcurrent:1},transport:async()=>{calls++;if(calls===1){entered.resolve();return hold.p;}return packet();}});
 const first=s.send(payload('provider'));await entered.p;
 await denied(await s.send(payload('provider')),429,'busy');principal='b';await denied(await s.send(payload('provider')),429,'busy');assert.equal(calls,1);
 hold.resolve(packet());await ok(await first,'llm');await ok(await s.send(payload('provider')),'llm');assert.equal(calls,2);
 return {globalCap:1,denials:2,recovered:true,providerCalls:calls};
});
await test('05-09',async()=>{
 let now=0;const s=service({now:()=>now,limits:{principalRate:1,principalQuota:2,rateWindowMs:10,quotaWindowMs:20}});
 await ok(await s.send(payload('provider')),'llm');await denied(await s.send(payload('provider')),429,'quota');
 now=10;await ok(await s.send(payload('provider')),'llm');now=15;await denied(await s.send(payload('provider')),429,'quota');
 now=20;await ok(await s.send(payload('provider')),'llm');now=0;await denied(await s.send(payload('provider')),429,'quota');assert.equal(s.calls.length,3);
 return {rateWindowMs:10,quotaWindowMs:20,allowed:3,denials:3,clockRollbackNoReset:true};
});
await test('05-10',async()=>{
 const bases=['http://mock.invalid/v1','https://user:pass@mock.invalid','https://@mock.invalid','https://mock.invalid/v1?x=1','https://mock.invalid/v1#y','https://mock.invalid\\evil'];
 for(const baseUrl of bases){const s=service({deployment:()=>({...deployment(),baseUrl})});await denied(await s.send(payload('provider')),503,'provider-unavailable');assert.equal(s.calls.length,0);}
 return {rejects:bases.length,providerCalls:0};
});
await test('05-11',async()=>{
 const s=service({transport:async()=>new Response(null,{status:302,headers:{location:'https://unapproved.invalid/'}})});
 await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(s.calls.length,1);assert.equal(s.calls[0].redirect,'error');
 return {status:502,redirectPolicy:'error',mockCalls:1,noFollow:true};
});
await test('05-12',async()=>{
 for(const baseUrl of ['https://unapproved.invalid/v1','https://mock.invalid.evil.invalid/v1','https://other.mock.invalid/v1']){const s=service({deployment:()=>({...deployment(),baseUrl})});await denied(await s.send(payload('provider')),503,'provider-unavailable');assert.equal(s.calls.length,0);}
 return {unapprovedRejects:3,providerCalls:0};
});
await test('06-01',async()=>{
 const s=service();await ok(await s.send(payload('provider')),'llm');const {body,headers}=s.calls[0];
 const rule=DETECTION_RULES.find(r=>r.name==='MD5');assert.ok(rule);
 assert.deepEqual(Object.keys(body).sort(),['max_tokens','messages','model','temperature'].sort());
 assert.equal(body.max_tokens,800);assert.equal(body.messages.length,2);assert.equal(body.messages[0].role,'system');
 const expected={catalogId:rule.name,category:rule.category,severity:rule.severity,explanation:rule.explanation,recommendation:rule.recommendation,migrationDeadline:rule.migrationDeadline,realWorldAttack:rule.realWorldAttack,businessRisk:rule.businessRisk};
 assert.deepEqual(JSON.parse(body.messages[1].content),expected);assert.ok(!JSON.stringify(body).includes(key));assert.equal(headers.get('authorization'),'Bearer '+key);
 return {catalogFields:Object.keys(expected),onlyAllowedFields:true,bearerHeaderOnly:true,mockCalls:1};
});
await test('06-02',async()=>{
 const s=service();
 await denied(await s.send({...payload('provider'),codeContext:sourceSecret}),400,'invalid-request');assert.equal(s.calls.length,0);
 await ok(await s.send(payload('provider'),{headers:{'x-source-context':sourceSecret},url:'http://local.invalid/?source='+sourceSecret}),'llm');
 const c=s.calls[0];assert.ok(!JSON.stringify(c.body).includes(sourceSecret));assert.equal(c.headers.get('x-source-context'),null);
 return {rawSourceDenied:true,headerAndQueryNotForwarded:true,mockCalls:1};
});
await test('06-03',async()=>{
 const s=service();await denied(await s.send({...payload('provider'),line:5,file:pathSecret}),400,'invalid-request');assert.equal(s.calls.length,0);
 await ok(await s.send(payload('provider'),{headers:{'x-path':pathSecret},url:'http://local.invalid/'+pathSecret}),'llm');
 const c=s.calls[0];assert.ok(!JSON.stringify(c.body).includes(pathSecret));assert.equal(c.headers.get('x-path'),null);
 return {rawPathDenied:true,headerAndUrlNotForwarded:true,mockCalls:1};
});
await test('06-04',async()=>{
 for(const transport of [async()=>{throw Error(key);},async()=>packet({...validCore(),riskNarrative:key})]){
  const s=service({transport});await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(s.calls.length,1);
 }
 return {sanitizedTransportThrow:true,credentialEchoRefused:true,errors:2};
});
await test('06-05',async()=>{
 const methods=['log','info','debug','warn','error'];const old=Object.fromEntries(methods.map(k=>[k,console[k]]));let logs=0;
 for(const k of methods)console[k]=()=>{logs++;};
 try{const s=service({transport:async(_url,init)=>{throw Error(init.body+key);}});await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(logs,0);}
 finally{for(const k of methods)console[k]=old[k];}
 return {consoleWrites:logs,throwSanitized:true};
});
await test('06-06',async()=>{
 let cancelled=false;const s=service({transport:async()=>new Response(new ReadableStream({pull(c){c.enqueue(text(sourceSecret));},cancel(){cancelled=true;}}),{status:503,headers:{'content-type':'application/json'}})});
 await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(cancelled,true);assert.equal(s.calls.length,1);
 return {nonSuccessRejected:true,errorStreamCancelled:true,mockCalls:1,noRetry:true};
});
await test('06-07',async()=>{
 const malformed=[
  ()=>Response.json({choices:[]}),()=>Response.json({choices:[{message:{content:42}}]}),
  ()=>packet({...validCore(),verdict:'confirmed'}),()=>packet({...validCore(),quantumImpact:{nested:'x'}}),
  ()=>packet({...validCore(),riskNarrative:' '}),()=>packet({...validCore(),extra:'x'}),
  ()=>Response.json({choices:[{message:{content:'{"verdict":"needs-review","verdict":"needs-review","quantumImpact":"x","migrationPlan":"x","riskNarrative":"x"}'}}]}),
  ()=>new Response('{"choices":[],"choic\\u0065s":[]}',{headers:{'content-type':'application/json'}}),
  ()=>new Response('{"choices":[{"message":{"content":"x","content":"y"}}]}',{headers:{'content-type':'application/json'}}),
  ()=>packet({...validCore(),migrationPlan:'x'.repeat(4097)}),
  ()=>new Response('{"metadata":'+ '['.repeat(33)+'0'+']'.repeat(33)+'}',{headers:{'content-type':'application/json'}}),
 ];
 for(const transport of malformed){const s=service({transport});await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(s.calls.length,1);}
 return {invalidShapes:malformed.length,verdictPromotionRejected:true,duplicateFieldsRejected:true};
});
await test('06-08',async()=>{
 const input=streaming({chunks:[new Uint8Array(256),new Uint8Array(1)],never:true});
 const s=service({transport:async()=>new Response(input.stream,{headers:{'content-type':'application/json'}}),limits:{providerResponseBytes:256}});
 await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(input.cancelled(),true);assert.equal(s.calls.length,1);
 return {cap:256,actualAtLeast:257,streamCancelled:true,mockCalls:1};
});
await test('06-09',async()=>{
 let aborted=false;let n=0;
 const s=service({limits:{providerTimeoutMs:35},transport:async(_url,init)=>{n++;if(n>1)return packet();return new Promise((_,reject)=>init.signal.addEventListener('abort',()=>{aborted=true;reject(Error(key));},{once:true}));}});
 await denied(await s.send(payload('provider')),504,'provider-timeout');assert.equal(aborted,true);
 await sleep(0);await ok(await s.send(payload('provider')),'llm');assert.equal(n,2);
 return {timeoutMs:35,abortObserved:true,recovered:true,mockCalls:n};
});
await test('06-10',async()=>{
 const entered=defer();let aborted=false,n=0;
 const s=service({limits:{globalConcurrent:1},transport:async(_url,init)=>{n++;if(n>1)return packet();entered.resolve();return new Promise((_,reject)=>init.signal.addEventListener('abort',()=>{aborted=true;reject(Error(pathSecret));},{once:true}));}});
 const controller=new AbortController();const pending=s.send(payload('provider'),{signal:controller.signal});await entered.p;controller.abort();
 await denied(await pending,499,'cancelled');assert.equal(aborted,true);await sleep(0);await ok(await s.send(payload('provider')),'llm');assert.equal(n,2);
 return {status:499,abortObserved:true,slotRecovered:true,mockCalls:2};
});
await test('06-11',async()=>{
 const s=service({transport:async()=>new Response(null,{status:500})});
 await denied(await s.send(payload('provider')),502,'provider-failed');const a=await ok(await s.send(),'offline');
 assert.equal(a.model,'quantumsafe-offline-analyst');assert.equal(s.calls.length,1);
 return {providerError:502,explicitOffline:200,offlineMode:a.mode,mockCalls:1,noAutomaticFallback:true};
});
await test('06-12',async()=>{
 const s=service();await ok(await s.send(payload('provider')),'llm');await ok(await s.send(payload('provider')),'llm');
 assert.equal(s.calls.length,2);assert.ok(s.calls.every(c=>c.cache==='no-store'));
 return {responseNoStore:true,fetchNoStore:true,repeatedDispatches:2};
});
// Supplemental controls are additional distinct cases, not inflated task rows.
await test('extra-media-length',async()=>{
 const s=service();
 for(const media of ['text/plain','application/json; charset=latin1','application/json, application/json'])await denied(await s.send(payload(),{headers:{'content-type':media}}),415,'unsupported-media');
 for(const length of ['-1','1,2','2.1','2'])await denied(await s.send(payload(),{headers:{'content-length':length}}),400,'invalid-request');
 await denied(await s.send(payload(),{headers:{'content-length':'1025'}}),413,'body-too-large');
 await denied(await s.send(payload(),{headers:{'content-encoding':'gzip'}}),415,'unsupported-media');
 const raw=JSON.stringify(payload());await ok(await s.send(raw,{headers:{'content-length':String(text(raw).length)}}),'offline');
 return {invalidMedia:3,invalidLength:4,lengthOverflow:1,contentEncodingRejected:true,exactLengthAccepted:true};
});
await test('extra-at-body-byte-cap',async()=>{
 const s=service();const raw=JSON.stringify(payload());const padded=raw+' '.repeat(1024-text(raw).length);
 await ok(await s.send(padded),'offline');await denied(await s.send(padded+' '),413,'body-too-large');
 return {exact1024Accepted:true,over1025Rejected:true};
});
await test('extra-cancel-body-timeout',async()=>{
 const s=service({limits:{bodyTimeoutMs:30}});const stream=streaming({chunks:[text('{')],never:true});
 await denied(await s.send(stream.stream),408,'request-timeout');assert.equal(stream.cancelled(),true);
 await ok(await s.send(),'offline');return {timeout408:true,cancelled:true,recovered:true};
});
await test('extra-zero-chunks-request-response',async()=>{
 const s=service();const empty=Array.from({length:65},()=>new Uint8Array(0));const stream=streaming({chunks:empty,never:true});
 await denied(await s.send(stream.stream),400,'invalid-request');assert.equal(stream.cancelled(),true);
 const upstream=streaming({chunks:empty,never:true});const x=service({transport:async()=>new Response(upstream.stream,{headers:{'content-type':'application/json'}})});
 await denied(await x.send(payload('provider')),502,'provider-failed');assert.equal(upstream.cancelled(),true);
 return {zeroChunkCap:64,requestRejected:true,responseRejected:true,bothCancelled:true};
});
await test('extra-request-slots',async()=>{
 const s=service({limits:{requestConcurrent:1,bodyTimeoutMs:50}});const stream=streaming({chunks:[text('{')],never:true});
 const first=s.send(stream.stream);await sleep(1);await denied(await s.send(),429,'busy');
 await denied(await first,408,'request-timeout');await ok(await s.send(),'offline');
 return {requestCap:1,overflowRejected:true,slotRecovered:true};
});
await test('extra-state-cardinality',async()=>{
 let now=0,p='a';const s=service({authorize:()=>p,now:()=>now,limits:{maxPrincipals:2,quotaWindowMs:20,rateWindowMs:10}});
 for(const principal of ['a','b']){p=principal;await ok(await s.send(payload('provider')),'llm');}
 p='c';await denied(await s.send(payload('provider')),429,'quota');now=10;
 await denied(await s.send(payload('provider')),429,'quota');now=20;await ok(await s.send(payload('provider')),'llm');assert.equal(s.calls.length,3);
 return {maxPrincipals:2,churnDeniedUntilBothExpire:true,providerCalls:3};
});
await test('extra-per-principal-concurrency',async()=>{
 let principal='a';const entered=defer(),hold=defer();let n=0;
 const s=service({authorize:()=>principal,limits:{globalConcurrent:2,principalConcurrent:1},transport:async()=>{n++;if(n===1){entered.resolve();return hold.p;}return packet();}});
 const first=s.send(payload('provider'));await entered.p;await denied(await s.send(payload('provider')),429,'busy');
 principal='b';await ok(await s.send(payload('provider')),'llm');hold.resolve(packet());await ok(await first,'llm');
 assert.equal(n,2);return {principalConcurrentCap:1,distinctPrincipalAccepted:true,providerCalls:2};
});
await test('extra-uncooperative-transport-lease',async()=>{
 let principal='a';const unresolved=defer();let n=0;
 const s=service({authorize:()=>principal,limits:{globalConcurrent:1,providerTimeoutMs:25},transport:async()=>{n++;return n===1?unresolved.p:packet();}});
 await denied(await s.send(payload('provider')),504,'provider-timeout');principal='b';
 await denied(await s.send(payload('provider')),429,'busy');assert.equal(n,1);
 unresolved.resolve(packet());await sleep(0);await ok(await s.send(payload('provider')),'llm');assert.equal(n,2);
 return {leaseHeldAfterCallerTimeout:true,releasedOnActualTransportSettlement:true,providerCalls:2};
});
await test('extra-uncooperative-auth-lease',async()=>{
 const unresolved=defer();let n=0;const s=service({limits:{authConcurrent:1,authTimeoutMs:25},authorize:async()=>{n++;return n===1?unresolved.p:'trusted';}});
 await denied(await s.send(payload('provider')),504,'provider-timeout');await denied(await s.send(payload('provider')),429,'busy');assert.equal(n,1);assert.equal(s.calls.length,0);
 unresolved.resolve('trusted');await sleep(0);await ok(await s.send(payload('provider')),'llm');assert.equal(n,2);assert.equal(s.calls.length,1);
 return {leaseHeldAfterAuthTimeout:true,releasedOnActualAuthorizationSettlement:true,providerCalls:1};
});
await test('extra-quota-failed-attempt-charged',async()=>{
 const s=service({limits:{principalQuota:1},transport:async()=>new Response(null,{status:500})});
 await denied(await s.send(payload('provider')),502,'provider-failed');await denied(await s.send(payload('provider')),429,'quota');assert.equal(s.calls.length,1);
 return {failedAttemptCharged:true,noRetries:true,providerCalls:1};
});
await test('extra-no-source-promotion',async()=>{
 const s=service({transport:async()=>packet({...validCore(),verdict:'likely-false-positive'})});
 await denied(await s.send(payload('provider')),502,'provider-failed');
 const actual=s.calls[0].body.messages[0].content;assert.ok(actual.includes('no source observation')&&actual.includes('needs-review'));
 return {falsePositivePromotionRejected:true,systemPromptCatalogOnly:true};
});
await test('extra-provider-fragmentation-budget',async()=>{
 // Nonempty tiny chunks can exercise the independently bounded iteration cap.
 let n=0,cancelled=false;const upstream=new ReadableStream({pull(c){if(n++<8200)c.enqueue(new Uint8Array([32]));else c.close();},cancel(){cancelled=true;}});
 const s=service({transport:async()=>new Response(upstream,{headers:{'content-type':'application/json'}})});
 await denied(await s.send(payload('provider')),502,'provider-failed');assert.equal(cancelled,true);assert.ok(n<=8195);
 return {chunkCap:8192,cancelled:true,noProviderParse:true};
});
await test('extra-auth-clock-deadline-check',async()=>{
 // A synchronous trusted callback cannot be preempted, but expired work must
 // not dispatch merely because the JS timer was starved by that callback.
 const s=service({limits:{authTimeoutMs:5},authorize:()=>{const end=performance.now()+15;while(performance.now()<end){} return 'trusted';}});
 await denied(await s.send(payload('provider')),504,'provider-timeout');assert.equal(s.calls.length,0);
 return {timeoutCheckedAfterSyncCallback:true,providerCalls:0};
});
await test('extra-body-abort-and-recovery',async()=>{
 const s=service({limits:{requestConcurrent:1}});const control=new AbortController();
 const stream=streaming({chunks:[text('{')],never:true});const waiting=s.send(stream.stream,{signal:control.signal});await sleep(0);control.abort();
 await denied(await waiting,499,'cancelled');assert.equal(stream.cancelled(),true);await ok(await s.send(),'offline');
 return {abort499:true,readerCancelled:true,requestSlotRecovered:true};
});
await test('extra-credential-header-only-misconfiguration',async()=>{
 const encoded=Array.from(key,c=>'%'+c.charCodeAt(0).toString(16)).join('');
 const nested=encoded.replaceAll('%','%25');
 for(const baseUrl of ['https://mock.invalid/'+key, 'https://mock.invalid/'+encoded, 'https://mock.invalid/'+nested]){
  const s=service({deployment:()=>({...deployment(),baseUrl})});await denied(await s.send(payload('provider')),503,'provider-unavailable');assert.equal(s.calls.length,0);
 }
 const model=service({deployment:()=>({...deployment(),model:'prefix-'+key})});await denied(await model.send(payload('provider')),503,'provider-unavailable');assert.equal(model.calls.length,0);
 const invalidBearer=service({deployment:()=>({...deployment(),apiKey:key+' invalid'})});await denied(await invalidBearer.send(payload('provider')),503,'provider-unavailable');assert.equal(invalidBearer.calls.length,0);
 const hostKey='opaque-canary-host';const host='https://'+hostKey+'.invalid';
 const hostService=service({deployment:()=>({...deployment(),apiKey:hostKey,baseUrl:host,approvedOrigins:[host]})});
 await denied(await hostService.send(payload('provider')),503,'provider-unavailable');assert.equal(hostService.calls.length,0);
 const principalService=service({authorize:()=>key});await denied(await principalService.send(payload('provider')),403,'provider-denied');assert.equal(principalService.calls.length,0);
 const positive=service();await ok(await positive.send(payload('provider')),'llm');
 assert.equal(positive.calls.length,1);assert.ok(!positive.calls[0].url.includes(key));assert.ok(!JSON.stringify(positive.calls[0].body).includes(key));assert.equal(positive.calls[0].headers.get('authorization'),'Bearer '+key);
 return {rawEncodedNestedUrlDenials:3,modelDenied:1,hostDenied:1,bearerGrammarDenied:1,bearerAsPrincipalDenied:1,normalAuthorizedMockAccepted:1,invalidDispatches:0};
});
await test('extra-no-egress',async()=>{assert.equal(unsafeFetches,0);return {realFetchAttempts:0};});
console.log(JSON.stringify({runtime:process.version,scope:'actual native route/service via scoped type-strip resolver; provider transports mocked only',results,summary:{pass:results.filter(r=>r.state==='pass').length,fail:results.filter(r=>r.state==='fail').length}}));
if(results.some(r=>r.state==='fail'))process.exitCode=1;
