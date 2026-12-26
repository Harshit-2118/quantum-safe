#!/usr/bin/env node
// Independent DEVELOPMENT challenge. Expectations sealed in test-phase1-independent-plan.json.
// Run with candidate path and supplied TypeScript runtime. No target code, real secrets,
// external requests, or real provider calls; every fetch is a guarded inert mock.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { createHash,webcrypto } from 'node:crypto';
const [rootArg,tsArg,groupArg='all']=process.argv.slice(2);
const root=path.resolve(rootArg), runtime=path.resolve(tsArg);
const ts=createRequire(import.meta.url)(runtime);
const H=x=>createHash('sha256').update(x).digest('hex');
const plan=fs.readFileSync(new URL('./test-phase1-independent-plan.json',import.meta.url));
const PLAN_SHA='860a8bbddf9b416239226583f94e5b97bfa87f2991b3211e42b43ea454332f0f';
assert.equal(H(plan),PLAN_SHA);
const ids=new Set(JSON.parse(plan).cases.map(x=>x.id));
const supplementIds=['ID-X01','ID-X02','ID-X03','ID-X04','ID-X05','ID-X06','ID-X07','ID-X08'];
if(groupArg==='X')for(const id of supplementIds)ids.add(id);
const rows=[];
const privateMarker='FAKE_PRIVATE_PHASE1_CANARY_79';
const fakeKey='FAKE_BEARER_PHASE1_CANARY_81';
const asText=s=>typeof s==='string'?s:String(s);
function need(b,msg){if(!b)throw Error(msg);}
async function test(id,fn){
 if(!ids.has(id))throw Error('Unsealed test ID');
 if(groupArg!=='all'&&!id.startsWith('ID-'+groupArg))return;
 let observed={};
 const start=performance.now();
 try{observed=await fn();rows.push({id,status:'pass',observed,durationMs:performance.now()-start});}
 catch(e){const msg=asText(e.message);
  rows.push({id,status:'fail',reason:msg.includes(privateMarker)||msg.includes(fakeKey)?'private sentinel in diagnostic':(/^(?:[A-Za-z0-9 -]{1,180})$/.test(msg)?msg:e.name),observed,durationMs:performance.now()-start});}
}
const forbiddenFetch=async()=>{throw Error('unapproved external fetch blocked by independent harness')};
const cache=new Map(), privateLogs=[];
const logProbe=(...values)=>{try{const text=values.map(x=>typeof x==='string'?x:JSON.stringify(x)).join(' ');if(text.includes(privateMarker)||text.includes(fakeKey))privateLogs.push('private-log');}catch{}};
function loadTs(rel){
 const p=path.resolve(root,rel);need(p.startsWith(root+path.sep+'src'+path.sep),'source import outside approved src');
 if(cache.has(p))return cache.get(p).exports;
 if(p.endsWith('.json'))return JSON.parse(fs.readFileSync(p,'utf8'));
 const m={exports:{}};cache.set(p,m);
 const code=ts.transpileModule(fs.readFileSync(p,'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
 const ownRequire=n=>{
  if(n==='next/server')return {NextResponse:{json:(o,init)=>Response.json(o,init)}};
  if(['node:crypto','crypto','node:buffer','buffer','node:util','util'].includes(n))return createRequire(import.meta.url)(n);
  let base;
  if(n.startsWith('@/'))base=path.resolve(root,'src',n.slice(2));
  else if(n.startsWith('.'))base=path.resolve(path.dirname(p),n);
  else throw Error('unknown candidate import blocked');
  for(const x of [base,base+'.ts',base+'.tsx',base.replace(/\.js$/,'.ts'),path.join(base,'index.ts')]){
   if(x.startsWith(root+path.sep+'src'+path.sep)&&fs.existsSync(x)&&fs.statSync(x).isFile()){
    if(/\.mjs$/.test(x))throw Error('unexpected ESM module in transpiled helper path');
    return loadTs(path.relative(root,x));
   }
  }
  throw Error('candidate dependency not resolved');
 };
 const context=vm.createContext({module:m,exports:m.exports,require:ownRequire,Response,Request,Headers,FormData,Blob,File,ReadableStream,WritableStream,Uint8Array,ArrayBuffer,DataView,TextEncoder,TextDecoder,URL,AbortController,AbortSignal,DOMException,Buffer,crypto:webcrypto,performance,setTimeout,clearTimeout,queueMicrotask,fetch:forbiddenFetch,process:{env:{}},console:{log:logProbe,warn:logProbe,error:logProbe}});
 try{new vm.Script(code,{filename:path.basename(p)}).runInContext(context,{timeout:5000});}catch(e){cache.delete(p);throw e;}
 return m.exports;
}
const encoder=new TextEncoder();
const boundary='IndependentPhase1Boundary';
const media='multipart/form-data; boundary='+boundary;
const multipart=(parts)=>{
 let body='';
 for(const p of parts){
  body+='--'+boundary+'\r\nContent-Disposition: form-data; name="'+p.name+'"'+(p.filename?'; filename="'+p.filename+'"':'')+'\r\n'+(p.filename?'Content-Type: application/octet-stream\r\n':'')+'\r\n'+p.content+'\r\n';
 }
 body+='--'+boundary+'--\r\n';
 return encoder.encode(body);
};
const t=content=>({name:'text',content});
const f=(content,filename='inert.js')=>({name:'files',filename,content});
const tls={name:'sourceTls',content:'1'};
const req=(bytes,{length,signal,contentType=media,headers={},chunk=37,failAt=null,stall=false}={})=>{
 const events={pulls:0,cancel:0,bytes:0};let offset=0;
 const body=new ReadableStream({
  pull(c){events.pulls++;if(failAt!==null&&offset>=failAt){c.error(Error(privateMarker));return;}
   if(stall&&offset>=bytes.byteLength)return new Promise(()=>{});
   if(offset>=bytes.byteLength){c.close();return;}const end=Math.min(bytes.byteLength,offset+chunk);
   c.enqueue(bytes.slice(offset,end));events.bytes+=end-offset;offset=end;
  },
  cancel(){events.cancel++;}
 },{highWaterMark:0});
 const h={...headers,'content-type':contentType};
 if(length!==undefined)h['content-length']=asText(length);
 const request=new Request('https://local.invalid/phase1',{method:'POST',headers:h,body,duplex:'half',signal});
 return {request,events,body};
};
const timeout=async(p,ms=3000)=>{
 let timer;try{return await Promise.race([p,new Promise((_,rej)=>timer=setTimeout(()=>rej(Error('operation did not settle by watchdog')),ms))]);}finally{clearTimeout(timer);}
};
async function response(r){
 const text=await r.text();let body;try{body=JSON.parse(text)}catch{}
 return {status:r.status,noStore:/no-store/i.test(r.headers.get('cache-control')||''),safe:!text.includes(privateMarker)&&!text.includes(fakeKey),body};
}
const accepted=x=>x.status>=200&&x.status<300;
const denied=x=>x.status>=400;
const busy=x=>[429,503].includes(x.status);
const deferred=()=>{let resolve;let p=new Promise(r=>resolve=r);return {p,resolve};};
async function waitFor(f,ms=1000){const start=Date.now();while(!f()){if(Date.now()-start>ms)throw Error('condition not reached by watchdog');await new Promise(r=>setTimeout(r,1));}}
let upload;
function uploadHandler(options={}){
 if(!upload)upload=loadTs('src/lib/web-upload-admission.ts');
 const cs={parse:0,scan:0,seen:[]};
 const scan=options.scan||((admitted)=>{cs.seen.push({pasted:admitted.pasted,files:admitted.uploads.length,tls:admitted.requestedTls});return {findings:[],summary:{},coverage:{state:'synthetic'}};});
 const hand=upload.createUploadHandler((...args)=>{cs.scan++;return scan(...args);}, {
  ...options,
  limits:{bodyBytes:2048,fileBytes:128,aggregateFileBytes:256,fileCount:4,textBytes:128,tlsFileBytes:64,tlsAggregateFileBytes:128,concurrency:2,...options.limits},
  parseForm:async r=>{cs.parse++;if(options.parseForm)return options.parseForm(r);return await r.formData();}
 });
 return {hand,cs};
}
async function send(u,z){return response(await timeout(u.hand(z.request)));}
if(groupArg==='all'||groupArg==='U'){
 await test('ID-U01',async()=>{
  const u=uploadHandler(),z=req(multipart([f('inert-A','a.js'),f('inert-B','b.js'),t('𐐷 text')]));
  const r=await send(u,z);need(accepted(r)&&r.noStore&&u.cs.scan===1&&u.cs.parse===1,'valid multipart did not scan exactly once');
  need(u.cs.seen[0].files===2&&u.cs.seen[0].pasted==='𐐷 text'&&Array.isArray(r.body.findings),'multipart bytes or result shape changed');
  return {status:r.status,parse:u.cs.parse,scan:u.cs.scan,inputs:3,wire:z.events.bytes};
 });
 await test('ID-U02',async()=>{
  const hold=deferred(),started=deferred();
  const u=uploadHandler({limits:{bodyBytes:512,textBytes:1024},scan:()=>{started.resolve();return hold.p;}});
  const p=send(u,req(multipart([t('tiny')])));await timeout(started.p);
  const z=req(encoder.encode('x'.repeat(513)),{chunk:23});
  let r;try{r=await send(u,z);need(r.status===413&&u.cs.parse===1&&u.cs.scan===1,'stream overflow reached parser or scanner');need(!z.body.locked||z.events.cancel>0,'overflow reader not released');}
  finally{hold.resolve({findings:[]});}
  need(accepted(await p),'held valid request did not finish');
  // New valid request uses already resolved hold and remains accepted.
  need(accepted(await send(u,req(multipart([t('after')])))),'slot did not recover after overflow');return {status:r.status,cancel:z.events.cancel,wire:z.events.bytes,parse:u.cs.parse,scan:u.cs.scan};
 });
 await test('ID-U03',async()=>{
  const u=uploadHandler();const data=multipart([t('tiny')]);const r=await send(u,req(data,{length:1}));
  need(denied(r)&&u.cs.parse===0&&u.cs.scan===0&&r.safe,'declared actual mismatch reached parser');return {status:r.status,declared:1,actual:data.byteLength};
 });
 await test('ID-U04',async()=>{
  const n=multipart([t('x')]).byteLength;const at=512;
  const u=uploadHandler({limits:{bodyBytes:at,textBytes:at}});
  const ok=multipart([t('x'.repeat(at-n+1))]);need(ok.byteLength===at,'wire cap fixture construction failed');
  const a=await send(u,req(ok,{length:at}));const over=multipart([t('x'.repeat(at-n+2))]);
  const b=await send(u,req(over,{length:at+1}));need(accepted(a)&&b.status===413&&u.cs.parse===1&&u.cs.scan===1,'exact body cap not enforced independently');
  return {cap:at,at:a.status,over:b.status,scan:u.cs.scan};
 });
 await test('ID-U05',async()=>{
  const u=uploadHandler();const outcomes=[];
  for(const parts of [[t('same'),t('same')],[t('tiny'),{name:'other',content:'x'}],[{name:'files',content:'not a file'}],[{name:'text',filename:'x.txt',content:'x'}]]){
   const r=await send(u,req(multipart(parts)));outcomes.push(r.status);need(r.status===400&&r.safe&&!('findings' in (r.body||{})),'malformed or ambiguous multipart accepted');
  }
  need(u.cs.scan===0,'bad fields reached scan');return {outcomes,scan:u.cs.scan,parse:u.cs.parse};
 });
 await test('ID-U06',async()=>{
  const u=uploadHandler({limits:{textBytes:16,fileBytes:16,aggregateFileBytes:24}});
  const cases=[
   [multipart([t('𐐷'.repeat(4))]),true],[multipart([t('𐐷'.repeat(4)+'é')]),false],
   [multipart([f('x'.repeat(16))]),true],[multipart([f('x'.repeat(17))]),false],
   [multipart([f('x'.repeat(12),'a.js'),f('x'.repeat(12),'b.js')]),true],
   [multipart([f('x'.repeat(13),'a.js'),f('x'.repeat(12),'b.js')]),false]
  ];const statuses=[];
  for(const [bytes,valid]of cases){const r=await send(u,req(bytes));statuses.push(r.status);need(valid?accepted(r):r.status===413&&r.safe&&!('findings' in(r.body||{})),'text file or aggregate budget mismatch');}
  need(u.cs.scan===3,'rejected oversize reached scanner');return {statuses,scan:u.cs.scan,textCap:16,fileCap:16,aggregateCap:24};
 });
 await test('ID-U07',async()=>{
  const u=uploadHandler({limits:{concurrency:2}});
  const a=new AbortController(),b=new AbortController();
  const za=req(encoder.encode('abc'),{signal:a.signal,stall:true}),zb=req(encoder.encode('abc'),{signal:b.signal,stall:true});
  const pa=send(u,za),pb=send(u,zb);let attempt,after;
  try{await waitFor(()=>za.events.pulls>=2&&zb.events.pulls>=2);
   const queued=req(multipart([t('busy')]));
   attempt=await send(u,queued);need(busy(attempt)&&queued.events.pulls===0,'busy request body read or admitted');
   a.abort();const ar=await pa;need(denied(ar),'aborted reader returned success');
   after=await send(u,req(multipart([t('after')])));need(accepted(after),'aborted slot not reclaimed');
   need(zb.events.cancel===0,'unaffected request canceled');
  }finally{a.abort();b.abort();await Promise.allSettled([pa,pb]);}
  return {busy:attempt.status,recovery:after.status,scan:u.cs.scan};
 });
 await test('ID-U08',async()=>{
  const u=uploadHandler();const failed=req(encoder.encode('abc'),{failAt:3});
  const r=await send(u,failed);need(denied(r)&&r.safe&&u.cs.parse===0&&u.cs.scan===0,'reader failure leaked or parsed');
  let first=true;const p=uploadHandler({parseForm:async r=>{if(first){first=false;throw Error(privateMarker);}return r.formData();}});
  const a=await send(p,req(multipart([t('first')]))),b=await send(p,req(multipart([t('next')])));
  need(denied(a)&&a.safe&&accepted(b)&&p.cs.scan===1,'parser failure leaked or slot did not recover');
  let respondThrows=true;const q=uploadHandler({respond:(body,status)=>{if(respondThrows){respondThrows=false;throw Error(privateMarker);}return Response.json(body,{status,headers:{'cache-control':'no-store'}});}});
  const c=await send(q,req(multipart([t('first')]))),d=await send(q,req(multipart([t('again')])));
  need(denied(c)&&c.safe&&accepted(d),'response fault did not recover');return {reader:r.status,parser:a.status,parserRecovery:b.status,responseFailure:c.status,responseRecovery:d.status};
 });
 await test('ID-U09',async()=>{
  const u=uploadHandler({limits:{fileBytes:32,aggregateFileBytes:48,tlsFileBytes:16,tlsAggregateFileBytes:24}});
  const outcomes=[];
  for(const flag of [false,true]){
   for(const p of [[f('x'.repeat(33))],[f('x'.repeat(25),'a.js'),f('x'.repeat(25),'b.js')],[f('tiny')]]){
    const r=await send(u,req(multipart(flag?[...p,tls]:p)));outcomes.push(r.status);need(p[0].content==='tiny'?accepted(r):r.status===413,'normal and TLS common budgets diverge');
   }
  }
  need(u.cs.scan===2,'TLS or normal rejected input scanned');
  const extra=[];for(const parts of [[f('x'.repeat(17)),tls],[f('x'.repeat(13),'a.js'),f('x'.repeat(13),'b.js'),tls]]){
   const r=await send(u,req(multipart(parts)));extra.push(r.status);need(r.status===413,'TLS narrower budget failed full rejection');
  }
  need(u.cs.scan===2,'TLS narrow overflow scanned');return {statuses:outcomes,tlsNarrow:extra,scan:u.cs.scan};
 });
 await test('ID-U10',async()=>{
  const u=uploadHandler({limits:{concurrency:1}});
  for(let i=0;i<3;i++){
   const ac=new AbortController(),z=req(encoder.encode('abc'),{signal:ac.signal,stall:true});
   const p=send(u,z);try{await waitFor(()=>z.events.pulls>=2);ac.abort();need(denied(await p),'canceled request succeeded');}
   finally{ac.abort();await Promise.allSettled([p]);}
   const ok=await send(u,req(multipart([t('after')])));need(accepted(ok),'cancel recovery failed');
  }
  const ac=new AbortController(),z=req(encoder.encode('abc'),{signal:ac.signal,stall:true});const p=send(u,z);
  try{await waitFor(()=>z.events.pulls>=2);need(busy(await send(u,req(multipart([t('busy')])))),'slot over-released after cancellation');}
  finally{ac.abort();await Promise.allSettled([p]);}
  return {recovery:3,scan:u.cs.scan,parse:u.cs.parse};
 });
}
// Provider and writer sections are appended below from sealed plan, after interface integration.
let analyst;
const goodVerdict={verdict:'needs-review',quantumImpact:'Synthetic impact',migrationPlan:'Synthetic migration',riskNarrative:'Synthetic risk'};
const goodProvider=()=>Response.json({choices:[{message:{content:JSON.stringify(goodVerdict)}}]});
const deployment=({enabled=true,apiKey=fakeKey,baseUrl='https://provider.invalid/v1',approvedOrigins=['https://provider.invalid'],model='inert-model'}={})=>({enabled,apiKey,baseUrl,approvedOrigins,model});
const validAnalyst=action=>({version:1,catalogId:'MD5',action});
const jsonReq=(data,{headers={},signal,raw=false,stream=false,chunk=31}={})=>{
 const text=raw?data:JSON.stringify(data),bytes=encoder.encode(text);
 if(!stream)return {request:new Request('https://local.invalid/analyst',{method:'POST',headers:{'content-type':'application/json',...headers},body:bytes,signal}),events:{bytes:bytes.byteLength}};
 return req(bytes,{signal,headers,chunk,contentType:'application/json'});
};
function providerHandler(opts={}){
 if(!analyst)analyst=loadTs('src/lib/ai-analyst-service.ts');
 const calls=[];
 const transport=async (...args)=>{
  const [url,init]=args;
  let payload,auth,redirect;
  try{
   const h=new Headers(init?.headers||url?.headers);auth=h.get('authorization');
   payload=asText(init?.body??'');redirect=init?.redirect??url?.redirect;
  }catch{}
  const record={url:typeof url==='string'?url:asText(url?.url||url),payload,auth,redirect,signal:init?.signal??url?.signal};
  calls.push(record);return opts.transport?opts.transport(record,calls.length):goodProvider();
 };
 const options={...opts,transport,deployment:opts.deployment??(()=>deployment()),authorize:opts.authorize??(()=>null)};
 const h=analyst.createAnalystHandler(options);
 return {hand:h,calls};
}
const pSend=async(p,z)=>response(await timeout(p.hand(z.request)));
const goodLocal=r=>accepted(r)&&r.body?.mode==='offline';
const goodRemote=r=>accepted(r)&&r.body?.mode==='llm';
const noPrivate=r=>r.safe&&r.noStore&&!privateLogs.length;
const fallbackOrDenied=r=>denied(r)||goodLocal(r);
const defaultFakeLimits={
 bodyBytes:256,providerResponseBytes:4096,principalRate:2,globalRate:4,rateWindowMs:1000,principalQuota:10,globalQuota:20,quotaWindowMs:1000,globalConcurrent:2,maxPrincipals:3,providerTimeoutMs:100
};
if(groupArg==='all'||groupArg==='P'){
 await test('ID-P01',async()=>{
  const p=providerHandler();const local=await pSend(p,jsonReq(validAnalyst('offline')));
  const attempted=await pSend(p,jsonReq(validAnalyst('provider'),{headers:{'x-forwarded-user':'synthetic-admin','x-user-id':'synthetic-admin',authorization:'Bearer '+privateMarker}}));
  need(goodLocal(local)&&fallbackOrDenied(attempted)&&noPrivate(local)&&noPrivate(attempted)&&p.calls.length===0,'default trust accepted client identity or local regression');
  return {local:local.status,external:attempted.status,calls:p.calls.length};
 });
 await test('ID-P02',async()=>{
  const p=providerHandler({authorize:()=> 'principal'});
  const outcomes=[];for(const extra of [{codeContext:privateMarker},{matchedText:privateMarker},{file:'/fake/'+privateMarker},{source:privateMarker},{role:'admin'},{neighbor:{key:privateMarker}},{recommendation:privateMarker}]){
   const r=await pSend(p,jsonReq({...validAnalyst('provider'),...extra}));outcomes.push(r.status);need(denied(r)&&noPrivate(r)&&p.calls.length===0,'extra caller content accepted or leaked');
  }
  const good=await pSend(p,jsonReq(validAnalyst('offline')));need(goodLocal(good)&&p.calls.length===0,'canonical local control unavailable');return {denials:outcomes,local:good.status,calls:0};
 });
 await test('ID-P03',async()=>{
  const p=providerHandler({authorize:()=> 'principal',limits:{bodyBytes:128}});const outcomes=[];
  for(const bad of [{...validAnalyst('provider'),catalogId:'constructor'},{...validAnalyst('provider'),catalogId:'__proto__'},{...validAnalyst('provider'),catalogId:'not-a-catalog-id'},{...validAnalyst('provider'),catalogId:[]}]){
   const r=await pSend(p,jsonReq(bad));outcomes.push(r.status);need(denied(r)&&p.calls.length===0&&noPrivate(r),'noncanonical catalog accepted');
  }
  const duplicate='{"version":1,"catalogId":"not-a-catalog-id","catalogId":"MD5","action":"provider"}';
  const d=await pSend(p,jsonReq(duplicate,{raw:true}));outcomes.push(d.status);need(denied(d)&&p.calls.length===0,'duplicated JSON field accepted');
  const huge=await pSend(p,jsonReq('x'.repeat(129),{raw:true,stream:true,chunk:13}));outcomes.push(huge.status);need(huge.status===413&&p.calls.length===0,'oversize JSON not bounded before parse');
  const ok=await pSend(p,jsonReq(validAnalyst('offline')));need(goodLocal(ok)&&noPrivate(ok),'local recovery missing');return {outcomes,local:ok.status,calls:0};
 });
 await test('ID-P04',async()=>{
  const p=providerHandler({authorize:()=> 'principal'});privateLogs.length=0;
  const r=await pSend(p,jsonReq(validAnalyst('provider'),{headers:{'x-fake-path':'/invented/'+privateMarker,'x-fake-key':privateMarker,'authorization':'Bearer '+privateMarker}}));
  need(goodRemote(r)&&p.calls.length===1&&noPrivate(r),'authorized mock did not succeed or leaked');
  const c=p.calls[0];const payload=JSON.parse(c.payload);
  need(c.auth==='Bearer '+fakeKey&&c.url.startsWith('https://provider.invalid/'),'approved bearer or origin mismatch');
  need(!c.payload.includes(privateMarker)&&!c.payload.includes(fakeKey)&&!c.payload.includes('/invented/'),'caller source path or key appeared in prompt');
  need(Object.keys(payload).every(k=>['model','messages','temperature','max_tokens','response_format','stream'].includes(k))&&Array.isArray(payload.messages)&&payload.messages.length>=1&&payload.messages.every(m=>Object.keys(m).every(k=>['role','content'].includes(k))&&typeof m.content==='string'),'outbound payload not finite catalog prompt envelope');
  return {status:r.status,calls:1,redirect:c.redirect??null,payloadKeys:Object.keys(payload).sort(),authorizationOnly:true};
 });
 await test('ID-P05',async()=>{
  const tests=[
   providerHandler({deployment:()=>deployment({enabled:false}),authorize:()=> 'principal'}),
   providerHandler({authorize:()=>null}),
   providerHandler({authorize:()=>{throw Error(privateMarker)}}),
   providerHandler()
  ];const statuses=[];
  for(const p of tests){const r=await pSend(p,jsonReq(validAnalyst('provider'),{headers:{'x-user-id':'admin','x-forwarded-user':'admin'}}));statuses.push(r.status);need(fallbackOrDenied(r)&&p.calls.length===0&&noPrivate(r),'provider dispatched without trusted entitlement');}
  const yes=providerHandler({authorize:()=> 'principal'}),allowed=await pSend(yes,jsonReq(validAnalyst('provider')));need(goodRemote(allowed)&&yes.calls.length===1,'trusted mock authorization unavailable');return {statuses,allowed:allowed.status,calls:[...tests.map(p=>p.calls.length),yes.calls.length]};
 });
 await test('ID-P06',async()=>{
  let now=20,principal='a';const p=providerHandler({authorize:()=>principal,now:()=>now,limits:{...defaultFakeLimits,providerResponseBytes:4096}});
  const outcomes=[];
  for(const pr of ['a','a','a','b','b','c']){principal=pr;const r=await pSend(p,jsonReq(validAnalyst('provider')));outcomes.push(r.status);}
  need(outcomes[0]===200&&outcomes[1]===200&&outcomes[2]===429&&outcomes[3]===200&&outcomes[4]===200&&outcomes[5]===429&&p.calls.length===4,'principal or aggregate quota did not enforce exact boundary');
  now+=1001;principal='a';const r=await pSend(p,jsonReq(validAnalyst('provider')));need(goodRemote(r)&&p.calls.length===5,'fake clock quota recovery failed');return {outcomes,recovery:r.status,calls:5};
 });
 await test('ID-P07',async()=>{
  const hold=deferred();let first=true,aborted=false;
  const p=providerHandler({authorize:()=> 'principal',limits:{...defaultFakeLimits,globalConcurrent:1,principalRate:4,globalRate:8,providerResponseBytes:4096,providerTimeoutMs:5000},
   transport:(c)=>{if(first){first=false;return new Promise((resolve,reject)=>{c.signal?.addEventListener('abort',()=>{aborted=true;reject(Error(privateMarker));},{once:true});hold.p.then(()=>resolve(goodProvider()));});}return goodProvider();}
  });
  const ac=new AbortController(),p1=pSend(p,jsonReq(validAnalyst('provider'),{signal:ac.signal}));
  let deniedBusy,after;try{await waitFor(()=>p.calls.length===1);deniedBusy=await pSend(p,jsonReq(validAnalyst('provider')));
   need(busy(deniedBusy)&&p.calls.length===1,'concurrency cap allowed extra dispatch');
   ac.abort();const r=await p1;need(fallbackOrDenied(r)&&aborted&&r.safe,'disconnect did not abort transport');
   after=await pSend(p,jsonReq(validAnalyst('provider')));need(goodRemote(after)&&p.calls.length===2,'provider concurrency slot leaked');
  }finally{ac.abort();hold.resolve();await Promise.allSettled([p1]);}
  return {busy:deniedBusy.status,recovery:after.status,aborted,calls:p.calls.length};
 });
 await test('ID-P08',async()=>{
  const rejected=[];
  for(const url of ['https://unapproved.invalid/v1','http://provider.invalid/v1','https://synthetic:fake@provider.invalid/v1','https://provider.invalid.evil.invalid/v1']){
   const p=providerHandler({deployment:()=>deployment({baseUrl:url}),authorize:()=> 'principal'});const r=await pSend(p,jsonReq(validAnalyst('provider')));rejected.push(r.status);need(fallbackOrDenied(r)&&p.calls.length===0,'unsafe endpoint dispatched');
  }
  const p=providerHandler({authorize:()=> 'principal',transport:()=>new Response('',{status:302,headers:{location:'https://unapproved.invalid/'}})});
  const r=await pSend(p,jsonReq(validAnalyst('provider')));need(fallbackOrDenied(r)&&p.calls.length===1&&['error','manual'].includes(p.calls[0].redirect),'redirect refused incorrectly or automatic follow allowed');
  const ok=providerHandler({authorize:()=> 'principal'}),g=await pSend(ok,jsonReq(validAnalyst('provider')));need(goodRemote(g)&&ok.calls.length===1,'approved endpoint positive failed');return {rejected,redirect:r.status,policy:p.calls[0].redirect,allowed:g.status};
 });
 await test('ID-P09',async()=>{
  privateLogs.length=0;const outcomes=[];
  const payload=encoder.encode(privateMarker.repeat(90));let canceled=0;
  const variants=[
   ()=>new Response(new ReadableStream({start(c){c.enqueue(payload);},cancel(){canceled++;}}),{status:200}),
   ()=>Response.json({choices:[{message:{content:JSON.stringify({verdict:'arbitrary',quantumImpact:{x:privateMarker}})}}]}),
   ()=>new Response(privateMarker,{status:503}),
   c=>new Promise((_,reject)=>{c.signal?.addEventListener('abort',()=>reject(Error(privateMarker)),{once:true});})
  ];
  for(const transport of variants){
   const p=providerHandler({authorize:()=> 'principal',transport,limits:{...defaultFakeLimits,providerResponseBytes:256,providerTimeoutMs:40,principalRate:4,globalRate:8}});
   const r=await pSend(p,jsonReq(validAnalyst('provider')));outcomes.push(r.status);need(fallbackOrDenied(r)&&noPrivate(r)&&p.calls.length===1,'upstream failure not safely handled');
  }
  need(canceled>=1,'oversized upstream stream not canceled');return {outcomes,cancel:canceled};
 });
 await test('ID-P10',async()=>{
  let principal='p0',now=20;const p=providerHandler({authorize:()=>principal,now:()=>now,limits:{...defaultFakeLimits,providerResponseBytes:4096,principalRate:1,globalRate:16,maxPrincipals:3}});
  const statuses=[];for(let i=0;i<4;i++){principal='p'+i;statuses.push((await pSend(p,jsonReq(validAnalyst('provider')))).status);}
  need(statuses.slice(0,3).every(s=>s===200)&&statuses[3]!==200&&p.calls.length===3,'principal state cardinality unbounded or unsafe eviction');
  principal='p0';const repeated=await pSend(p,jsonReq(validAnalyst('provider')));need(repeated.status===429&&p.calls.length===3,'cardinality pressure evicted active quota');
  now+=1001;principal='p4';const rec=await pSend(p,jsonReq(validAnalyst('provider')));need(goodRemote(rec),'principal tracking did not recover after window');return {statuses,repeated:repeated.status,recovery:rec.status,calls:p.calls.length};
 });
}
let writer;
async function getWriter(){
 if(!writer)writer=await import(pathToFileURL(path.join(root,'src/lib/private-atomic-writer.mjs')).href);
 return writer.writePrivateArtifact;
}
const token=n=>n.toString(16).padStart(32,'0');
const tempFor=(dir,n)=>path.join(dir,'.qs-private-'+token(n)+'.tmp');
const errno=code=>Object.assign(Error(privateMarker),{code});
const outside=async(tag,fn)=>{
 const d=await fsp.mkdtemp(path.join(os.tmpdir(),'qs-phase1-independent-'+tag+'-'));
 try{return await fn(d,await getWriter());}finally{await fsp.rm(d,{recursive:true,force:true});}
};
const mustReject=async(p)=>{
 try{await p;throw Error('unexpected successful write');}catch(e){need(e.message!=='unexpected successful write','write unexpectedly succeeded');need(!e.message.includes(privateMarker),'unsafe raw writer diagnostic');return e;}
};
const oldWrite=(dest)=>fsp.writeFile(dest,'OLD',{mode:0o600,flag:'wx'});
const contents=p=>fsp.readFile(p,'utf8');
const leftovers=async d=>(await fsp.readdir(d)).filter(n=>n.startsWith('.qs-private-'));
function tracked(fh,o={}){
 return {stat:fh.stat.bind(fh),chmod:fh.chmod.bind(fh),writeFile:o.writeFile||fh.writeFile.bind(fh),close:o.close||fh.close.bind(fh)};
}
if(groupArg==='all'||groupArg==='W'){
 await test('ID-W01',()=>outside('collision',async(d,write)=>{
  const dest=path.join(d,'report.json'),sentinel=tempFor(d,1);await oldWrite(dest);await fsp.writeFile(sentinel,'UNRELATED',{mode:0o600,flag:'wx'});
  let attempts=0,checked=0;
  await write(dest,'NEW',{policy:'replace',randomToken:()=>token(++attempts),fs:{...fsp,open:async(...args)=>{need(await contents(dest)==='OLD','previous complete report modified before publish');checked++;return fsp.open(...args);}}});
  need(checked===2&&await contents(dest)==='NEW'&&await contents(sentinel)==='UNRELATED','collision retry lost sentinel or report');
  need((await leftovers(d)).length===1,'unexpected temp residue after successful publication');return {attempts,priorChecked:checked,sentinelPreserved:true};
 }));
 await test('ID-W02',()=>outside('collisionlimit',async(d,write)=>{
  const dest=path.join(d,'report.json'),sentinel=tempFor(d,1);await oldWrite(dest);await fsp.writeFile(sentinel,'UNRELATED',{mode:0o600,flag:'wx'});
  let attempts=0;const a=await mustReject(write(dest,'NEW',{policy:'replace',randomToken:()=>{attempts++;return token(1);}}));
  need(attempts===8&&a.code==='EEXIST','collision retry not bounded exactly');
  let opens=0;const b=await mustReject(write(dest,'NEW',{policy:'replace',randomToken:()=>token(2),fs:{...fsp,open:async()=>{opens++;throw errno('EACCES');}}}));
  need(opens===1&&b.code==='EACCES'&&await contents(dest)==='OLD'&&await contents(sentinel)==='UNRELATED','noncollision retry or prior bytes altered');
  return {collisionAttempts:attempts,openAttempts:opens,priorPreserved:true};
 }));
 await test('ID-W03',()=>outside('writeclose',async(d,write)=>{
  const dest=path.join(d,'report.json');await oldWrite(dest);
  let closes=0;
  const partial={...fsp,open:async(...args)=>{const h=await fsp.open(...args);return tracked(h,{writeFile:async()=>{await h.writeFile('P');throw errno('ENOSPC');},close:async()=>{closes++;return h.close();}});}};
  const a=await mustReject(write(dest,'NEW CONTENT',{policy:'replace',randomToken:()=>token(1),fs:partial}));
  need(a.code==='ENOSPC'&&closes===1&&await contents(dest)==='OLD'&&(await leftovers(d)).length===0,'partial write lost previous or cleanup');
  let closeAttempts=0;const closeFault={...fsp,open:async(...args)=>{const h=await fsp.open(...args);return tracked(h,{close:async()=>{if(++closeAttempts===1)throw errno('EIO');return h.close();}});}};
  const b=await mustReject(write(dest,'NEW CONTENT',{policy:'replace',randomToken:()=>token(2),fs:closeFault}));
  need(b.code==='EIO'&&closeAttempts===2&&await contents(dest)==='OLD'&&(await leftovers(d)).length===0,'close failure lost previous or cleanup');return {partialCloseAttempts:closes,closeRecoveryAttempts:closeAttempts,priorPreserved:true};
 }));
 await test('ID-W04',()=>outside('renamecleanup',async(d,write)=>{
  const dest=path.join(d,'report.json');await oldWrite(dest);let unlink=0,publish=0;
  const err=await mustReject(write(dest,'NEW',{policy:'replace',randomToken:()=>token(1),fs:{...fsp,rename:async()=>{publish++;throw errno('EXDEV');},unlink:async()=>{unlink++;throw errno('EACCES');}}}));
  need(err.code==='EXDEV'&&publish===1&&unlink===1&&await contents(dest)==='OLD','cleanup hid primary publication error or prior lost');
  const remaining=await leftovers(d);need(remaining.length===1,'unable to account for owned temp residue after cleanup error');return {primaryCode:err.code,publish,unlink,ownedResidue:remaining.length};
 }));
 await test('ID-W05',()=>outside('swap',async(d,write)=>{
  const dest=path.join(d,'report.json'),temp=tempFor(d,1),displaced=path.join(d,'owned-displaced');await oldWrite(dest);
  const swap={...fsp,open:async(...args)=>{const h=await fsp.open(...args);return tracked(h,{writeFile:async body=>{await h.writeFile(body);await fsp.rename(temp,displaced);await fsp.writeFile(temp,'UNRELATED',{mode:0o600,flag:'wx'});}});}};
  const err=await mustReject(write(dest,'NEW',{policy:'replace',randomToken:()=>token(1),fs:swap}));
  need(await contents(dest)==='OLD'&&await contents(temp)==='UNRELATED'&&await contents(displaced)==='NEW','swapped path lost or unrelated sentinel unlinked');
  return {stage:err.stage??null,priorPreserved:true,unownedSentinelPreserved:true,ownedDisplaced:true};
 }));
 await test('ID-W06',()=>outside('links',async(d,write)=>{
  const sub=path.join(d,'sub'),link=path.join(d,'link'),victim=path.join(d,'victim'),dest=path.join(d,'dest'),dangling=path.join(d,'dangling');
  await fsp.mkdir(sub,{mode:0o700});await oldWrite(victim);await fsp.symlink(sub,link,'dir');await fsp.symlink(victim,dest,'file');await fsp.symlink(path.join(d,'absent'),dangling,'file');
  const errs=[];
  errs.push(await mustReject(write(path.join(link,'unexpected'),'BAD',{policy:'replace'})));
  errs.push(await mustReject(write(dest,'BAD',{policy:'replace'})));
  errs.push(await mustReject(write(dangling,'BAD',{policy:'replace'})));
  need((await fsp.readdir(sub)).length===0&&await contents(victim)==='OLD'&&(await fsp.lstat(dest)).isSymbolicLink()&&(await fsp.lstat(dangling)).isSymbolicLink(),'linked path changed unrelated contents');
  return {stages:errs.map(e=>e.stage??null),victimPreserved:true};
 }));
 await test('ID-W07',()=>outside('same-report',async(d,write)=>{
  const dest=path.join(d,'report.json');await oldWrite(dest);const x='A'.repeat(1024),y='B'.repeat(1025);
  const p=await Promise.allSettled([write(dest,x,{policy:'replace'}),write(dest,y,{policy:'replace'})]),data=await contents(dest);
  need(p.some(c=>c.status==='fulfilled')&&(data===x||data===y)&&(await leftovers(d)).length===0,'parallel replace produced partial or missing output');
  const a=path.join(d,'a'),b=path.join(d,'b');
  await Promise.all([write(a,x,{policy:'replace'}),write(b,y,{policy:'replace'})]);
  need(await contents(a)===x&&await contents(b)===y&&(await leftovers(d)).length===0,'distinct concurrent writes not isolated');
  return {sameTargetSucceeded:p.filter(c=>c.status==='fulfilled').length,winnerBytes:Buffer.byteLength(data),distinct:2};
 }));
 await test('ID-W08',()=>outside('createonce',async(d,write)=>{
  const dest=path.join(d,'template'),gate=deferred();let entrants=0;
  const awaitPublish=async(...args)=>{entrants++;if(entrants===2)gate.resolve();await timeout(gate.p,1500);return args;};
  const io={...fsp,link:async(...a)=>fsp.link(...await awaitPublish(...a)),rename:async(...a)=>fsp.rename(...await awaitPublish(...a))};
  const x='A'.repeat(100),y='B'.repeat(101);
  const p=await Promise.allSettled([write(dest,x,{policy:'create-only',fs:io}),write(dest,y,{policy:'create-only',fs:io})]);
  need(p.filter(c=>c.status==='fulfilled').length===1&&[x,y].includes(await contents(dest)),'create only concurrent writers did not have one complete winner');
  const before=await contents(dest);await mustReject(write(dest,'OVERWRITE',{policy:'create-only'}));
  need(await contents(dest)===before&&(await leftovers(d)).length===0,'existing create only output mutated or temp leaked');
  return {sameTargetSucceeded:1,publishEntrants:entrants,existingPreserved:true};
 }));
 await test('ID-W09',async()=>{
  if(process.platform==='win32')throw Error('POSIX mode evidence unavailable');
  const {spawnSync}=await import('node:child_process');const results=[];
  for(const umask of ['000','022']){
   const p=spawnSync(process.execPath,[new URL(import.meta.url).pathname,root,runtime,'WM'+umask],{encoding:'utf8',timeout:10000});
   need(p.status===0,'isolated umask child failed');const q=JSON.parse(p.stdout);need(q.created==='600'&&q.replaced==='400'&&q.temporal==='600'&&q.umaskUnchanged,'owner only mode or umask not preserved');results.push(q);
  }
  return {children:results,platform:process.platform};
 });
 await test('ID-W10',()=>outside('pathguard',async(d,write)=>{
  const good=path.join(d,'space ü.json');await write(good,'NEW',{policy:'replace'});need(await contents(good)==='NEW','Unicode space path write failed');
  const absent=path.join(d,'missing','new'),badParent=path.join(d,'fileParent');await oldWrite(badParent);
  const a=await mustReject(write(absent,'BAD',{policy:'replace'})),b=await mustReject(write(path.join(badParent,'new'),'BAD',{policy:'replace'}));
  const input=path.join(d,'synthetic-input'),alias=path.join(d,'output-alias');await oldWrite(input);await fsp.link(input,alias);
  await mustReject(write(alias,'BAD',{policy:'create-only'}));need(await contents(input)==='OLD'&&await contents(alias)==='OLD'&&await contents(badParent)==='OLD','input alias or bad parent mutated');
  return {pathSupported:true,parentStages:[a.stage??null,b.stage??null],createOnlyAliasUnchanged:true,scope:'writer create-only alias; distinct actual CLI alias guards checked separately'};
 }));
}
if(groupArg.startsWith('WM')){
 const umask=parseInt(groupArg.slice(2),8);process.umask(umask);
 const q=await outside('mode',async(d,write)=>{
  const fresh=path.join(d,'report'),prior=path.join(d,'private-prior');let temporal=null;
  const io={...fsp,open:async(...args)=>{const h=await fsp.open(...args);temporal=((await h.stat()).mode&0o777).toString(8);return h;}};
  await write(fresh,'NEW',{policy:'replace',fs:io});
  const created=((await fsp.stat(fresh)).mode&0o777).toString(8),firstTemp=temporal;
  await fsp.writeFile(prior,'OLD',{mode:0o400,flag:'wx'});await write(prior,'REPLACED',{policy:'replace'});
  return {umask:umask.toString(8),created,temporal:firstTemp,replaced:((await fsp.stat(prior)).mode&0o777).toString(8),umaskUnchanged:process.umask()===umask};
 });console.log(JSON.stringify(q));process.exit(0);
}
if(groupArg==='all'||groupArg==='I'){
 await test('ID-I01',()=>outside('combined',async(d,write)=>{
  const u=uploadHandler({limits:{bodyBytes:512,concurrency:1}});
  const p=providerHandler({authorize:()=> 'principal'});
  const dest=path.join(d,'report');await oldWrite(dest);let rejected=0;
  for(let i=0;i<3;i++){
   const z=req(encoder.encode('x'.repeat(513)),{chunk:16});
   const bad=await send(u,z);need(bad.status===413&&!z.body.locked,'repeated oversized upload did not release reader');
   const invalid=await pSend(p,jsonReq({...validAnalyst('provider'),source:privateMarker}));
   need(denied(invalid)&&p.calls.length===0&&invalid.safe,'invalid provider attempt dispatched');
   const err=await mustReject(write(dest,'BAD',{policy:'replace',fs:{...fsp,rename:async()=>{throw errno('EIO');}}}));
   need(err.code==='EIO'&&await contents(dest)==='OLD'&&(await leftovers(d)).length===0,'failed repeated publication left temp or damaged previous');
   rejected+=3;
  }
  const pass=await send(u,req(multipart([t('tiny')]))),good=await pSend(p,jsonReq(validAnalyst('provider')));
  await write(dest,'NEW',{policy:'replace'});
  need(accepted(pass)&&goodRemote(good)&&u.cs.scan===1&&p.calls.length===1&&await contents(dest)==='NEW'&&(await leftovers(d)).length===0,'independent resource recovery failed');
  return {rejected,scan:u.cs.scan,transport:p.calls.length,remainingTemporary:0};
 }));
}
if(groupArg==='X'){
 await test('ID-X01',async()=>{
  const str='alpha\r\n--'+boundary+'suffix-is-not-delimiter\r\nomega';
  let got=null;const u=uploadHandler({scan:async admitted=>{got=await admitted.uploads[0].text();return {findings:[]};}});
  const r=await send(u,req(multipart([f(str)])));
  need(accepted(r)?got===str:denied(r)&&u.cs.scan===0&&r.safe,'preflight and native parser disagreed silently on boundary like data');
  return {status:r.status,scans:u.cs.scan,exactBytes:got===str,strictRejection:denied(r)};
 });
 await test('ID-X02',async()=>{
  const p=providerHandler({authorize:()=> 'principal'});
  const dup='{"version":1,"catalogId":"MD5","\\u0063atalogId":"MD5","action":"provider"}';
  const d=await pSend(p,jsonReq(dup,{raw:true}));need(denied(d)&&p.calls.length===0,'decoded duplicate request key accepted');
  const invalid='{"choices":[{"message":{"content":'+JSON.stringify(JSON.stringify(goodVerdict))+'}}],"\\u0063hoices":[]}';
  const q=providerHandler({authorize:()=> 'principal',transport:()=>new Response(invalid,{headers:{'content-type':'application/json'}})});
  const r=await pSend(q,jsonReq(validAnalyst('provider')));need(denied(r)&&q.calls.length===1,'decoded duplicate response key accepted');
  return {request:d.status,response:r.status};
 });
 await test('ID-X03',async()=>{
  function emptyFlood(bytes,contentType){
   let pulls=0;const body=new ReadableStream({pull(c){if(++pulls<=257)c.enqueue(new Uint8Array(0));else if(pulls===258)c.enqueue(bytes);else c.close();}},{highWaterMark:0});
   return {request:new Request('https://local.invalid/',{method:'POST',headers:{'content-type':contentType},body,duplex:'half'}),pulls:()=>pulls};
  }
  const u=uploadHandler({limits:{bodyBytes:512}}),up=emptyFlood(multipart([t('tiny')]),media);
  const a=await response(await timeout(u.hand(up.request)));
  const p=providerHandler(),pp=emptyFlood(encoder.encode(JSON.stringify(validAnalyst('offline'))),'application/json');
  const b=await response(await timeout(p.hand(pp.request)));
  need(denied(a)&&u.cs.parse===0&&u.cs.scan===0&&up.pulls()<258,'upload empty read amplification not structurally bounded');
  need(denied(b)&&pp.pulls()<258&&p.calls.length===0,'provider empty read amplification not structurally bounded');
  return {upload:a.status,uploadPulls:up.pulls(),analyst:b.status,analystPulls:pp.pulls()};
 });
 await test('ID-X04',async()=>{
  const ac=new AbortController(),hold=deferred();let started=false,aborted=false;const u=uploadHandler({limits:{concurrency:1},scan:async(_admitted,signal)=>{
   if(!started){started=true;signal.addEventListener('abort',()=>{aborted=true;},{once:true});await hold.p;throw Error(privateMarker);}return {findings:[]};
  }});
  const p=send(u,req(multipart([t('first')]),{signal:ac.signal}));let busyResult,early;
  try{await waitFor(()=>started);ac.abort();await waitFor(()=>aborted);
   busyResult=await send(u,req(multipart([t('other')])));
   need(busy(busyResult),'aborted in flight scanner work released slot before settling');
  }finally{hold.resolve();early=await p;}
  need(denied(early)&&early.safe,'stale aborted response leaked data');
  const good=await send(u,req(multipart([t('recovered')])));
  need(accepted(good)&&good.safe&&u.cs.scan===2,'scanner abort did not permit recovery after settle');return {busy:busyResult.status,aborted:early.status,recovery:good.status};
 });
 await test('ID-X05',()=>outside('swapclose',async(d,write)=>{
  const dest=path.join(d,'report'),temp=tempFor(d,1),displaced=path.join(d,'owned-displaced');await oldWrite(dest);
  const fsSwap={...fsp,open:async(...args)=>{const fh=await fsp.open(...args);return tracked(fh,{close:async()=>{await fh.close();await fsp.rename(temp,displaced);await fsp.writeFile(temp,'UNRELATED',{mode:0o600,flag:'wx'});}});}};
  const a=await mustReject(write(dest,'NEW',{policy:'replace',randomToken:()=>token(1),fs:fsSwap}));
  need(await contents(dest)==='OLD'&&await contents(temp)==='UNRELATED'&&await contents(displaced)==='NEW','close interval path swap removed unrelated sentinel');
  return {stage:a.stage??null,priorPreserved:true,unownedPreserved:true};
 }));
 await test('ID-X06',async()=>{
  const hold=deferred();let authStarted=false,first=true;
  const p=providerHandler({limits:{authConcurrent:1,authTimeoutMs:100,providerTimeoutMs:100},authorize:()=>{if(first){first=false;authStarted=true;return hold.p;}return 'trusted';}});
  const pending=pSend(p,jsonReq(validAnalyst('provider')));await waitFor(()=>authStarted);const timed=await pending;
  let b;
  try{b=await pSend(p,jsonReq(validAnalyst('provider')));need(busy(b)&&p.calls.length===0&&denied(timed),'noncooperative auth lease was freed prematurely');}
  finally{hold.resolve('trusted');}
  await new Promise(r=>setTimeout(r,5));
  const good=await pSend(p,jsonReq(validAnalyst('provider')));need(goodRemote(good)&&p.calls.length===1,'provider auth lease did not recover after actual settle');
  // Transport ignores signal until actual promise settles; timed-out lease must remain occupied.
  const holdT=deferred();let firstT=true;
  const q=providerHandler({authorize:()=> 'trusted',limits:{globalConcurrent:1,providerTimeoutMs:100},transport:()=>{if(firstT){firstT=false;return holdT.p;}return goodProvider();}});
  const timeoutResp=await pSend(q,jsonReq(validAnalyst('provider')));
  try{const r=await pSend(q,jsonReq(validAnalyst('provider')));need(denied(timeoutResp)&&busy(r)&&q.calls.length===1,'noncooperative transport freed lease before settling');}
  finally{holdT.resolve(goodProvider());}
  await new Promise(r=>setTimeout(r,5));
  const again=await pSend(q,jsonReq(validAnalyst('provider')));need(goodRemote(again)&&q.calls.length===2,'provider transport lease did not recover after actual settle');
  return {authTimed:timed.status,authBusy:b.status,authRecovery:good.status,transportTimed:timeoutResp.status,transportRecovery:again.status,calls:q.calls.length};
 });
 // Loopback-only bounded transport. Actual HTTP parser feeds WHATWG Request via
 // Node Readable.toWeb; not a Next framework/real deployed service proof.
 await test('ID-X07',async()=>{
  const http=await import('node:http');const {Readable}=await import('node:stream');
  const u=uploadHandler({limits:{bodyBytes:512,textBytes:512,concurrency:2}});
  const server=http.createServer(async(req0,res0)=>{
   if(req0.url!=='/scan'||req0.method!=='POST'){res0.writeHead(404);res0.end();return;}
   try{
    const input=new Request('https://local.invalid/scan',{method:'POST',headers:req0.headers,body:Readable.toWeb(req0),duplex:'half'});
    const r=await u.hand(input);res0.writeHead(r.status,Object.fromEntries(r.headers));res0.end(Buffer.from(await r.arrayBuffer()));
   }catch{try{res0.writeHead(500);res0.end();}catch{}}
  });
  let port;
  try{await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});port=server.address().port;}
  catch(e){throw Error(e.code==='EPERM'||e.code==='EACCES'?'local binding unavailable':'local listener failed');}
  const sendHTTP=bytes=>new Promise((resolve,reject)=>{
   const r=http.request({host:'127.0.0.1',port,path:'/scan',method:'POST',headers:{'content-type':media,'transfer-encoding':'chunked'},timeout:2000},res=>{
    let chunks=0;res.on('data',b=>{chunks+=b.length;});res.on('end',()=>resolve({status:res.statusCode,noStore:/no-store/i.test(res.headers['cache-control']||''),bytes:chunks}));
   });r.on('error',reject);r.on('timeout',()=>r.destroy(Error('local timeout')));
   for(let i=0;i<bytes.byteLength;i+=23)r.write(bytes.slice(i,i+23));r.end();
  });
  let ok,bad;
  try{ok=await timeout(sendHTTP(multipart([t('tiny')])));bad=await timeout(sendHTTP(encoder.encode('x'.repeat(513))));
   need(ok.status===200&&bad.status===413&&ok.noStore&&bad.noStore&&u.cs.parse===1&&u.cs.scan===1,'local multipart transport lost deterministic overflow response or invoked parser');
  }finally{server.closeAllConnections?.();await new Promise(r=>server.close(r));}
  return {binding:'127.0.0.1 ephemeral',small:ok.status,overflow:bad.status,parse:u.cs.parse,scan:u.cs.scan};
 });
 await test('ID-X08',()=>outside('actual-cli',async(d,_write)=>{
  const {spawnSync}=await import('node:child_process');
  const source=path.join(d,'project'),priv=path.join(d,'private');await fsp.mkdir(source,{mode:0o700});await fsp.mkdir(priv,{mode:0o700});
  await fsp.writeFile(path.join(source,'inert.js'),"import { createHash } from 'node:crypto';\ncreateHash('md5');\n",{mode:0o600,flag:'wx'});
  const report=path.join(priv,'report.json'),loader=path.join(root,'scripts/test-phase1-writer-loader.mjs');
  const env={PATH:'/usr/local/bin:/usr/bin:/bin',QS_PHASE1_RUNTIME:path.resolve(runtime,'../..'),QS_PHASE1_SOURCE_ROOT:root,PYTHONUTF8:'1'};
  const call=args=>spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',loader,path.join(root,'scripts/cli.ts'),source,'--format','json',...args],{env,encoding:'utf8',timeout:30000});
  const p=call(['--output',report]);
  need(p.status===0,'actual CLI report creation did not exit zero');
  const raw=await contents(report),mode=(await fsp.stat(report)).mode&0o777;const doc=JSON.parse(raw);
  need(mode===0o600&&doc&&typeof doc==='object','actual CLI report mode or JSON invalid');
  const reviews=path.join(priv,'reviews.json'),alias=path.join(priv,'alias.json');await fsp.writeFile(reviews,'INERT_ALIAS_SENTINEL',{mode:0o600,flag:'wx'});await fsp.link(reviews,alias);
  const q=call(['--reviews',reviews,'--output',alias]);
  need(q.status===2&&await contents(reviews)==='INERT_ALIAS_SENTINEL'&&await contents(alias)==='INERT_ALIAS_SENTINEL','actual CLI input alias guard failed');
  const p2=call(['--output',report]);need(p2.status===0&&((await fsp.stat(report)).mode&0o777)===0o600,'actual CLI report replacement failed');
  return {exit:p.status,mode:mode.toString(8),reportSha256:H(raw),reportBytes:Buffer.byteLength(raw),aliasExit:q.status,replacementExit:p2.status,scope:'ordinary native Node type strip plus supplied TS and Ajv loader; no Next or tsx'};
 }));
}
const result={suite:'phase1-independent-development-v1',planSha256:PLAN_SHA,runtime:{node:process.version,typescript:ts.version,platform:process.platform},scope:'actual WHATWG Request and multipart parser through transpiled admission and analyst handlers; guarded mock provider only; real disposable FS writer plus injected failure seams',tests:rows};
console.log(JSON.stringify(result));
if(rows.some(x=>x.status!=='pass'))process.exitCode=1;
