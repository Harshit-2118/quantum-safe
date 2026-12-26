// Real Web Request/ReadableStream/FormData/Response, local only. Large boundary
// cases use injected inert scanner; ordinary small/finding-cap cases use POST.
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
import {createUploadHandler} from '../src/lib/web-upload-admission.ts';
import {UPLOAD_LIMITS as L} from '../src/lib/web-upload-limits.ts';
import {POST} from '../src/app/api/route.ts';

const url='https://scanner.invalid/api', boundary='Phase1SafeMultipartBoundary';
const encoder=new TextEncoder(), text=s=>encoder.encode(s);
const canary='OpaqueUploadFailureCanary';
const type='multipart/form-data; boundary='+boundary;
const raw=(parts,ending='--'+boundary+'--\r\n')=>{
 const bytes=[];for(const p of parts){
  const disp='Content-Disposition: form-data; name="'+p.key+'"'+(p.filename===undefined?'':'; filename="'+p.filename+'"');
  bytes.push(Buffer.from('--'+boundary+'\r\n'+disp+'\r\n'+(p.filename===undefined?'':'Content-Type: application/octet-stream'+(p.pad?' ; x="'+ 'x'.repeat(p.pad)+'"':'')+'\r\n')+'\r\n'));
  bytes.push(typeof p.value==='string'?Buffer.from(p.value):Buffer.from(p.value));bytes.push(Buffer.from('\r\n'));
 }
 bytes.push(Buffer.from(ending));return Buffer.concat(bytes);
};
const part=(key,value,filename,pad)=>({key,value,filename,pad});
const req=(body,headers={},signal)=>new Request(url,{method:'POST',headers:{'content-type':type,...headers},body,signal,duplex:'half'});
const form=(pairs)=>{const f=new FormData();for(const [k,v] of pairs)f.append(k,v);return new Request(url,{method:'POST',body:f});};
const paste=(value='MD5;')=>form([['text',value]]);
const fpart=(size,i=0,ext='bin')=>part('files',new Uint8Array(size).fill(65),'inert-'+i+'.'+ext);
function counted(options={}) {
 const calls={parse:0,scan:0,respond:0}; let seen;
 const handler=createUploadHandler(async (input,signal)=>{
  calls.scan++;seen=input;
  if (options.scan) return options.scan(input,signal);
  return { scope:'synthetic',files:input.uploads.length,bytes:input.uploads.reduce((n,f)=>n+f.size,0),textBytes:input.pasted===null?0:Buffer.byteLength(input.pasted),tls:input.requestedTls };
 },{ ...options,parseForm:async r=>{calls.parse++;return options.parseForm?options.parseForm(r):r.formData();}, ...(options.respond?{respond:(v,s)=>{calls.respond++;return options.respond(v,s);}}:{})});
 return {handler,calls,get seen(){return seen;}};
}
async function expectError(response,status,code) {
 assert.equal(response.status,status); assert.equal(response.headers.get('cache-control'),'no-store');
 const data=await response.json(); assert.deepEqual(Object.keys(data).sort(),['code','error']);assert.equal(data.code,code);assert(!JSON.stringify(data).includes(canary));
}
const bad=r=>expectError(r,400,'malformed-input'), large=r=>expectError(r,413,'input-too-large'), busy=r=>expectError(r,503,'scan-busy');
const cases=[];
function test(id,fn){cases.push([id,fn]);}
function noWork(c){assert.deepEqual([c.calls.parse,c.calls.scan],[0,0]);}
const defer=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
function streaming(size, {signal,error=false}={}) {
 let pulled=0,cancelled=0;let i=0;
 const chunk=new Uint8Array(size);
 const stream=new ReadableStream({pull(c){i++;if(error&&i===2){c.error(new Error(canary));return;}pulled++;c.enqueue(chunk);},cancel(){cancelled++;}}, {highWaterMark:0});
 return {request:req(stream,{},signal),get pulled(){return pulled},get cancelled(){return cancelled}};
}
test('01-01-body-absent',async()=>{const c=counted();await bad(await c.handler(new Request(url,{method:'POST',headers:{'content-type':type}})));noWork(c);});
test('01-02-invalid-media',async()=>{const c=counted();for(const r of [new Request(url,{method:'POST',body:'text'}),new Request(url,{method:'POST',body:new URLSearchParams({text:'MD5;'})}),req(raw([part('text','MD5;')]),{'content-type':'application/json'})])await bad(await c.handler(r));noWork(c);});
test('01-03-boundary-required',async()=>{let c=counted();for(const h of ['multipart/form-data','multipart/form-data; boundary=""','multipart/form-data; boundary=a; boundary=b'])await bad(await c.handler(req('inert',{'content-type':h})));noWork(c);});
test('01-04-small-form',async()=>{const c=counted();const r=await c.handler(form([['files',new File(['A'],'a.js')],['files',new File(['B'],'b.js')],['text','MD5;']]));assert.equal(r.status,200);assert.deepEqual(await r.json(),{scope:'synthetic',files:2,bytes:2,textBytes:4,tls:false});assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('01-05-declared-at-actual-cap',async()=>{const c=counted();const fileParts=Array.from({length:9},(_,i)=>fpart(i<8?L.aggregateFileBytes/8:0,i));const items=[...fileParts,part('text','x'.repeat(L.textBytes))];let body=raw(items);let remaining=L.bodyBytes-body.byteLength;
 for(let i=0;i<fileParts.length&&remaining>0;i++){let pad=Math.min(7500,remaining-7);fileParts[i].pad=pad;remaining=L.bodyBytes-raw(items).byteLength;}
 body=raw(items);assert.equal(body.byteLength,L.bodyBytes);const r=await c.handler(req(body,{'content-length':String(body.byteLength)}));assert.equal(r.status,200);assert.equal((await r.json()).bytes,L.aggregateFileBytes);assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('01-06-declared-one-over',async()=>{const c=counted();const r=req(raw([part('text','MD5;')]),{'content-length':String(L.bodyBytes+1)});await large(await c.handler(r));noWork(c);});
test('01-07-missing-length-valid',async()=>{const c=counted();const r=paste();assert.equal(r.headers.get('content-length'),null);assert.equal((await c.handler(r)).status,200);assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('01-08-stream-over-cap',async()=>{const c=counted(),s=streaming(128*1024);await large(await c.handler(s.request));assert(s.pulled*128*1024>L.bodyBytes);assert(s.pulled*128*1024<=L.bodyBytes+128*1024);noWork(c);});
test('01-09-declared-smaller-than-actual',async()=>{const c=counted(),body=raw([part('text','MD5;')]);await bad(await c.handler(req(body,{'content-length':String(body.byteLength-1)})));noWork(c);});
test('01-10-malformed-length',async()=>{const c=counted(),body=raw([part('text','ok')]);for(const length of ['-1','+1','1.2','1e3','abc','1, 2'])await bad(await c.handler(req(body,{'content-length':length})));noWork(c);});
test('01-11-reader-failure',async()=>{const c=counted(),s=streaming(2,{error:true});await bad(await c.handler(s.request));assert.equal(s.request.body.locked,false);noWork(c);});
test('01-12-reader-cancellation',async()=>{const c=counted(),s=streaming(128*1024);await large(await c.handler(s.request));assert.equal(s.cancelled,1);assert.equal(s.request.body.locked,false);noWork(c);});
test('02-01-text-only-compatibility',async()=>{const r=await POST(paste());assert.equal(r.status,200);const data=await r.json();assert.equal(data.coverage.entries[0].input,'paste');assert.equal(data.findings.length,1);assert.equal(data.findings[0].rule.name,'MD5');});
test('02-02-empty-text',async()=>{const c=counted();await bad(await c.handler(paste('')));await bad(await c.handler(paste(' \t\r\n')));noWork(c);});
test('02-03-unicode-wire-bytes',async()=>{const c=counted();const over='😀'.repeat(L.textBytes/4)+'é';assert(over.length<L.textBytes);await large(await c.handler(paste(over)));noWork(c);const at=over.slice(0,-1);const r=await c.handler(paste(at));assert.equal((await r.json()).textBytes,L.textBytes);});
test('02-04-text-at-cap',async()=>{const c=counted();const r=await c.handler(req(raw([part('text','x'.repeat(L.textBytes))])));assert.equal(r.status,200);assert.equal((await r.json()).textBytes,L.textBytes);});
test('02-05-text-over-cap',async()=>{const c=counted();await large(await c.handler(req(raw([part('text','x'.repeat(L.textBytes+1))]))));noWork(c);});
test('02-06-file-at-cap',async()=>{const c=counted();const input=fpart(L.fileBytes);const r=await c.handler(req(raw([input])));assert.equal(r.status,200);assert.equal((await r.json()).bytes,L.fileBytes);const hash=x=>createHash('sha256').update(x).digest('hex');assert.equal(hash(new Uint8Array(await c.seen.uploads[0].arrayBuffer())),hash(input.value));});
test('02-07-file-over-cap',async()=>{const c=counted();await large(await c.handler(req(raw([fpart(L.fileBytes+1)]))));noWork(c);});
test('02-08-file-count-at-cap',async()=>{const c=counted();const r=await c.handler(req(raw(Array.from({length:L.fileCount},(_,i)=>fpart(1,i)))));assert.equal(r.status,200);assert.equal((await r.json()).files,L.fileCount);});
test('02-09-file-count-over-cap',async()=>{const c=counted();await large(await c.handler(req(raw(Array.from({length:L.fileCount+1},(_,i)=>fpart(1,i))))));noWork(c);});
test('02-10-aggregate-over-cap',async()=>{const c=counted();const files=[fpart(L.fileBytes,0),fpart(L.fileBytes,1)];const ok=await c.handler(req(raw(files)));assert.equal(ok.status,200);assert.equal((await ok.json()).bytes,L.aggregateFileBytes);await large(await c.handler(req(raw([...files,fpart(1,2)]))));assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('02-11-duplicate-singletons',async()=>{const c=counted();for(const ps of [[part('text','ok'),part('text','ok')],[part('text','ok'),part('sourceTls','1'),part('sourceTls','1')],[part('text','ok'),part('sourceTls','0')],[part('files','not-file')],[part('text','not-text','a.js')]])await bad(await c.handler(req(raw(ps))));noWork(c);});
test('02-12-unexpected-form-key',async()=>{const c=counted();await bad(await c.handler(req(raw([part('text','ok'),part(canary,'value')]))));noWork(c);});
test('03-01-normal-scan-accepted',async()=>{const r=await POST(form([['files',new File(["const a = 'MD5';"],'first.js')],['files',new File(['SHA1;'],'second.js')]]));assert.equal(r.status,200);const d=await r.json();assert.equal(d.coverage.inputsAttempted,2);assert.equal(d.coverage.entries[0].mode,'syntax');assert.equal(d.sourceTls,undefined);});
test('03-02-tls-opt-in-accepted',async()=>{const r=await POST(form([['sourceTls','1'],['files',new File(["import tls from 'node:tls';tls.connect({host:'example.invalid',rejectUnauthorized:false})"],'test.js')]]));assert.equal(r.status,200);const d=await r.json();assert.equal(d.sourceTls.version,'tls-source-1');assert.equal(d.sourceTls.coverage.node.inputs,1);assert(d.sourceTls.observations.length>0);});
test('03-03-tls-aggregate-rejected',async()=>{const c=counted();const files=Array.from({length:4},(_,i)=>fpart(L.tlsFileBytes,i,'js'));const at=await c.handler(req(raw([...files,part('sourceTls','1')])));assert.equal(at.status,200);const over=[...files,fpart(1,4,'js')];await large(await c.handler(req(raw([...over,part('sourceTls','1')]))));assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);const norm=await c.handler(req(raw(over)));assert.equal(norm.status,200);});
test('03-04-no-scan-on-oversized',async()=>{const c=counted();await large(await c.handler(req(raw([part('text','valid'),fpart(L.fileBytes+1)]))));assert.equal(c.calls.scan,0);await large(await c.handler(req(raw([part('sourceTls','1'),fpart(L.tlsFileBytes+1,0,'ts')]))));assert.equal(c.calls.scan,0);});
test('03-05-no-parse-on-body-overflow',async()=>{const c=counted(),s=streaming(L.bodyBytes+1);await large(await c.handler(s.request));assert.equal(c.calls.parse,0);assert.equal(c.calls.scan,0);});
test('03-06-no-partial-findings-on-rejection',async()=>{const c=counted();const r=await c.handler(req(raw([part('text','MD5;'),part('wrong','invalid')])));await bad(r);noWork(c);});
test('03-07-abort-releases-slot',async()=>{const ac=new AbortController(),started=defer(),wait=defer();let cancelled=0;const c=counted({limits:{concurrency:1}});const stream=new ReadableStream({pull(){started.resolve();return wait.promise},cancel(){cancelled++;wait.resolve();}},{highWaterMark:0});const pending=c.handler(req(stream,{},ac.signal));await started.promise;await busy(await c.handler(paste()));ac.abort();await bad(await pending);assert.equal(cancelled,1);assert.equal((await c.handler(paste())).status,200);assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('03-08-capacity-exhaustion',async()=>{const open=defer(),entered=defer();let count=0;const c=counted({scan:async()=>{if(++count===L.concurrency)entered.resolve();await open.promise;return {ok:true}}});const pending=Array.from({length:L.concurrency},()=>c.handler(paste()));await entered.promise;await busy(await c.handler(paste()));assert.equal(c.calls.parse,L.concurrency);open.resolve();for(const p of pending)assert.equal((await p).status,200);assert.equal((await c.handler(paste())).status,200);});
test('03-09-slot-recovery-parser-throw',async()=>{let once=true;const c=counted({limits:{concurrency:1},parseForm:async r=>{if(once){once=false;await r.formData();throw new Error(canary);}return r.formData();}});await bad(await c.handler(paste()));assert.equal(c.calls.scan,0);assert.equal((await c.handler(paste())).status,200);});
test('03-10-parallel-isolation',async()=>{const entered=defer(),release=defer();let n=0;const c=counted({scan:async x=>{if(++n===2)entered.resolve();await release.promise;return {result:x.pasted}}});const a=c.handler(paste('first')), b=c.handler(paste('second'));await entered.promise;release.resolve();assert.deepEqual(await(await a).json(),{result:'first'});assert.deepEqual(await(await b).json(),{result:'second'});});
test('03-11-response-cache-policy',async()=>{const ok=await POST(paste());assert.equal(ok.headers.get('cache-control'),'no-store');const c=counted({scan:()=>{throw new Error(canary)}});await expectError(await c.handler(paste()),500,'scan-unavailable');const huge=counted({limits:{bodyBytes:32}});await large(await huge.handler(paste()));await bad(await c.handler(req('malformed')));});
test('03-12-sanitized-client-errors',async()=>{const c=counted({scan:()=>{throw new Error(canary)}});await expectError(await c.handler(paste()),500,'scan-unavailable');const d=counted({parseForm:async()=>{throw Error(canary)}});await bad(await d.handler(paste()));});
test('late-declared-truncated',async()=>{const c=counted(),body=raw([part('text','x')]);await bad(await c.handler(req(body,{'content-length':String(body.byteLength+1)})));noWork(c);});
test('malformed-framing',async()=>{const c=counted();for(const body of ['preamble'+raw([part('text','x')]),raw([part('text','x')],'--'+boundary+'--junk'),raw([part('text','x')],'')])await bad(await c.handler(req(body)));noWork(c);});
test('duplicate-disposition-parameter',async()=>{const c=counted();let wire=raw([part('text','x')]).toString().replace('name="text"','name="text"; name="files"');await bad(await c.handler(req(wire)));noWork(c);});
test('quoted-boundary',async()=>{const c=counted();const r=await c.handler(req(raw([part('text','value')]),{'content-type':'Multipart/Form-Data; boundary="'+boundary+'"'}));assert.equal(r.status,200);assert.equal(c.seen.pasted,'value');});
test('binary-wire-fidelity',async()=>{const c=counted();const value=Buffer.from([0,255,1,13,10,45,45,66,0]);const r=await c.handler(req(raw([part('files',value,'unicode-水.txt')])));assert.equal(r.status,200);assert.deepEqual(Buffer.from(await c.seen.uploads[0].arrayBuffer()),value);assert.equal(c.seen.uploads[0].name,'unicode-水.txt');});
test('header-limit-before-parser',async()=>{const c=counted();await large(await c.handler(req(raw([fpart(1,0,'bin'),part('files',text('b'),'b.bin',L.headerBytes)]))));noWork(c);});
test('body-deadline-cleanup',async()=>{const c=counted({limits:{concurrency:1,readMilliseconds:20}});let cancelled=0;const s=new ReadableStream({pull(){return new Promise(()=>{});},cancel(){cancelled++;}}, {highWaterMark:0});await bad(await c.handler(req(s)));assert.equal(cancelled,1);assert.equal((await c.handler(paste())).status,200);});
test('response-construction-releases-slot',async()=>{let once=true;const c=counted({limits:{concurrency:1},respond:(data,status)=>{if(once){once=false;throw Error(canary);}return Response.json(data,{status,headers:{'cache-control':'no-store'}})}});await expectError(await c.handler(paste()),500,'scan-unavailable');assert.equal((await c.handler(paste())).status,200);});
test('scanner-abort-holds-slot-until-settled',async()=>{const entered=defer(),release=defer(),ac=new AbortController();let n=0;const c=counted({limits:{concurrency:1},scan:async()=>{if(++n===1){entered.resolve();await release.promise;}return {ok:true}}});const pending=c.handler(req(raw([part('text','x')]),{},ac.signal));await entered.promise;ac.abort();await busy(await c.handler(paste()));release.resolve();await bad(await pending);assert.equal((await c.handler(paste())).status,200);});
test('analysis-finding-cap',async()=>{await large(await POST(paste('MD5;\n'.repeat(L.findingCount+1))));const r=await POST(paste('MD5;\n'.repeat(L.findingCount)));assert.equal(r.status,200);assert.equal((await r.json()).findings.length,L.findingCount);});
test('body-over-parser-bypass',async()=>{const c=counted();const r=paste('inert');Object.defineProperty(r,'formData',{value:()=>{throw Error(canary)}});Object.defineProperty(r,'clone',{value:()=>{throw Error(canary)}});Object.defineProperty(r.body,'tee',{value:()=>{throw Error(canary)}});assert.equal((await c.handler(r)).status,200);assert.equal(c.calls.parse,1);});
test('response-size-limit',async()=>{const c=counted({limits:{responseBytes:128},scan:()=>({data:'x'.repeat(200)})});await large(await c.handler(paste()));});
test('zero-progress-read-cap',async()=>{const c=counted();const s=streaming(0);await bad(await c.handler(s.request));assert.equal(s.pulled,L.maxEmptyReads+1);assert.equal(s.cancelled,1);noWork(c);});
test('tiny-fragment-structural-read-cap',async()=>{const c=counted({limits:{maxReadCalls:64}}),s=streaming(1);await large(await c.handler(s.request));assert.equal(s.pulled,64);assert.equal(s.cancelled,1);noWork(c);});
test('small-one-byte-fragmented-multipart',async()=>{const c=counted();const wire=raw([part('text','fragmented')]);let at=0;const stream=new ReadableStream({pull(x){if(at===wire.length)x.close();else x.enqueue(wire.subarray(at,++at))}},{highWaterMark:0});const r=await c.handler(req(stream));assert.equal(r.status,200);assert.equal(c.seen.pasted,'fragmented');});
test('monotonic-read-deadline-under-immediate-chunks',async()=>{const c=counted({limits:{readMilliseconds:1,maxReadCalls:65536,maxEmptyReads:65536}});const s=streaming(1);await bad(await c.handler(s.request));assert(s.cancelled===1&&s.pulled<65536);noWork(c);});
test('parser-preflight-divergence',async()=>{const c=counted({parseForm:async r=>{await r.formData();const f=new FormData();f.append('text','different');return f;}});await bad(await c.handler(paste('original')));assert.deepEqual([c.calls.parse,c.calls.scan],[1,0]);});
test('parser-file-size-divergence',async()=>{const c=counted({parseForm:async r=>{await r.formData();const f=new FormData();f.append('files',new File(['wrong-size'],'a.js'));return f;}});await bad(await c.handler(req(raw([part('files','a','a.js')]))));assert.deepEqual([c.calls.parse,c.calls.scan],[1,0]);});
test('boundary-like-invalid-suffix-no-truncated-report',async()=>{const c=counted();const value=Buffer.from('abc\r\n--'+boundary+'X\r\nmore');const wire=raw([part('files',value,'quoted-水.txt')]);let native;try{native=await req(wire).formData()}catch{native=null;}const r=await c.handler(req(wire));if(native===null){await bad(r);assert.deepEqual([c.calls.parse,c.calls.scan],[1,0]);}else{assert.equal(r.status,200);assert.deepEqual(Buffer.from(await c.seen.uploads[0].arrayBuffer()),value);}const positive=Buffer.from('abc\r\n--'+boundary.slice(0,-1)+'X\r\nmore');const ok=await c.handler(req(raw([part('files',positive,'quoted-水.txt')])));assert.equal(ok.status,200);assert.deepEqual(Buffer.from(await c.seen.uploads[0].arrayBuffer()),positive);});
test('bom-text-byte-fidelity',async()=>{const c=counted();const value='\uFEFFMD5;';let r=await c.handler(paste(value));assert.equal(r.status,200);assert.equal(c.seen.pasted,value);assert.equal((await r.json()).textBytes,Buffer.byteLength(value));});
test('logical-line-work-cap-at-boundary',async()=>{const c=counted();const value='x\n'.repeat(L.logicalLineCount-1)+'x';const r=await c.handler(req(raw([part('text',value)])));assert.equal(r.status,200);assert.equal(c.seen.pasted,value);assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('logical-line-over-before-parser',async()=>{const c=counted();const value='x\n'.repeat(L.logicalLineCount)+'x';await large(await c.handler(req(raw([part('files',value,'many-lines.txt')]))));noWork(c);});
test('logical-lines-aggregate-crlf-and-bare-cr',async()=>{const c=counted();const half=L.logicalLineCount/2;const a='x\r\n'.repeat(half-1)+'x\rX',b='x\n'.repeat(half-1)+'x';const ps=[part('files',a,'a.txt'),part('files',b,'b.txt')];assert.equal((await c.handler(req(raw(ps)))).status,200);await large(await c.handler(req(raw([...ps,part('text','x')]))));assert.deepEqual([c.calls.parse,c.calls.scan],[1,1]);});
test('browser-disposition-literal-backslash',async()=>{const c=counted({limits:{tlsFileBytes:4}});const name='case.j\\s',value='12345';let r=await c.handler(form([['sourceTls','1'],['files',new File([value],name)]]));assert.equal(r.status,200);assert.equal(c.seen.uploads[0].name,name);assert.equal(await c.seen.uploads[0].text(),value);assert.equal(c.seen.requestedTls,true);const trailing='case.js\\';r=await c.handler(form([['files',new File([value],trailing)]]));assert.equal(r.status,200);assert.equal(c.seen.uploads[0].name,trailing);assert.equal(await c.seen.uploads[0].text(),value);});
test('browser-disposition-real-tls-suffix-denial',async()=>{const c=counted({limits:{tlsFileBytes:4}});await large(await c.handler(form([['sourceTls','1'],['files',new File(['12345'],'case.j\\s.js')]])));noWork(c);});
test('parser-tls-filename-classification-divergence',async()=>{const c=counted({parseForm:async r=>{await r.formData();const f=new FormData();f.append('sourceTls','1');f.append('files',new File(['x'],'other.js'));return f;}});await bad(await c.handler(form([['sourceTls','1'],['files',new File(['x'],'other.txt')]])));assert.deepEqual([c.calls.parse,c.calls.scan],[1,0]);});
test('invalid-text-utf8' ,async()=>{const c=counted();await bad(await c.handler(req(raw([part('text',new Uint8Array([0xc0,0xaf]))]))));noWork(c);});
const report={},details=[];
for(const [id,run]of cases){let t=performance.now();try{await run();report[id]='pass';details.push({id,status:'pass',elapsedMs:+(performance.now()-t).toFixed(3)})}catch(e){report[id]='fail';details.push({id,status:'fail',elapsedMs:+(performance.now()-t).toFixed(3),errorType:e?.name??'Error'});console.error(id+': '+(e?.name??'Error'));}}
const fail=Object.values(report).filter(x=>x==='fail').length;console.log(JSON.stringify({tests:report,details,checks:cases.length,pass:cases.length-fail,fail,runtime:process.version,limits:L,mode:'native Web APIs, actual POST small/finding-cap; parser/scanner seams for finite stress controls'}));process.exitCode=fail?1:0;
