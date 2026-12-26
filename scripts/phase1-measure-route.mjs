// Direct actual POST handler via Web Request; baseline shim resolves only
// framework response construction. No HTTP listener, no network, no targets.
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';
const root=resolve(process.argv[2]),kind=process.argv[3];
assert(['body','parallel'].includes(kind));
const count=kind==='parallel'?6:1, payloadBytes=6*1024*1024, chunkBytes=64*1024;
let parseCalls=0,parseActive=0,parsePeak=0;
const original=Request.prototype.formData;
Request.prototype.formData=async function(...args){
 parseCalls++;parseActive++;parsePeak=Math.max(parsePeak,parseActive);
 try{return await original.apply(this,args);}finally{parseActive--;}
};
const {POST}=await import(pathToFileURL(resolve(root,'src/app/api/route.ts')).href);
assert.equal(typeof POST,'function');
const boundary='phase1-deterministic-inert-multipart';
const header=new TextEncoder().encode('--'+boundary+'\r\nContent-Disposition: form-data; name="forbidden"; filename="fixture.bin"\r\nContent-Type: application/octet-stream\r\n\r\n');
const footer=new TextEncoder().encode('\r\n--'+boundary+'--\r\n');
function request(){
 const state={sent:0,payloadSent:0,cancelled:false,stage:'header'};
 const stream=new ReadableStream({
  async pull(controller){
   await new Promise(resolve=>setImmediate(resolve));
   if(state.stage==='header'){controller.enqueue(header);state.sent+=header.length;state.stage='payload';return;}
   if(state.payloadSent<payloadBytes){
    const n=Math.min(chunkBytes,payloadBytes-state.payloadSent),chunk=new Uint8Array(n);chunk.fill(97);
    controller.enqueue(chunk);state.payloadSent+=n;state.sent+=n;return;
   }
   if(state.stage!=='done'){controller.enqueue(footer);state.sent+=footer.length;state.stage='done';controller.close();}
  },
  cancel(){state.cancelled=true;}
 });
 return{state,request:new Request('http://phase1.invalid/api',{method:'POST',headers:{'Content-Type':'multipart/form-data; boundary='+boundary},body:stream,duplex:'half'})};
}
const before=process.memoryUsage().rss,started=performance.now();
const inputs=Array.from({length:count},request);
const values=await Promise.all(inputs.map(async x=>{
 const r=await POST(x.request);
 const doc=await r.json();assert(doc&&typeof doc.error==='string');
 assert(!Object.hasOwn(doc,'findings'));
 return{status:r.status,cache:r.headers.get('cache-control'),sent:x.state.sent,cancelled:x.state.cancelled};
}));
const elapsedMs=performance.now()-started,parseCallsOversize=parseCalls,parsePeakOversize=parsePeak;
assert.equal(parseActive,0);
// Recovery control: one legitimate small request after all invalid/overflow
// streams finish, demonstrating available slot and no universal refusal.
const small=new FormData();small.append('text','const value = 1;');
const valid=new Request('http://phase1.invalid/api',{method:'POST',body:small});
const after=await POST(valid),doc=await after.json();
assert.equal(after.status,200);assert(Array.isArray(doc.findings));assert.equal(parseActive,0);
console.log(JSON.stringify({kind,count,payloadBytes,framingBytes:header.length+footer.length,chunkBytes,elapsedMs,rssBeforeBytes:before,rssAfterBytes:process.memoryUsage().rss,parseCallsOversize,parsePeakOversize,parseCallsAll:parseCalls,afterStatus:after.status,all:values,activeAfter:parseActive}));
