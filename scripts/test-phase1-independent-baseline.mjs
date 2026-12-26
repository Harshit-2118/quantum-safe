// Independent baseline observation only. Do not run repository application or fixture code.
// CLI: node scripts/test-phase1-independent-baseline.mjs BASELINE RUNTIME_TS
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
const [base,runtime]=process.argv.slice(2).map(x=>path.resolve(x));
const require=createRequire(import.meta.url), ts=require(runtime);
const hash=x=>createHash('sha256').update(x).digest('hex');
const facts=[], rows=[];
const noCanary='FAKE_PRIVATE_SENTINEL_8B_13';
const validMock={verdict:'confirmed',quantumImpact:'Mock impact.',migrationPlan:'Mock plan.',riskNarrative:'Mock note.'};
const scanCalls=[]; let scanThrows=false;
const observedCalls=[];
const next={NextResponse:{json:(o,init)=>Response.json(o,init)}};
const deps={
 'next/server':next,
 '@/lib/javascript-tls':{analyzeJavaScriptTls:()=>({observations:[],limited:false})},
 '@/lib/source-tls-report':{canonicalizeTlsSourceSites:()=>({conflicts:{python:0,node:0},limited:false,observations:[]}),readTlsSourceObservation:()=>null, readTlsSourceReport:()=>true,TLS_SOURCE_RAW_LIMIT:1024,TLS_SOURCE_UNVERIFIED:{}},
 '@/lib/aes-evidence':{hasPotentialAesSource:()=>false},
 '@/lib/aes-disclosure':{discloseBrowserAesScope:x=>x,browserAesFlow:()=>true},
 '@/lib/scanner':{
  scanTextWithCoverage:(s,n)=>{scanCalls.push({bytes:Buffer.byteLength(s,'utf8')});if(scanThrows)throw Error(noCanary);return {findings:[],omittedLines:0,inspectedLines:1,regexErrors:0};},
  aggregateResults:()=>({summary:{},readiness:{}}),summarizeResults:()=>({})
 },
 '@/lib/scan-lines':{hasNonScanLineBreak:()=>false},
 '@/lib/quantum-score':{detectPqcSignals:()=>[]},
 '@/lib/source-context':{annotateSource:(_s,_n,f)=>({status:'parsed',findings:f})},
 '@/lib/ai-offline-analyst':{offlineAnalyst:x=>({mode:'offline',verdict:'needs-review',quantumImpact:'Synthetic local result',migrationPlan:'Synthetic plan',riskNarrative:'Synthetic note'})}
};
const fakeEnv={AI_API_KEY:'FAKE_HEADER_9C_14',AI_MODEL:'inert-model',AI_BASE_URL:'https://provider.invalid'};
const fakeFetch=async (url,opts)=>{
 observedCalls.push({url,opts});
 return Response.json({choices:[{message:{content:JSON.stringify(validMock)}}]});
};
function load(rel){
 const original=fs.readFileSync(path.join(base,rel),'utf8');
 const code=ts.transpileModule(original,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
 const mod={exports:{}};
 const context=vm.createContext({module:mod,exports:mod.exports,require:(n)=>{if(!Object.hasOwn(deps,n))throw Error('unknown baseline import');return deps[n];},process:{env:fakeEnv},fetch:fakeFetch,Response,Request,Headers,FormData,Blob,URL,TextEncoder,TextDecoder,AbortController,AbortSignal,setTimeout,clearTimeout});
 new vm.Script(code,{filename:path.basename(rel)}).runInContext(context,{timeout:3000});
 return mod.exports;
}
const upload=load('src/app/api/route.ts').POST, analyst=load('src/app/api/ai-analyst/route.ts').POST;
const form=(entries)=>{
 const f=new FormData();for(const [k,v] of entries){if(typeof v==='string')f.append(k,v);else f.append(k,new Blob([v.data]),v.name);}
 return new Request('https://local.invalid/scan',{method:'POST',body:f});
};
function reqJson(o){return new Request('https://local.invalid/analyst',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(o)});}
const legacyBody={ruleName:'Fake catalog-looking name', matchedText:noCanary, file:noCanary,codeContext:noCanary,useProvider:true};
async function call(fn,r){const res=await fn(r); const text=await res.text();let obj=null;try{obj=JSON.parse(text)}catch{}return {status:res.status,safe:!text.includes(noCanary),noStore:/no-store/i.test(res.headers.get('cache-control')||''),objectKeys:obj?Object.keys(obj).sort():[]};}
function row(id,observation,assertion,mode='adapter'){rows.push({id,mode,observation,acceptance:assertion?'pass':'fail'});}
function reset(){scanCalls.length=0;observedCalls.length=0;scanThrows=false;}
reset();
let res=await call(upload,form([['files',{data:'// inert A',name:'a.js'}],['files',{data:'// inert B',name:'b.js'}],['text','𐐷 inert']]));
row('BL-U-positive',{...res,scans:scanCalls.length,bytes:scanCalls.reduce((n,a)=>n+a.bytes,0)},res.status===200&&scanCalls.length===3&&res.noStore);
reset();
const forged=form([['text','x'.repeat(65536)]]);
const forgedBytes=await forged.arrayBuffer();
const actualForged=new Request('https://local.invalid/scan',{method:'POST',headers:{'content-type':forged.headers.get('content-type'),'content-length':'2'},body:forgedBytes});
res=await call(upload,actualForged);
row('BL-U-understated',{...res,actualBytes:forgedBytes.byteLength,declaredBytes:2,scans:scanCalls.length},res.status>=400&&scanCalls.length===0);
reset();
res=await call(upload,form([['text','one'],['text','one']]));
row('BL-U-duplicate',{...res,scans:scanCalls.length},res.status===400&&scanCalls.length===0);
reset();
res=await call(upload,form([['other','unknown'],['text','one']]));
row('BL-U-unexpected',{...res,scans:scanCalls.length},res.status===400&&scanCalls.length===0);
reset();
scanThrows=true;
res=await call(upload,form([['text','tiny']]));
scanThrows=false;
const nextRes=await call(upload,form([['text','tiny']]));
row('BL-U-parser-failure',{...res,recoveryStatus:nextRes.status,scans:scanCalls.length},res.status>=400&&res.safe&&nextRes.status===200);
reset();
let readerCalls=0; const pending=[];
const stalled=()=>({formData:()=>{readerCalls++;return new Promise(resolve=>pending.push(resolve));}});
const requests=Array.from({length:8},()=>call(upload,stalled()));
await Promise.resolve();
for(const release of pending){const f=new FormData();f.append('text','tiny');release(f);}
const successes=await Promise.all(requests);
row('BL-U-concurrent',{requests:8,readerCallsBeforeAnyRelease:readerCalls,statuses:successes.map(x=>x.status)},readerCalls<8);
reset();
res=await call(analyst,reqJson(legacyBody));
const payloadText=String(observedCalls[0]?.opts?.body||'');
row('BL-P-context-and-consent',{...res,calls:observedCalls.length,privateInPayload:payloadText.includes(noCanary)},res.status>=400&&observedCalls.length===0);
reset();
res=await call(analyst,reqJson({...legacyBody,useProvider:false}));
row('BL-P-local',{...res,calls:observedCalls.length},res.status===200&&observedCalls.length===0&&res.noStore);
reset();
res=await call(analyst,reqJson({version:1,ruleId:'unknown',action:'local'}));
row('BL-P-unknown-id',{...res,calls:observedCalls.length},res.status>=400&&observedCalls.length===0);
reset();
fakeEnv.AI_BASE_URL='http://unapproved.invalid';
res=await call(analyst,reqJson(legacyBody));
row('BL-P-endpoint',{...res,calls:observedCalls.length,insecureMockDispatch:observedCalls.some(o=>String(o.url).startsWith('http:')),redirectPolicy:observedCalls[0]?.opts?.redirect??null},res.status>=400&&observedCalls.length===0);
fakeEnv.AI_BASE_URL='https://provider.invalid';
// Injected model derived directly from the pinned baseline lexical operations.
// No writer from baseline executes against a filesystem.
const cli=fs.readFileSync(path.join(base,'scripts/cli.ts'),'utf8');
assert(cli.includes('await writeFile(temporary, rendered, { flag: "wx" }); await rename(temporary, output)'));
assert(cli.includes('finally { await unlink(temporary).catch(() => {}); }'));
const vfs=new Map([['previous','OLD'],['previous.7.tmp','UNRELATED']]);
const temp='previous.7.tmp';
try{if(vfs.has(temp))throw Error('EEXIST');vfs.set(temp,'NEW');vfs.set('previous',vfs.get(temp));vfs.delete(temp);}
catch{}finally{vfs.delete(temp);}
row('BL-W-collision',{oldPreserved:vfs.get('previous')==='OLD',unownedSentinelPreserved:vfs.get(temp)==='UNRELATED'},vfs.get('previous')==='OLD'&&vfs.get(temp)==='UNRELATED','synthetic');
const mode=0o666&~0o022;
row('BL-W-default-mode',{explicit0600:cli.includes('flag: "wx", mode: 0o600'),modeModel022:mode.toString(8)},mode===0o600,'synthetic');
const result={suite:'phase1-independent-baseline',runtime:{node:process.version,typescript:ts.version},scope:'transpiled actual baseline route, native WHATWG Request; instrumented scanner and provider mocks; injected model writer only',tests:rows};
console.log(JSON.stringify(result));
