// Original source-only family challenge; source is parsed by scanner code only.
// Use --import scanner checkout/scripts/pq-test-register.mjs for the native TS resolver.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const selected=process.argv[3]?new Set(process.argv[3].split(',')):null;
const load=path=>import(pathToFileURL(resolve(root,'src/lib',path)));
const {scanRecoveryJavaScript}=await load('recovery-javascript.mjs');
const {scanConfigurationProof}=await load('configproof-analyzer.mjs');
const {analyzeJavaScriptTls}=await load('javascript-tls.ts');
const {analyzeNodePq}=await load('pq-node.ts');
const oracle=JSON.parse(readFileSync(new URL('../tests/xxl/phase6-family-oracle.json',import.meta.url),'utf8'));
const rows=[],bytes=s=>createHash('sha256').update(s).digest('hex');
const cp=s=>Array.from(s),slice=(s,a,b)=>cp(s).slice(a,b).join('');
const lc=(s,at)=>{const lines=s.slice(0,at).split(/\r\n|\n|\r/);return {line:lines.length,column:lines.at(-1).length+1}};
const exact=(s,e,f)=>slice(s,f.start,f.end)===e.call;
const anchor=(s,e,f)=>slice(s,f.anchorStart,f.anchorEnd)===e.anchor;
const compact=(r,lane)=>lane==='tls'?{status:r.limited?'partial':'parsed',facts:r.observations.map(x=>({consumer:x.consumer,line:x.line,column:x.column,role:x.role,settings:x.settings}))}:{status:r.status,reasons:r.reasons,facts:r.facts.map(x=>lane==='pq'?x:lane==='config'?{operation:x.operation,kind:x.operationKind,start:x.start,end:x.end,configStart:x.configStart,configEnd:x.configEnd,category:x.category,completeness:x.completeness,relation:x.relation}:{operation:x.operation,family:x.family,role:x.role,provider:x.provider,origin:x.origin,start:x.start,end:x.end,anchorStart:x.anchorStart,anchorEnd:x.anchorEnd,uncertainty:x.uncertainty})};
for(const c of oracle.cases){
 if(selected&&!selected.has(c.id))continue;
 const s=c.source,e=c.expected,lane=c.lane,primary=Number(c.id.slice(3))%2===1;
 const twin=oracle.cases.find(x=>x.id===c.id.slice(0,3)+String(Number(c.id.slice(3))-1).padStart(2,'0'));
 let r,status='fail',reason=null;
 const ok=(value,reason)=>{assert.ok(value,reason)};
 try{
  if(lane==='recovery')r=scanRecoveryJavaScript(s,c.language);
  if(lane==='config')r=scanConfigurationProof(s,c.language);
  if(lane==='tls')r=analyzeJavaScriptTls([{path:c.language==='typescript'?'entry.ts':'entry.js',source:s}]);
  if(lane==='pq')r=analyzeNodePq([{input:1,path:c.language==='typescript'?'entry.ts':'entry.js',source:s}]);
  if(r.status==='unavailable'){status='skip';reason='parser-unavailable';}
  else {
   const facts=lane==='tls'?r.observations:r.facts;
   ok(Array.isArray(facts),'result shape');
   if(lane==='recovery'){
    for(const f of facts){
     ok(f.start>=0&&f.start<f.end&&f.end<=cp(s).length&&f.anchorStart>=f.start&&f.anchorEnd<=f.end&&f.anchorStart<f.anchorEnd,'invalid geometry');
     ok(f.evidenceTier==='source-only'&&f.uncertainty==='provider-runtime-unverified','authority overclaim');
    }
    if(!e)ok(facts.length===0,'unexpected provider claim');
    else if(e.forbidFamily)ok(!facts.some(f=>exact(s,e,f)&&f.family===e.forbidFamily),'forbidden family');
    else if(!e.family)ok(!facts.some(f=>exact(s,e,f)),'forbidden operation');
    else ok(facts.filter(f=>exact(s,e,f)&&anchor(s,e,f)&&['operation','role','family','provider','origin'].every(k=>f[k]===e[k])).length===1,'exact span/anchor/operation/role/origin/family mismatch');
   }
   if(lane==='config'){
    for(const f of facts)ok(f.start>=0&&f.end<=cp(s).length&&f.start<f.end&&f.configStart>=0&&f.configStart<f.configEnd&&f.configEnd<=cp(s).length,'invalid config geometry');
    if(!e)ok(facts.length===0,'unexpected configuration');
    else if(e.forbidCompleteness)ok(!facts.some(f=>f.category===e.category&&f.completeness===e.forbidCompleteness),'forbidden complete configuration');
    else ok(facts.filter(f=>exact(s,e,f)&&f.category===e.category&&slice(s,f.configStart,f.configEnd)===e.config&&f.completeness===e.completeness).length===1,'configuration mismatch');
   }
   if(lane==='tls'){
    if(!e)ok(facts.length===0,'unexpected TLS provider');
    else {const p=lc(s,s.indexOf(e.call));ok(facts.filter(f=>f.line===p.line&&f.column===p.column&&f.consumer===e.consumer&&f.role===e.role&&f.settings.some(v=>v.name===e.setting&&v.value===e.value)).length===1,'TLS coordinate/consumer/setting mismatch');}
   }
   if(lane==='pq'){
    if(!e){const target=twin?.expected?.operation;ok(!facts.some(f=>f.state==='resolved'&&(!target||f.operation===target)),'unexpected resolved PQ operation');}
    else {const p=lc(s,s.indexOf(e.call));ok(facts.filter(f=>f.line===p.line&&f.column===p.column&&f.operation===e.operation&&f.parameter===e.parameter&&f.provider==='node-crypto'&&f.state==='resolved'&&f.provenance==='documented').length===1,'PQ operation/parameter/origin/coordinate mismatch');}
   }
   if((lane==='recovery'||lane==='config')&&r.reasons?.includes('syntax-error')){status='skip';reason='parser-syntax-unsupported';}
   else {status='pass';}
  }
 }catch(e){reason=e.message?.slice(0,100)??'exception';}
 rows.push({id:c.id,sourceSha256:bytes(s),lane,status,reason,limitation:c.limitation??null,result:r?compact(r,lane):null});
}
console.log(JSON.stringify({tests:rows,counts:Object.fromEntries(['pass','fail','skip'].map(k=>[k,rows.filter(r=>r.status===k).length]))}));
process.exitCode=rows.some(r=>r.status==='fail')?1:rows.some(r=>r.status==='skip')?2:0;
