// Independent source-first operation-role controls on supplied exact files only.
// Extra fixtures are inert counterfactuals, not additional repository accuracy.
import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import {createHash} from 'node:crypto';import {pathToFileURL} from 'node:url';
const [rootArg,manifestArg,...selected]=process.argv.slice(2),root=resolve(rootArg),ids=new Set(selected);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(root+'/src/lib/recovery-javascript.mjs'));
const {collectRecoveryFacts}=await import(pathToFileURL(root+'/src/lib/recovery-inventory.mjs'));
const sha=x=>createHash('sha256').update(x).digest('hex');
const entries=JSON.parse(readFileSync(manifestArg)).filter(x=>x.stratum==='development-javascript').map(x=>{const b=readFileSync(x.localPath);if(sha(b)!==x.sha256)throw Error('digest');return {...x,source:b.toString('utf8')};});
const get=id=>entries.find(x=>x.id===id),report=id=>scan(get(id).source,'javascript');
const at=(r,provider,op,role)=>r.facts.filter(f=>f.provider===provider&&f.operation===op&&(!role||f.role===role));
const project=await collectRecoveryFacts(entries.map(e=>({id:e.id,path:e.relativePath,source:e.source,group:e.group})),{mode:'project'}),fromProject=id=>project.files.find(f=>f.id===id);
const rows=[];
function test(id,expected,fn,partial=false){
 if(ids.size&&!ids.has(id))return;let x;
 try{x=fn();}catch(e){x={ok:false,error:e.name};}
 rows.push({id,expected,observed:x,state:x.ok?(partial?'partial':'pass'):'fail',...(partial?{reason:'source-only role or missing provider; not runtime evidence'}:{})});
}
const own=(r,op,role)=>at(r,'node:crypto',op,role);
function foreign(id,op,role){
 const e=get(id),a=report(id),s=e.source.replace(/(['"])node:crypto\1/g,'$1foreign-crypto$1'),b=scan(s,'javascript');
 return {ok:s!==e.source&&own(a,op,role).length>0&&!own(b,op,role).length,positive:own(a,op,role).length,negative:own(b,op,role).length,status:b.status};
}
test('03-01','admitted JOSE runtime helper contains exact public Node signing call, not proof of wrapper dispatch',()=>({ok:own(report('REF-05'),'signing','signing').length===1,count:own(report('REF-05'),'signing','signing').length}));
test('03-02','replace public Node request in same real helper with foreign provider; signing claim withheld',()=>foreign('REF-05','signing','signing'));
test('03-03','source-relative project optional mode retains public helper signing (not a new site)',()=>({ok:own(fromProject('REF-05'),'signing','signing').length===1,status:fromProject('REF-05').status}));
test('03-04','unproved relative flattened wrapper cannot become a public signing provider',()=>({ok:!report('REF-01').facts.some(f=>f.operation==='signing'&&f.provider==='node:crypto'),status:report('REF-01').status}),true);
test('03-05','public runtime verify helper has exact verification, not timing comparison as verification',()=>({ok:own(report('REF-06'),'verification','verification').length===1&&at(report('REF-06'),'node:crypto','comparison','comparison').length===1}));
test('03-06','foreign request in actual verify helper cannot assert public verification',()=>foreign('REF-06','verification','verification'));
test('03-07','source-relative optional project verify keeps same qualified public operation',()=>({ok:own(fromProject('REF-06'),'verification','verification').length===1,status:fromProject('REF-06').status}));
test('03-08','missing imported key helper or unproved relative wrapper remains withheld',()=>({ok:!report('REF-02').facts.some(f=>f.operation==='verification'&&f.provider==='node:crypto'),status:report('REF-02').status}),true);
test('03-09','actual digest helper has separate source-only factory/update/digest roles with generic digest family',()=>{const a=report('REF-03'),r=own(a,'digest');return {ok:r.length===3&&r.every(f=>f.family==='Digest API')&&r.some(f=>f.role==='digest-configuration')&&r.some(f=>f.role==='update')&&r.some(f=>f.role==='digest'),count:r.length};});
test('03-10','source digest helper with changed owner cannot yield native digest',()=>foreign('REF-03','digest','digest'));
test('03-11','project source inventory retains three separate digest lifecycle roles',()=>({ok:own(fromProject('REF-03'),'digest').length===3,status:fromProject('REF-03').status}));
test('03-12','algorithm parameter unresolved; never invent SHA family in real digest helper',()=>({ok:own(report('REF-03'),'digest').every(f=>f.family==='Digest API'),status:report('REF-03').status}),true);
test('03-13','real HMAC-digest selector helper is a switch/configuration, not a MAC call; separate runtime helper owns MAC',()=>({ok:!report('REF-04').facts.some(f=>f.operation==='mac')&&own(report('REF-05'),'mac','mac-configuration').length===1,selectorFacts:report('REF-04').facts.length}));
test('03-14','foreign Node request in MAC runtime helper withholds MAC but original witness exists',()=>foreign('REF-05','mac','mac-configuration'));
test('03-15','project source-only MAC lifecycle retained without signature inflation',()=>({ok:own(fromProject('REF-05'),'mac').length===3&&own(fromProject('REF-05'),'signing').length===1,status:fromProject('REF-05').status}));
test('03-16','no exact HMAC digest family when helper result is dynamic',()=>({ok:own(report('REF-05'),'mac').every(f=>f.family==='HMAC'),status:report('REF-05').status}),true);
test('03-17','actual JWS decode source operation only, never verifier',()=>{const a=report('REF-09');return {ok:at(a,'jws','token-decoding','token-decoding').length===1&&!at(a,'jws','verification').length,count:a.facts.length};});
test('03-18','changed JWS module owner removes lexical source decoding assertion',()=>{const a=report('REF-09'),b=scan(get('REF-09').source.replace("require('jws')","require('foreign-jws')"),'javascript');return {ok:at(a,'jws','token-decoding').length===1&&!at(b,'jws','token-decoding').length,negativeStatus:b.status};});
test('03-19','source-relative project JWS decode remains distinct from validation',()=>({ok:at(fromProject('REF-09'),'jws','token-decoding').length===1&&!at(fromProject('REF-09'),'jws','verification').length,status:fromProject('REF-09').status}));
test('03-20','input token content absent; decoding source cannot determine signature success',()=>{const a=report('REF-09');return {ok:a.facts.every(f=>f.evidenceTier==='source-only')&&!at(a,'jws','verification').length,status:a.status};},true);
test('03-21','version support check has no crypto invocation (source-only semver operation excluded)',()=>{const a=report('REF-10');return {ok:a.status==='parsed'&&a.facts.length===0,status:a.status};});
test('03-22','same version-check reference cannot be promoted from diagnostic text; independent public digest witness',()=>{const a=scan(get('REF-10').source+'\n// RSA SHA-256', 'javascript');return {ok:!a.facts.length&&own(report('REF-03'),'digest','digest').length===1,status:a.status};});
test('03-23','source-relative project preserves capability-check exclusion',()=>({ok:fromProject('REF-10').facts.length===0,status:fromProject('REF-10').status}));
test('03-24','source version comparison cannot assert actual runtime support or deployed policy',()=>({ok:!report('REF-10').facts.length,status:report('REF-10').status}),true);
if(!rows.length||ids.size&&rows.length!==ids.size)throw Error('unknown-test');
console.log(JSON.stringify({rows,counts:Object.fromEntries(['pass','partial','fail'].map(k=>[k,rows.filter(x=>x.state===k).length]))}));
process.exitCode=rows.some(x=>x.state==='fail')?1:0;
