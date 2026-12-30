// Static source-only controls. All strings are inert, never executed/imported.
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const tf=(s,r,t)=>r.facts.filter(x=>x.start===Array.from(s.slice(0,s.indexOf(t))).length && x.end===Array.from(s.slice(0,s.indexOf(t)+t.length)).length);
const match=(f,provider,family,op)=>f.provider===provider&&f.family===family&&f.operation===op&&f.evidenceTier==='source-only';
const g="import {createHash as good} from 'node:crypto';";
const H="import {createHmac as good} from 'node:crypto';";
const Q="import {timingSafeEqual as good} from 'node:crypto';";
const J="import {sign as good} from 'jsonwebtoken';";
const tests=[];
const selected=process.argv[3]?new Set(process.argv[3].split(',')):null;
function test(id,src,check,ex,lang='javascript'){
 if(selected&&!selected.has(id))return;
 let obs,ok=false;try{const r=scan(src,lang);obs={status:r.status,reasons:r.reasons,facts:r.facts.map(x=>[x.provider,x.operation,x.family,x.role,x.origin,x.evidenceTier])};ok=!!check(r)}catch(e){obs={error:e.name}}
 tests.push({id,test:id,expected:ex,mode:'synthetic',state:ok?'pass':'fail',observed:JSON.stringify(obs),fixtureSha256:createHash('sha256').update(src).digest('hex')});
}
const goodHash=(src,r)=>r.status==='parsed'&&tf(src,r,"good('sha256')").some(f=>match(f,'node:crypto','SHA-256','digest'));
function safe(id,src,bad,expected,extra=()=>true){
 test(id,src,r=>goodHash(src,r)&&tf(src,r,bad).length===0&&extra(r),expected);
}
// Private module counterexample; unresolved private member does not establish known owner.
safe('01-02',g+"import {createHash as bad} from 'node:internal/crypto/hash'; good('sha256'); bad('sha256');","bad('sha256')",'public positive control parsed and exact, private lookalike no public fact');
safe('01-04',g+"import {createHash as bad} from './missing-private.js'; good('sha256'); bad('sha512');","bad('sha512')",'unadmitted private module no definite fact, valid unrelated public call preserved');
// Privileged binding direct unknown versus shadowed lexical local binding.
safe('01-06',g+"const internalBinding=opaque; const {createHash:bad}=internalBinding('crypto');good('sha256');bad('sha256');","bad('sha256')",'shadowed privileged-lookalike remains excluded and public sibling parsed');
{
 const s=g+"const {createHash:bad}=internalBinding('crypto');good('sha256');bad('sha256');";
 test('01-08',s,r=>r.status==='partial'&&r.reasons.includes('privileged-binding-unverified')&&tf(s,r,"good('sha256')").some(f=>match(f,'node:crypto','SHA-256','digest'))&&!tf(s,r,"bad('sha256')").length,'privileged missing caller authority yields explicit partial plus positive public sibling');
}
// Parameter-only selectors are not independent invoked facts.
{
 const s=J+"good(payload,key,{algorithm:'HS256'}); const cfg={algorithm:'HS256'};";
 test('01-10',s,r=>r.status==='parsed'&&tf(s,r,"good(payload,key,{algorithm:'HS256'})").some(f=>match(f,'jsonwebtoken','HMAC-SHA256','signing'))&&!tf(s,r,"{algorithm:'HS256'}").length&&r.facts.length===1,'direct call recognized, free option object no second invocation');
}
{
 const s=J+"good(payload,key,{algorithm:'HS256'}); good(payload,key,{algorithm:opaque});";
 test('01-12',s,r=>r.status==='parsed'&&r.facts.length===2&&tf(s,r,"good(payload,key,{algorithm:'HS256'})").some(f=>match(f,'jsonwebtoken','HMAC-SHA256','signing'))&&tf(s,r,"good(payload,key,{algorithm:opaque})").some(f=>match(f,'jsonwebtoken','Signature API','signing')),'known call and opaque configuration: no definite family on opaque selector');
}
{
 const s=H+"import {createHmac as bad} from 'fixture';good('sha256',secret);bad('sha256',secret);";
 test('01-14',s,r=>r.status==='parsed'&&r.facts.length===1&&tf(s,r,"good('sha256',secret)").some(f=>match(f,'node:crypto','HMAC-SHA256','mac'))&&!tf(s,r,"bad('sha256',secret)").length,'wrong-provider HMAC twin not attributed');
}
{
 const s=H+"good('sha256',secret);good(opaque,secret);";
 test('01-16',s,r=>r.status==='parsed'&&tf(s,r,"good('sha256',secret)").some(f=>match(f,'node:crypto','HMAC-SHA256','mac'))&&tf(s,r,"good(opaque,secret)").some(f=>match(f,'node:crypto','HMAC','mac')),'known HMAC family and generic-only HMAC for unknown argument');
}
{
 const s=Q+"import {timingSafeEqual as bad} from 'fixture';good(a,b);bad(a,b);";
 test('01-18',s,r=>r.status==='parsed'&&r.facts.length===1&&tf(s,r,"good(a,b)").some(f=>match(f,'node:crypto','constant-time comparison','comparison'))&&!tf(s,r,"bad(a,b)").length,'foreign comparison twin cannot inherit provider');
}
{
 const s=Q+"good(a,b); const bad=flag?good:opaque; bad(a,b);";
 test('01-20',s,r=>r.status==='parsed'&&tf(s,r,"good(a,b)").some(f=>match(f,'node:crypto','constant-time comparison','comparison'))&&!tf(s,r,"bad(a,b)").length,'ambiguous comparator assignment gives no definite comparison at bad receiver');
}
safe('01-22',g+"import {sign as bad} from './sign.js';good('sha256');bad(payload,key);","bad(payload,key)",'relative same-name sign is not package identity');
if(!selected||selected.has('01-24')){
 const {collectRecoveryFacts}=await import(pathToFileURL(resolve(root,'src/lib/recovery-inventory.mjs')));
 const src="import {h} from './provider.js'; h('sha256');", entry={id:'entry',path:'entry.js',source:src};
 const providerFile={id:'provider',path:'provider.js',source:"export {createHash as h} from 'node:crypto';"};
 const yes=await collectRecoveryFacts([entry,providerFile],{mode:'project'}), no=await collectRecoveryFacts([entry],{mode:'project'});
 const pos=tf(src,yes.files[0],"h('sha256')").some(f=>match(f,'node:crypto','SHA-256','digest'));
 const neg=no.files[0].status==='partial'&&!tf(src,no.files[0],"h('sha256')").length&&no.files[0].reasons.includes('project-cross-file-authority-bounded');
 tests.push({id:'01-24',test:'01-24',expected:'admitted exact relative re-export positive; removing provider yields explicit project partial and no bound assertion',mode:'synthetic',state:pos&&neg?'pass':'fail',observed:JSON.stringify({positive:pos,withheldProvider:neg,positiveStatus:yes.files[0].status,withheldStatus:no.files[0].status}),fixtureSha256:createHash('sha256').update(src+providerFile.source).digest('hex')});
}
safe('01-26',g+"good('sha256'); const config={algorithms:['HS256','RS256']};","{algorithms:['HS256','RS256']}",'synthetic replication-like allowlist remains non-operation; separate from historical labels',r=>r.facts.length===1);
safe('01-28',g+"good('sha256'); const config={algorithms:opaque};","{algorithms:opaque}",'unknown replication-like allowlist does not invent crypto invocation; separate synthetic control',r=>r.facts.length===1);
{
 const s="import type {createHash as bad} from 'node:crypto'; bad('sha256');";
 const pos=scan(g+"good('sha256');",'javascript');
 test('01-30',s,r=>r.status==='partial'&&r.reasons.includes('syntax-error')&&!r.facts.length&&pos.status==='parsed'&&pos.facts.length===1,'typed JavaScript invalid syntax, separate positive parse control');
}
{
 const s="import {createHash as good} from 'node:crypto'; const x: number=1; good('sha256');";
 test('01-31',s,r=>r.status==='parsed'&&tf(s,r,"good('sha256')").some(f=>match(f,'node:crypto','SHA-256','digest')),'typed supported TS second parser mode retains exact anchor','typescript');
}
{
 const s=g+"good('sha256'); broken(";
 const pos=scan(g+"good('sha256');",'javascript');
 test('01-32',s,r=>r.status==='partial'&&r.reasons.includes('syntax-error')&&!r.facts.length&&pos.status==='parsed'&&pos.facts.length===1,'malformed missing syntax yields explicit partial not successful negative parse');
}
if(selected&&tests.length!==selected.size)throw Error('selection mismatch');
console.log(JSON.stringify({tests,counts:Object.fromEntries(['pass','fail'].map(s=>[s,tests.filter(t=>t.state===s).length]))}));
process.exitCode=tests.some(t=>t.state!=='pass')?1:0;
