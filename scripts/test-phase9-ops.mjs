import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]??'.');
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const rows=[],selection=process.argv[3]?new Set(process.argv[3].split(',')):null;
const node="import {createHash,createHmac,hash} from 'node:crypto';",web="import {subtle as s} from 'node:crypto';";
const macro=(family,role='mac',origin='call',provider='node:crypto')=>[family,'mac',role,origin,provider];
const dg=(family,role='digest',origin='call')=>[family,'digest',role,origin,'node:crypto'];
const sig=(family,role='mac-signing')=>[family,'mac',role,'call','webcrypto'];
function test(id,src,target,expected,lang='javascript',opts={}){
 if(selection&&!selection.has(id))return;
 try{
  const r=scan(src,lang,opts),i=src.indexOf(target);
  assert(i>=0);const a=Array.from(src.slice(0,i)).length,b=a+Array.from(target).length;
  const found=r.facts.filter(f=>f.start===a&&f.end===b);
  const observed=found.map(f=>[f.family,f.operation,f.role,f.origin,f.provider]);
  assert.equal(r.status==='rejected',false);assert(r.facts.every(f=>f.evidenceTier==='source-only'&&f.uncertainty==='provider-runtime-unverified'));
  assert.deepEqual(observed,expected);
  rows.push({id,state:'pass',observed,fixtureSha256:createHash('sha256').update(src).digest('hex')});
 }catch(e){rows.push({id,state:'fail',reason:e.message.slice(0,800),fixtureSha256:createHash('sha256').update(src).digest('hex')})}
}
const ki="const k=await s.importKey('raw',data,{name:'HMAC',hash:'SHA-384'},false,['sign','verify']);";
test('key-import-sign-overrides-hash-field',web+ki+"s.sign({name:'HMAC',hash:'SHA-256'},k,msg);","s.sign({name:'HMAC',hash:'SHA-256'},k,msg)",[sig('HMAC-SHA384')]);
test('key-import-verify-alias',web+ki+"const owned=k;s.verify('HMAC',owned,tag,msg);","s.verify('HMAC',owned,tag,msg)",[sig('HMAC-SHA384','mac-verification')],'typescript');
test('key-generated',web+"const minted=await s.generateKey({name:'HMAC',hash:{name:'SHA-512'}},false,['sign']);s.sign('HMAC',minted,msg);","s.sign('HMAC',minted,msg)",[sig('HMAC-SHA512')],'typescript');
test('key-no-await',web+ki.replace('await ','')+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-reassigned',web+ki.replace('const','let')+"k=other;s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-usage-incompatible',web+ki.replace("['sign','verify']","['verify']")+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-unknown-usage',web+ki.replace("['sign','verify']","uses")+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-foreign-provider',web+ki.replace('s.importKey','foreign.importKey')+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-mutated-provider',web+"s.importKey=foreign;"+ki+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-detached-provider',web+"const i=s.importKey;"+ki.replace('s.importKey','i')+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-unknown-hash',web+ki.replace("'SHA-384'","runtime.hash")+"s.sign('HMAC',k,msg);","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-known-scope-shadow',web+ki+"function f(k){s.sign('HMAC',k,msg)}","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-cross-unit-withheld',web+ki+"function f(){s.sign('HMAC',k,msg)}","s.sign('HMAC',k,msg)",[sig('HMAC')]);
test('key-direct-awaited',web+"s.sign('HMAC',await s.generateKey({name:'HMAC',hash:'SHA-256'},false,['sign']),msg);","s.sign('HMAC',await s.generateKey({name:'HMAC',hash:'SHA-256'},false,['sign']),msg)",[sig('HMAC-SHA256')]);
const table="const a={hi:'sha512',lo:'sha256'};";
test('selector-multi-hmac',node+table+"createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC-SHA512')]);
test('selector-multi-hash',node+table+"createHmac(a.hi,key);hash(a.lo,msg);","hash(a.lo,msg)",[dg('SHA-256')]);
test('selector-write',node+table+"a.hi='sha1';createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-escape',node+table+"opaque(a);createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-dynamic-prior',node+table+"opaque(a[unknown]);createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-dynamic-later',node+table+"createHash(a.lo);createHmac(a.hi,key).digest();opaque(a[unknown]);","createHmac(a.hi,key).digest()",[macro('HMAC-SHA512')]);
test('selector-captured',node+table+"function f(){opaque(a)}createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-loop',node+table+"for(const x of xs)createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-getter',node+"const a={hi:'sha512',get lo(){return 'sha256'}};createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-spread',node+"const a={hi:'sha512',...other};createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-export',node+table.replace('const','export const')+"createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-proto',node+"const a={__proto__:null,hi:'sha512',lo:'sha256'};createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-property-destructuring',node+"const {a:x}={a:'sha384'};createHmac(x,key).digest();","createHmac(x,key).digest()",[macro('HMAC-SHA384')]);
test('selector-destructuring-default',node+"const {a:x='sha512'}={a:'sha384'};createHmac(x,key).digest();","createHmac(x,key).digest()",[macro('HMAC')]);
test('selector-destructuring-tuple',node+"const [x]=['sha512'] as const;createHmac(x,key).digest();","createHmac(x,key).digest()",[macro('HMAC-SHA512')],'typescript');
const tuple="const algs=['sha256','sha512'] as const;const fns=[createHash,createHmac] as const;";
test('tuple-call-factory',node+tuple+"fns[0](algs[0]);fns[1](algs[1],key).digest();","fns[1](algs[1],key)",[macro('HMAC-SHA512','mac-configuration','configuration')],'typescript');
test('tuple-call-finalizer',node+tuple+"fns[0](algs[0]);fns[1](algs[1],key).digest();","fns[1](algs[1],key).digest()",[macro('HMAC-SHA512')],'typescript');
test('tuple-call-mutation',node+tuple+"fns[1]=other;fns[0](algs[0]);fns[1](algs[1],key).digest();","fns[1](algs[1],key).digest()",[],'typescript');
test('tuple-call-escape',node+tuple+"opaque(fns);fns[1](algs[1],key).digest();","fns[1](algs[1],key).digest()",[],'typescript');
test('tuple-call-unknown-index',node+tuple+"fns[which](algs[1],key).digest();","fns[which](algs[1],key).digest()",[],'typescript');
test('record-call',node+"const methods={digest:createHash,tag:createHmac};methods.digest('sha256');methods.tag('sha512',key).digest();","methods.tag('sha512',key).digest()",[macro('HMAC-SHA512')]);
test('record-call-unknown-sibling',node+"const methods={digest:other,tag:createHmac};methods.digest('sha256');methods.tag('sha512',key).digest();","methods.tag('sha512',key).digest()",[]);
const wrapper="function checksum(algo,msg){return createHash(algo).update(msg).digest('hex')}function auth(algo,msg){return createHmac(algo,key).update(msg).digest('hex')}";
test('wrapper-hmac-terminal',node+wrapper+"auth('sha384',msg);","auth('sha384',msg)",[macro('HMAC-SHA384')]);
test('wrapper-typed-hash-terminal',node+wrapper+"checksum('sha512',msg);","checksum('sha512',msg)",[dg('SHA-512')],'typescript');
test('wrapper-factory-not-terminal',node+"function auth(algo){return createHmac(algo,key)}auth('sha256');","auth('sha256')",[macro('HMAC-SHA256','mac-configuration','configuration')]);
test('wrapper-mutated-provider',node+"import * as c from 'node:crypto';function auth(algo,msg){return c.createHmac(algo,key).update(msg).digest('hex')}c.createHmac=other;auth('sha256',msg);","auth('sha256',msg)",[]);
test('wrapper-arbitrary-return',node+"function auth(algo,msg){doSomething();return createHmac(algo,key).update(msg).digest('hex')}auth('sha256',msg);","auth('sha256',msg)",[]);
test('wrapper-returned-detached',node+"function auth(algo,msg){return createHmac(algo,key).update(msg).digest}auth('sha256',msg)();","auth('sha256',msg)()",[]);
test('wrapper-unknown-algorithm',node+wrapper+"auth(runtime.alg,msg);","auth(runtime.alg,msg)",[]);
test('wrapper-shared-receiver',node+"const shared=createHmac('sha256',key);function auth(msg){return shared.update(msg).digest()}auth(msg);","auth(msg)",[]);
test('wrapper-fake-namespace',node+"function auth(algo,msg){return foreign.createHmac(algo,key).update(msg).digest('hex')}auth('sha256',msg);","auth('sha256',msg)",[]);
// Additional post-minimal design controls, compared to the immutable original.
const registry="const gate=require('./bridge.cjs');";
const bridge="const c=require('node:crypto');module.exports={tag:c.createHmac,identify:c.createHash};";
const cjsOpts=(dep=bridge,siblings=[])=>({modulePath:'main.cjs',moduleSources:new Map([['main.cjs',''],['bridge.cjs',dep],...siblings])});
test('cjs-project-member',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[macro('HMAC-SHA256')],'javascript',cjsOpts());
test('cjs-project-destructured',registry+"const {tag:run}=gate;run('sha384',key);","run('sha384',key)",[macro('HMAC-SHA384','mac-configuration','configuration')],'javascript',cjsOpts());
test('cjs-gateway-direct-require',"require('./bridge.cjs').identify('sha512').digest()","require('./bridge.cjs').identify('sha512').digest()",[dg('SHA-512')],'javascript',cjsOpts());
test('cjs-gateway-shadowed-require',"function f(require){const gate=require('./bridge.cjs');gate.tag('sha256',key).digest()}","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts());
test('cjs-gateway-mutated-owner',registry+"gate.tag=foreign;gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts());
test('cjs-gateway-escape',registry+"opaque(gate);gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts());
test('cjs-gateway-unknown-sibling',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts(bridge.replace("identify:c.createHash","identify:foreign")));
test('cjs-gateway-computed-export',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts(bridge.replace("tag:c.createHmac","['tag']:c.createHmac")));
test('cjs-gateway-shadowed-module',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts("const module=unknown;"+bridge));
test('cjs-gateway-ambiguous-case',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[],'javascript',cjsOpts(bridge,[['BRIDGE.cjs','module.exports=foreign']]));
test('cjs-gateway-isolated',registry+"gate.tag('sha256',key).digest();","gate.tag('sha256',key).digest()",[]);
test('cjs-gateway-esm-named',"import {tag} from './bridge.cjs';tag('sha256',key).digest();","tag('sha256',key).digest()",[],'typescript',{modulePath:'main.ts',moduleSources:new Map([['bridge.cjs',bridge]])});
const clos="function make(a){return ()=>createHmac(a,key)}const item=make('sha512');";
test('closure-local-factory',node+clos+"item();","item()",[macro('HMAC-SHA512','mac-configuration','configuration')]);
test('closure-typed-factory',node+clos.replace('make(a)','make(a:string)')+"item();","item()",[macro('HMAC-SHA512','mac-configuration','configuration')],'typescript');
test('closure-local-terminal',node+clos.replace('createHmac(a,key)','createHmac(a,key).digest()')+"item();","item()",[macro('HMAC-SHA512')]);
test('closure-opaque-prior',node+clos+"opaque(item);item();","item()",[]);
test('closure-exported',node+clos.replace('const item','export const item')+"item();","item()",[]);
test('closure-dynamic-capture',node+clos.replace("'sha512'","settings.digest")+"item();","item()",[]);
test('closure-nonliteral-mutation',node+"let a='sha512';"+clos.replace("'sha512'","a")+"a='sha1';item();","item()",[]);
test('wrapper-argument-order',node+"function make(k,a){return createHmac(a,k)}make(key,'sha384');","make(key,'sha384')",[macro('HMAC-SHA384','mac-configuration','configuration')]);
test('wrapper-update-role',node+"function update(a,m){return createHmac(a,key).update(m)}update('sha256',msg);","update('sha256',msg)",[macro('HMAC-SHA256','update')]);
test('wrapper-nested-unknown-receiver',node+"function bad(a,m){return opaque(createHmac(a,key)).update(m).digest()}bad('sha256',msg);","bad('sha256',msg)",[]);
test('selector-tdz-literal-alias',node+"function f(){const tbl={a:algorithm,b:'sha256'};createHash(tbl.b);createHmac(tbl.a,key).digest()}f();const algorithm='sha512';","createHmac(tbl.a,key).digest()",[macro('HMAC')]);
test('selector-nested-assignment',node+table+"({x:a.hi}=source);createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
test('selector-late-callback',node+table+"opaque(()=>a.hi='sha1');createHash(a.lo);createHmac(a.hi,key).digest();","createHmac(a.hi,key).digest()",[macro('HMAC')]);
// First-seal fail-then-repair sibling and lexical agreement controls.
const cg="gate.tag('sha256',key).digest()";
for(const [id,path,body] of [
 ['sibling-write','other.cjs',"const q=require('./bridge.cjs');q.tag=foreign"],
 ['sibling-escape','other.cjs',"const q=require('./bridge.cjs');opaque(q)"],
 ['sibling-inline','other.cjs',"require('./bridge.cjs').tag=foreign"],
 ['sibling-esm','other.mjs',"import gate from './bridge.cjs';gate.tag=foreign"],
 ['sibling-provider','other.cjs',"require('node:crypto').createHmac=foreign"],
 ['sibling-invalid','other.cjs',"const broken=;"]
])test(id,registry+cg,cg,[],'javascript',cjsOpts(bridge,[[path,body]]));
test('dynamic-require',registry+"require(route);"+cg,cg,[],'javascript',cjsOpts());
test('current-provider-mutation',"const c=require('node:crypto');c.createHmac=foreign;"+registry+cg,cg,[],'javascript',cjsOpts());
test('current-provider-escape',"const c=require('node:crypto');opaque(c);"+registry+cg,cg,[],'javascript',cjsOpts());
test('sibling-inert',registry+cg,cg,[macro('HMAC-SHA256')],'javascript',cjsOpts(bridge,[['other.cjs','const x=1;module.exports=x']]));
for(const [id,body] of [
 ['computed-loader',"module['require']('./bridge.cjs').tag=foreign"],
 ['global-loader',"globalThis['require']('./bridge.cjs').tag=foreign"],
 ['reflect-loader',"Reflect.get(module,'require').call(module,'./bridge.cjs').tag=foreign"],
 ['iife-loader',"(()=>module['require']('./bridge.cjs'))().tag=foreign"],
 ['opaque-sibling',"module.exports=globalThis.runtime"],
 ['getter-sibling',"module.exports={get a(){return unknown()}}"],
 ['computed-sibling',"module.exports={['x']:1}"]
])test(id,registry+cg,cg,[],'javascript',cjsOpts(bridge,[['other.cjs',body]]));
for(const [id,body] of [
 ['consumer-computed-loader',"module['require']('./bridge.cjs').tag=foreign;"],
 ['consumer-global-loader',"globalThis['require']('./bridge.cjs').tag=foreign;"],
 ['consumer-reflect-loader',"Reflect.get(module,'require').call(module,'./bridge.cjs').tag=foreign;"]
])test(id,registry+body+cg,cg,[],'javascript',cjsOpts());
test('inert-const-sibling',registry+cg,cg,[macro('HMAC-SHA256')],'javascript',cjsOpts(bridge,[['other.cjs',"const a='safe';const b={one:a};module.exports=b"]]));
test('independent-positive-cjs-sibling',"const {hash}=require('node:crypto');hash('sha512',data);"+registry+cg,"hash('sha512',data)",[dg('SHA-512')],'javascript',cjsOpts(bridge,[['other.cjs',"module['require']('./bridge.cjs').tag=foreign"]]));
test('inert-shorthand-sibling',registry+cg,cg,[macro('HMAC-SHA256')],'javascript',cjsOpts(bridge,[['other.cjs',"const value=1;module.exports={value}"]]));
test('inert-shorthand-unknown',registry+cg,cg,[],'javascript',cjsOpts(bridge,[['other.cjs',"module.exports={value}"]]));
test('inert-shorthand-prototype',registry+cg,cg,[],'javascript',cjsOpts(bridge,[['other.cjs',"const constructor=1;module.exports={constructor}"]]));
test('consumer-constructor-loader',registry+"(()=>{}).constructor('return globalThis.require')()('./bridge.cjs').tag=foreign;"+cg,cg,[],'javascript',cjsOpts());
test('consumer-prototype-loader',registry+"opaque(box['prototype']);"+cg,cg,[],'javascript',cjsOpts());
const owner="import {webcrypto as owner} from 'node:crypto';";
const target="chosen.subtle.digest('SHA-256',data)";
const webdg=[['SHA-256','digest','digest','call','webcrypto']];
test('branch-agreement',owner+"const chosen=flag?owner:owner;"+target,target,webdg);
test('branch-agreement-ts',owner+"const chosen=(flag?owner:owner) as unknown as typeof owner;"+target,target,webdg,'typescript');
test('branch-disagreement',owner+"const chosen=flag?owner:opaque;"+target,target,[]);
test('branch-shadow',owner+"function f(owner){const chosen=flag?owner:owner;"+target+"}",target,[]);
test('branch-mutation',owner+"owner.subtle.digest=foreign;const chosen=flag?owner:owner;"+target,target,[]);
const ident="const chosen=cross(owner);"+target;
const imp=owner+"import {cross} from './passthrough.js';";
const identOpts=(body,lang='javascript')=>({modulePath:lang==='typescript'?'entry.ts':'entry.js',moduleSources:new Map([[lang==='typescript'?'passthrough.ts':'passthrough.js',body]])});
test('project-identity',imp+ident,target,webdg,'javascript',identOpts("export function cross(x){return x}"));
test('project-identity-ts',imp+ident,target,webdg,'typescript',identOpts("export function cross<T>(x:T){return x}",'typescript'));
test('project-identity-no-module',imp+ident,target,[]);
test('project-identity-mutated',imp+ident,target,[],'javascript',identOpts("export function cross(x){x=foreign;return x}"));
test('project-identity-foreign',imp+ident,target,[],'javascript',identOpts("export function cross(x){return foreign}"));
test('project-identity-executable-sibling',imp+ident,target,[],'javascript',identOpts("export function cross(x){return x} opaque()"));
test('project-identity-opaque-escape',imp+"opaque(owner);"+ident,target,[],'javascript',identOpts("export function cross(x){return x}"));
const cliSrc=node+wrapper+"auth('sha384',msg);//QS_PHASE9_INERT_CANARY";
for(const redacted of [false,true]){
 const id=redacted?'actual-cli-redacted-wrapper':'actual-cli-wrapper';
 if(selection&&!selection.has(id))continue;
 const dir=mkdtempSync(join(tmpdir(),'qs9-ops-'));
 try{
  const file='inert-transfer.js';writeFileSync(join(dir,file),cliSrc);
  const proc=spawnSync(process.execPath,['scripts/recovery-inventory.mjs','--root',dir,'--file',file,...(redacted?['--redact']:[])],{cwd:root,encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
  assert.equal(proc.status,0);assert(!proc.stderr);const report=JSON.parse(proc.stdout);
  const facts=redacted?report.groups:report.files[0].facts;
  assert(facts.some(x=>x.family==='HMAC-SHA384'&&x.operation==='mac'&&x.role==='mac'));
  assert(!proc.stdout.includes('QS_PHASE9_INERT_CANARY')&&!proc.stdout.includes(dir));if(redacted)assert(!proc.stdout.includes(file)&&!proc.stdout.includes('anchorStart'));
  rows.push({id,state:'pass',exit:proc.status,fixtureSha256:createHash('sha256').update(cliSrc).digest('hex')});
 }catch(e){rows.push({id,state:'fail',reason:e.message.slice(0,500),fixtureSha256:createHash('sha256').update(cliSrc).digest('hex')})}
 finally{rmSync(dir,{recursive:true,force:true})}
}
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;
