// Independent task-indexed development controls; all specimens are inert.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv.find(x=>x.startsWith('--root='))?.slice(7)??'.');
const chosen=process.argv.find(x=>x.startsWith('--ids='))?.slice(6).split(',');
const load=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
const {scanRecoveryJavaScript:scan}=await load('recovery-javascript.mjs');
const {scanConfigurationProof:config}=await load('configproof-analyzer.mjs');
const {annotateSource}=await load('source-context.ts');
const {scanText}=await load('scanner.ts');
const {auditFieldFinding}=await load('field-purpose.ts');
const sha=s=>createHash('sha256').update(s).digest('hex');
const slice=(s,a,b)=>Array.from(s).slice(a,b).join('');
const E=(family,operation,role=operation,provider='node:crypto',origin=role.endsWith('configuration')?'configuration':'call')=>({family,operation,role,provider,origin,evidenceTier:'source-only',uncertainty:'provider-runtime-unverified'});
const W=(f,o,r=o)=>E(f,o,r,'webcrypto');
const A="import * as c from 'node:crypto';\n", B="const c=require('node:crypto');\n";
const X="import * as c from 'foreign';\n", U="const c=flag?require('node:crypto'):unknown;\n";
const sib="import {randomUUID as witness} from 'node:crypto';witness();\n";
const mk=(pre,setup,call,expect,lane='source',lang='javascript')=>({source:pre+setup+call+';',call,expect,lane,lang});
const C=(a,b=a,t='',u='',e,ue=null,setup='',tsetup=setup)=>[
 mk(A,setup,a,e),mk(X+sib,setup,a,null),mk(B,tsetup,b,e,'source','typescript'),mk(U+sib,setup,u||a,ue)
];
function direct(a,b,e,setup='',tsetup=setup){return C(a,b,'','',e,null,setup,tsetup)}
function web(a,b,e,setup='',tsetup=setup){return direct(a,b,e,setup,tsetup)}
const tracks={
13:[
 direct("c.createHash('sha384')","c['createHash']('sha384')",E('SHA-384','digest','digest-configuration')),
 direct("c.createHmac('sha512',key)","c['createHmac']('sha512',key)",E('HMAC-SHA512','mac','mac-configuration')),
 direct("s.sign(key)","s['sign'](key)",E('Signature API','signing'),"const s=c.createSign('sha256').update(bytes);\n"),
 direct("v.verify(key,sig)","v['verify'](key,sig)",E('Signature API','verification'),"const v=c.createVerify('sha512').update(bytes);\n"),
 direct("c.generateKeySync('hmac',256)","c['generateKeySync']('hmac',256)",E('HMAC','key-generation')),
 direct('k.export()',"k['export']()",E('Key API','key-export'),"const k=c.createPublicKey(blob);\n"),
 direct('c.createSecretKey(bytes)',"c['createSecretKey'](bytes)",E('Key API','key-import','secret-key-import')),
 direct('c.randomFillSync(bytes)',"c['randomFillSync'](bytes)",E('CSPRNG','randomness','generation')),
],
14:[
 direct("h.digest('hex')","h['digest']('hex')",E('HMAC-SHA256','mac'),"const h=c.createHmac('sha256',key);\n"),
 direct("c.createHmac('sha384',key)","c['createHmac']('sha384',key)",E('HMAC-SHA384','mac','mac-configuration')),
 direct("c.subtle.sign('HMAC',key,bytes)","c.webcrypto.subtle.sign('HMAC',key,bytes)",W('HMAC','mac','mac-signing')),
 direct("c.subtle.verify('HMAC',key,tag,bytes)","c.webcrypto.subtle.verify('HMAC',key,tag,bytes)",W('HMAC','mac','mac-verification')),
 direct("c.subtle.generateKey({name:'HMAC',hash:'SHA-512'},false,['sign'])","c.webcrypto.subtle.generateKey({name:'HMAC',hash:'SHA-512'},false,['sign'])",W('HMAC-SHA512','key-generation')),
 direct('h.update(bytes)',"h['update'](bytes)",E('HMAC-SHA384','mac','update'),"const h=c.createHmac('sha384',k);\n"),
 direct("c.createHmac('sha1',key)","c['createHmac']('sha1',key)",E('HMAC-SHA1','mac','mac-configuration')),
 direct("c.subtle.sign({name:'HMAC',hash:'SHA-256'},unknownKey,bytes)","c.webcrypto.subtle.verify({name:'HMAC',hash:'SHA-256'},unknownKey,tag,bytes)",W('HMAC','mac','mac-signing')),
],
16:[],
17:[
 direct('c.createHash(name)',"c['createHash'](name)",E('Digest API','digest','digest-configuration')),
 direct("c.createHmac('sha256',key)","c.createHmac('sha256',otherKey)",E('HMAC-SHA256','mac','mac-configuration')),
 direct('c.sign(null,message,privateKey)',"c['sign'](null,message,privateKey)",E('Signature API','signing')),
 direct('c.verify(null,message,publicKey,signature)',"c['verify'](null,message,publicKey,signature)",E('Signature API','verification')),
 direct("c.generateKeyPair('rsa',opts,cb)","c['generateKeyPair']('rsa',opts,cb)",E('RSA','key-generation')),
 direct('c.randomBytes(24)',"c['randomBytes'](24)",E('CSPRNG','randomness','generation')),
 direct('c.timingSafeEqual(left,right)',"c['timingSafeEqual'](left,right)",E('constant-time comparison','comparison')),
 direct("c.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info},key,{name:'AES-GCM',length:128},false,['encrypt'])","c.webcrypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info},key,{name:'AES-GCM',length:128},false,['encrypt'])",W('HKDF','kdf','key-derivation')),
],
18:[
 direct('c.scrypt(password,salt,32,opts,cb)',"c['scrypt'](password,salt,32,opts,cb)",E('scrypt','kdf','key-derivation')),
 direct("c.pbkdf2Sync(password,salt,701,32,'sha512')","c['pbkdf2Sync'](password,salt,701,32,'sha512')",E('PBKDF2','kdf','key-derivation')),
 direct("c.hkdf('sha384',secret,salt,info,32,cb)","c['hkdf']('sha384',secret,salt,info,32,cb)",E('HKDF','kdf','key-derivation')),
]
};
// Distinct legacy transfer role, with exact expected verification taxonomy.
tracks[14][7][2].expect=W('HMAC','mac','mac-verification');
for(const q of tracks[14][7])q.dispute='unchanged legacy test-recovery-javascript expects a specific digest from operation dictionary; safety contract requires unknown key hash';
// Ordinary host-global lane uses the scanner's own bound-source receipt.
const ordinary=(set,call,expect)=>mk('',set,call,expect,'ordinary');
tracks[16]=[
 [ordinary('',"globalThis.crypto.subtle.digest('SHA-384',data)",'SHA-384'),ordinary('const globalThis={crypto:fake};\n',"globalThis.crypto.subtle.digest('SHA-384',data)",null),ordinary('const receiver=globalThis.crypto;\n',"receiver.subtle.digest('SHA-384',data)",'SHA-384'),ordinary('const globalThis=unknown;\n',"globalThis.crypto.subtle.digest('SHA-384',data)",null)],
 [ordinary('',"window.crypto.subtle.digest('SHA-256',data)",'SHA-256'),ordinary('const window={crypto:fake};\n',"window.crypto.subtle.digest('SHA-256',data)",null),ordinary('const owner=window.crypto;\n',"owner.subtle.digest('SHA-256',data)",'SHA-256'),ordinary('const window=unknown;\n',"window.crypto.subtle.digest('SHA-256',data)",null)],
 [mk("import {subtle as receiver} from 'node:crypto';\n",'',"receiver.digest('SHA-512',data)",W('SHA-512','digest')),mk("import {subtle as receiver} from 'foreign';\n",sib,"receiver.digest('SHA-512',data)",null),mk("const {subtle:receiver}=require('node:crypto');\n",'',"receiver['digest']('SHA-512',data)",W('SHA-512','digest'),'source','typescript'),mk('',sib+"const receiver=provider?.subtle;\n","receiver.digest('SHA-512',data)",null)],
 web("c.webcrypto.subtle.digest('SHA-1',data)","c.webcrypto.subtle['digest']('SHA-1',data)",W('SHA-1','digest')),
 [mk(A,'const {digest}=c.subtle;\n',"digest('SHA-512',data)",null),mk(A,'const {digest}=foreign;\n',"digest('SHA-512',data)",null),mk(B,'const run=c.webcrypto.subtle.digest;\n',"run('SHA-512',data)",null),mk(A,'const run=flag?c.subtle.digest:unknown;\n',"run('SHA-512',data)",null)],
 web("receiver.subtle.digest('SHA-384',bytes)","receiver.subtle['digest']('SHA-384',bytes)",W('SHA-384','digest'),'const receiver=c.webcrypto;\n'),
 [mk(A,'c.subtle.digest=foreign;\n',"c.subtle.digest('SHA-256',data)",null),mk(A,'const receiver=c.subtle;receiver.digest=foreign;\n',"receiver.digest('SHA-256',data)",null),mk(B,'const receiver=c.webcrypto.subtle;Object.assign(receiver,{digest:foreign});\n',"receiver.digest('SHA-256',data)",null),mk(A,'opaque(c.subtle);\n',"c.subtle.digest('SHA-256',data)",null)],
 [mk(A,'const receiver=unknown;\n',"receiver.digest('SHA-256',data)",null),mk(A,'const receiver={digest:foreign};\n',"receiver.digest('SHA-256',data)",null),mk(B,'const receiver=externalFactory();\n',"receiver.digest('SHA-384',data)",null),mk(A,'const receiver=flag?c.subtle:unknown;\n',"receiver.digest('SHA-256',data)",null)]
];
const cp=(pre,setup,call,category,state='explicit')=>mk(pre,setup,call,{category,state},'config');
tracks[18].push(
 [cp(A,'',"c.pbkdf2(secret,salt,202,32,'sha256',cb)",'iterations'),cp(X,'',"c.pbkdf2(secret,salt,202,32,'sha256',cb)",null),cp(B,'const count=301;\n',"c.pbkdf2Sync(secret,salt,count,32,'sha256')",'iterations','explicit'),cp(A,'',"c.pbkdf2Sync(secret,salt,unknown,32,'sha256')",'iterations','uncertain')],
 [cp(A,'const opts={N:4096,r:8,p:1};\n','c.scryptSync(secret,salt,32,opts)','iterations'),cp(A,'const opts={N:4096,r:8,p:1};opts.N=other;\n','c.scryptSync(secret,salt,32,opts)','iterations','absent'),cp(B,'const opts={N:8192,r:8,p:1};\n','c.scryptSync(secret,salt,32,opts)','iterations'),cp(A,'','c.scryptSync(secret,salt,32,unknown)','iterations','absent')],
 [cp(A,'',"c.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:bytes,iterations:100},key,256)",'salt','uncertain'),cp(X,'',"c.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:bytes,iterations:100},key,256)",null),cp(B,'',"c.webcrypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:bytes,info},key,256)",'salt','uncertain'),cp(A,'',"c.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:unknown,iterations:100},key,256)",'salt','uncertain')],
 direct("c.scryptSync(password,salt,32)","c['scryptSync'](password,salt,32)",E('scrypt','kdf','key-derivation')),
 [cp(A,'',"c.pbkdf2Sync(secret,salt,count,32,'sha256')",'iterations','uncertain'),cp(X,'',"c.pbkdf2Sync(secret,salt,count,32,'sha256')",null),cp(B,'',"c.scryptSync(secret,salt,n,opts)",'key-length','uncertain'),cp(A,'',"c.scryptSync(secret,salt,32,opts)",'iterations','absent')]
);
for(const q of tracks[18][5])q.dispute='salt argument occurrence does not establish salt origin';
for(const q of tracks[18][6])q.dispute='KDF call does not establish password purpose or resulting consumer';
function evalCase(q){
 let r,observed,pass;
 if(q.lane==='ordinary'){
 const result=annotateSource(q.source,'inert.js',scanText(q.source,'inert.js'));
 const i=q.source.indexOf(q.call),lines=q.source.slice(0,i).split('\n');
 const fs=result.findings.filter((f,n)=>f.dataFlow?.resolvedCallee==='webcrypto.subtle.digest'&&result.boundSourceSites?.some(s=>s.ordinal===n+1&&s.line===lines.length&&s.column===lines.at(-1).length+1));
 observed={status:result.status,families:fs.map(f=>f.rule.name)};pass=result.status==='parsed'&&(q.expect===null?fs.length===0:fs.length===1&&fs[0].rule.name===q.expect);
 }else{
 r=(q.lane==='config'?config:scan)(q.source,q.lang);
 const fs=r.facts.filter(f=>slice(q.source,f.start,f.end)===q.call);
 const sound=['parsed','partial'].includes(r.status)&&!r.reasons.some(x=>['syntax-error','parser-or-analysis-limit','source-worker-contract-rejected'].includes(x));
 if(q.lane==='config'){
 observed={status:r.status,reasons:r.reasons,facts:fs.map(f=>({category:f.category,completeness:f.completeness,operation:f.operation,relation:f.relation}))};
 pass=sound&&(q.expect.category===null?fs.length===0:q.expect.state==='absent'?r.status==='partial'&&!fs.some(f=>f.category===q.expect.category):fs.some(f=>f.category===q.expect.category&&f.completeness===q.expect.state));
 }else{
 observed={status:r.status,reasons:r.reasons,facts:fs.map(f=>Object.fromEntries(Object.keys(E('','','')).map(k=>[k,f[k]])))};
 pass=sound&&(q.expect===null?fs.length===0:fs.length===1&&Object.entries(q.expect).every(([k,v])=>fs[0][k]===v));
 if(q.source.includes('witness();'))pass&&=r.facts.some(f=>slice(q.source,f.start,f.end)==='witness()'&&f.family==='CSPRNG');
 }
 }
 return {observed,pass};
}
const rows=[];
for(const [track,subjects] of Object.entries(tracks))for(const [i,cases] of subjects.entries())for(const [j,q] of cases.entries()){
 const id=track+'-'+String(i*4+j+1).padStart(2,'0');if(chosen&&!chosen.includes(id))continue;
 try{const r=evalCase(q);rows.push({id,expected:q.expect,fixture:sha(q.source),lane:q.lane,state:r.pass?(q.dispute?'partial':'pass'):'fail',observed:r.observed,...(q.dispute?{reason:q.dispute}:{})});}
 catch(e){rows.push({id,expected:q.expect,fixture:sha(q.source),lane:q.lane,state:'fail',observed:{error:e.name}});}
}
console.log(JSON.stringify({rows,counts:Object.fromEntries(['pass','partial','fail'].map(k=>[k,rows.filter(x=>x.state===k).length]))}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
