// Independent post-exposure skeptical controls of source-only family changes.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const cases=[];
const p="const f=require('internal/crypto/diffiehellman');";
const q="const h=require('internal/crypto/kem_hybrids');";
const n="import * as c from 'node:crypto';";
function add(id,s,call,family,op,role){cases.push({id,s,call,family,op,role})}
for(const [id,arg,family] of [
 ['ecdh-open','normalized','KDF API'],
 ['ecdh-x448',"{name:'X448',public:peer}",'X448'],
 ['ecdh-closed',"{name:'ECDH',public:peer}",'ECDH'],
 ['ecdh-wrong-alg',"{name:'AES-GCM',public:peer}",'KDF API'],
 ['ecdh-late-spread',"{name:'X25519',...runtime}",'KDF API'],
 ['ecdh-duplicate',"{name:'ECDH',name:'X448'}",'KDF API'],
 ['ecdh-computed',"{['name']:'ECDH'}",'KDF API'],
 ['ecdh-getter',"{get name(){return 'ECDH'}}",'KDF API'],
 ['ecdh-case',"{name:'ecdh'}",'KDF API'],
 ['ecdh-shadowed-alias',"{name:algorithm}",'KDF API']
]){
 const call='f.ecdhDeriveBits('+arg+',base,256)';
 add(id,p+call+';',call,family,'kdf','key-derivation');
}
for(const [id,body] of [
 ['ecdh-owner-mutation',p+"f.ecdhDeriveBits=local;"],
 ['ecdh-owner-escape',p+"mutate(f);"],
 ['ecdh-wrong-module',"const f=require('fictional-dh');"],
 ['ecdh-shadowed-require',"function run(require){const f=require('internal/crypto/diffiehellman');"]
]){
 const call="f.ecdhDeriveBits({name:'X25519'},base,256)";
 add(id,body+call+';'+(id==='ecdh-shadowed-require'?'}':''),call,null);
}
add('hybrid-get-public',q+"h.kemHybridGetPublicKey(k,usages);","h.kemHybridGetPublicKey(k,usages)",null);
add('hybrid-import-separate',q+"h.kemHybridImportKey(format,blob,algo,uses);","h.kemHybridImportKey(format,blob,algo,uses)",'Hybrid KEM','key-import','key-import');
for(const name of ['publicEncrypt','privateEncrypt','publicDecrypt','privateDecrypt']){
 const call='c.'+name+'(key,bytes)';const op=name.endsWith('Encrypt')?'encryption':'decryption';
 add(name,n+call+';',call,'RSA',op,op);
 add(name+'-invalid-arity',n+'c.'+name+'(onlyKey);','c.'+name+'(onlyKey)',null);
 add(name+'-wrong-origin',n.replace('node:crypto','fictional-crypto')+call+';',call,null);
}
add('keypair-exact',n+"c.generateKeyPairSync('ed448');","c.generateKeyPairSync('ed448')",'Ed448','key-generation','key-generation');
add('keypair-invalid-selector',n+"c.generateKeyPairSync('rsa-sha256');","c.generateKeyPairSync('rsa-sha256')",'Key API','key-generation','key-generation');
add('keypair-dynamic',n+"c.generateKeyPairSync(runtime);","c.generateKeyPairSync(runtime)",'Key API','key-generation','key-generation');
add('keypair-mutation',n+"c.generateKeyPairSync=alien;c.generateKeyPairSync('ed448');","c.generateKeyPairSync('ed448')",null);
const tests=[];
for(const c of cases){
 const r=scan(c.s,'javascript');
 const facts=r.facts.filter(f=>Array.from(c.s).slice(f.start,f.end).join('')===c.call);
 const pass=c.family===null?facts.length===0:facts.length===1&&facts[0].family===c.family&&facts[0].operation===c.op&&facts[0].role===c.role&&facts[0].evidenceTier==='source-only'&&facts[0].uncertainty==='provider-runtime-unverified';
 tests.push({id:c.id,status:pass?'pass':'fail',sourceSha256:createHash('sha256').update(c.s).digest('hex'),families:facts.map(f=>f.family),operations:facts.map(f=>f.operation),reasons:r.reasons});
}
console.log(JSON.stringify({tests,pass:tests.filter(x=>x.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(x=>x.status!=='pass')?1:0;
