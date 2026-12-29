// Original inert static-input cases. No code from the fixtures is executed.
// Copy to scripts/test-phase6-optional.mjs in either scoped source tree.
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
const crypto='node:crypto',dh='internal/crypto/diffiehellman',hybrid='internal/crypto/kem_hybrids';
const x=(call,selector,family,operation,provider=crypto,role=operation)=>({call,selector,family,operation,provider,role});
const D='const {ecdhDeriveBits:derive}=require("internal/crypto/diffiehellman");';
const K='const c=require("node:crypto");';
const H='const {kemHybridGetPublicKey:get}=require("internal/crypto/kem_hybrids");';
const W='import {webcrypto as w} from "node:crypto";';
const S='import {subtle} from "node:crypto";';
const deriv=(call,family)=>x(call,'derive',family,'kdf',dh,'key-derivation');
const key=(call,selector,family)=>x(call,selector,family,'key-generation');
const web=(call,selector,family,op)=>x(call,selector,family,op,'webcrypto');
const rng=(call,selector)=>x(call,selector,'CSPRNG','randomness',crypto,'generation');
const cases=[
 ['OPT01',D+'derive(a,k,n);',[deriv('derive(a,k,n)','KDF API')]],
 ['OPT02','const {ecdhDeriveBits:derive}=require("other"); derive(a,k,n);',[]],
 ['OPT03',D+'derive({name:"X25519"},k,n);',[deriv('derive({name:"X25519"},k,n)','X25519')]],
 ['OPT04',D+'derive({name:"X25519",...opts},k,n);',[deriv('derive({name:"X25519",...opts},k,n)','KDF API')]],
 ['OPT05',D+'derive({name:"ECDH"},k,n);',[deriv('derive({name:"ECDH"},k,n)','ECDH')]],
 ['OPT06',D+'derive({name:"RSA"},k,n);',[deriv('derive({name:"RSA"},k,n)','KDF API')]],
 ['OPT07',H+'get(k,u);',[],'javascript','unsupported-operation-taxonomy'],
 ['OPT08','const {kemHybridImportKey:get}=require("internal/crypto/kem_hybrids");get(f,k,a,e,u);',[x('get(f,k,a,e,u)','get','Hybrid KEM','key-import',hybrid)]],
 ['OPT09','import {publicEncrypt as wrap} from "node:crypto"; wrap(k,d);',[x('wrap(k,d)','wrap','RSA','encryption')]],
 ['OPT10','import {publicEncrypt as wrap} from "not-crypto"; wrap(k,d);',[]],
 ['OPT11',K+'c.privateDecrypt(k,d);',[x('c.privateDecrypt(k,d)','privateDecrypt','RSA','decryption')]],
 ['OPT12',K+'c.privateDecrypt=fake; c.privateDecrypt(k,d);',[]],
 ['OPT13',K+'c.privateEncrypt(k,d); c.publicDecrypt(k,d);',[x('c.privateEncrypt(k,d)','privateEncrypt','RSA','encryption'),x('c.publicDecrypt(k,d)','publicDecrypt','RSA','decryption')]],
 ['OPT14',K+'c.privateEncrypt(); c.publicDecrypt(...args);',[]],
 ['OPT15',K+'c.generateKeyPairSync("ed25519");',[key('c.generateKeyPairSync("ed25519")','generateKeyPairSync','Ed25519')]],
 ['OPT16',K+'const alg=opaque(); c.generateKeyPairSync(alg);',[key('c.generateKeyPairSync(alg)','generateKeyPairSync','Key API')]],
 ['OPT17',K+'c.generateKeySync("hmac",{length:256});',[key('c.generateKeySync("hmac",{length:256})','generateKeySync','HMAC')]],
 ['OPT18',K+'c.generateKeySync("ed25519");',[key('c.generateKeySync("ed25519")','generateKeySync','Key API')]],
 ['OPT19','const {ecdhDeriveBits:derive}=internalBinding("crypto");derive(a,k,n);',[],'javascript','privileged-binding-unverified'],
 ['OPT20',D+'derive({["name"]:"X25519"},k,n);',[deriv('derive({["name"]:"X25519"},k,n)','KDF API')]],
 ['OPT21',D+'derive({name:"X25519",name:"ECDH"},k,n);',[deriv('derive({name:"X25519",name:"ECDH"},k,n)','KDF API')]],
 ['OPT22',D+'derive({name:"x25519"},k,n);',[deriv('derive({name:"x25519"},k,n)','KDF API')]],
 ['OPT23',D+'derive({name:"X448"} as const,k,n);',[deriv('derive({name:"X448"} as const,k,n)','X448')],'typescript'],
 ['OPT24',D+'derive("X448",k,n);',[deriv('derive("X448",k,n)','KDF API')]],
 ['OPT25',K+'c.generateKeyPairSync("rsa");',[key('c.generateKeyPairSync("rsa")','generateKeyPairSync','RSA')]],
 ['OPT26',K+'c.generateKeyPairSync("RSA");',[key('c.generateKeyPairSync("RSA")','generateKeyPairSync','Key API')]],
 ['OPT27',K+'c.generateKey("hmac",{length:256},cb);',[key('c.generateKey("hmac",{length:256},cb)','generateKey','HMAC')]],
 ['OPT28',K+'c.generateKey("hmac");',[key('c.generateKey("hmac")','generateKey','Key API')]],
 ['OPT29',K+'c.generateKeySync("aes",{length:256});',[key('c.generateKeySync("aes",{length:256})','generateKeySync','AES')]],
 ['OPT30',K+'c.generateKeySync("rsa",{length:256});',[key('c.generateKeySync("rsa",{length:256})','generateKeySync','Key API')]],
 ['OPT31',K+'c.generateKeyPairSync("x25519");',[key('c.generateKeyPairSync("x25519")','generateKeyPairSync','X25519')]],
 ['OPT32',K+'c.generateKeyPairSync("hmac");',[key('c.generateKeyPairSync("hmac")','generateKeyPairSync','Key API')]],
 ['OPT33',W+'const digest=w.subtle.digest;digest("SHA-384",x);',[],'javascript','unbound-webcrypto-method'],
 ['OPT34',W+'const sub=w.subtle;sub.digest("SHA-384",x);',[web('sub.digest("SHA-384",x)','digest','SHA-384','digest')]],
 ['OPT35',W+'const digest=w.subtle.digest;opaque(digest);digest("SHA-384",x);',[],'javascript','unbound-webcrypto-method'],
 ['OPT36',W+'const sub=w.subtle;sub["digest"]("SHA-384",x);',[web('sub["digest"]("SHA-384",x)','"digest"','SHA-384','digest')]],
 ['OPT37',W+'const r=w.getRandomValues;r(a);',[],'javascript','unbound-webcrypto-method'],
 ['OPT38',W+'const c=w;c.getRandomValues(a);',[rng('c.getRandomValues(a)','getRandomValues')]],
 ['OPT39',S+'const method=subtle.sign;method("RSA-PSS",k,d);',[],'javascript','unbound-webcrypto-method'],
 ['OPT40',S+'(subtle.sign)("RSA-PSS",k,d);',[web('(subtle.sign)("RSA-PSS",k,d)','(subtle.sign)','RSA-PSS','signing')]],
 ['OPT41',W+'const method=w.subtle["digest"];method("SHA-384",x);',[],'javascript','unbound-webcrypto-method'],
 ['OPT42',W+'const sub=w.subtle;const key="digest";sub[key]("SHA-384",x);',[web('sub[key]("SHA-384",x)','key','SHA-384','digest')]],
 ['OPT43',W+'const method=()=>w.subtle.digest;method()("SHA-384",x);',[],'javascript','unbound-webcrypto-method'],
 ['OPT44',W+'const method=()=>w.subtle;method().digest("SHA-384",x);',[web('method().digest("SHA-384",x)','digest','SHA-384','digest')]],
 ['OPT45',W+'const method=w.randomUUID;method();',[],'javascript','unbound-webcrypto-method'],
 ['OPT46',W+'const c=w;c.randomUUID();',[rng('c.randomUUID()','randomUUID')]],
 ['OPT47','const w=foreign;w.subtle.digest("SHA-384",x);',[]],
 ['OPT48',W+'const sub=w.subtle; (sub.digest!)("SHA-384",x);',[web('(sub.digest!)("SHA-384",x)','(sub.digest!)','SHA-384','digest')],'typescript'],
];
const codepoint=(s,offset)=>Array.from(s.slice(0,offset)).length;
const span=(s,call,selector)=>{
 const start=s.indexOf(call),a=call.indexOf(selector);
 if(start<0||a<0)throw Error('bad oracle');
 return {start:codepoint(s,start),end:codepoint(s,start+call.length),
  anchorStart:codepoint(s,start+a),anchorEnd:codepoint(s,start+a+selector.length)};
};
const shape=f=>({start:f.start,end:f.end,anchorStart:f.anchorStart,anchorEnd:f.anchorEnd,provider:f.provider,family:f.family,operation:f.operation,role:f.role,origin:f.origin,evidenceTier:f.evidenceTier});
const results=cases.map(([id,body,expect,language='javascript',reason])=>{
 const source='// 🦄\r\n'+body+'\r\nconst {decode:witness}=require("jws");witness(token);';
 const r=scan(source,language);
 const witness=r.facts.find(x=>x.provider==='jws'&&x.operation==='token-decoding');
 const ws=span(source,'witness(token)','witness');
 const witnessOK=!!witness&&Object.entries(ws).every(([k,v])=>witness[k]===v);
 const expected=expect.map(e=>({...span(source,e.call,e.selector),provider:e.provider,family:e.family,operation:e.operation,role:e.role,origin:'call',evidenceTier:'source-only'}));
 // Preserve report order as emitted. Each case has one or two positive calls.
 const actual=r.facts.filter(x=>x!==witness).map(shape);
 const pass=witnessOK&&JSON.stringify(actual)===JSON.stringify(expected)&&(!reason||r.reasons.includes(reason));
 return {id,pass,language,status:r.status,witnessOK,expected,actual,...(reason?{reasonSeen:r.reasons.includes(reason)}:{})};
});
console.log(JSON.stringify({pass:results.filter(x=>x.pass).length,fail:results.filter(x=>!x.pass).length,results}));
process.exitCode=results.some(x=>!x.pass)?1:0;
