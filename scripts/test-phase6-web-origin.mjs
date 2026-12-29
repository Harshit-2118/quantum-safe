// Independent post-exposure test of ordinary WebCrypto origin binding.
// No inert target module is executed.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const {annotateSource}=await import(pathToFileURL(resolve(root,'src/lib/source-context.ts')));
const cases=[
 ['namespace','import * as provider from "node:crypto"; provider.subtle.digest("SHA-512",payload);','provider.subtle.digest("SHA-512",payload)',true],
 ['namespace-foreign','import * as provider from "fictional-crypto"; provider.subtle.digest("SHA-512",payload);','provider.subtle.digest("SHA-512",payload)',false],
 ['named','import {subtle as operations} from "crypto"; operations.digest("SHA-256",input);','operations.digest("SHA-256",input)',true],
 ['type-only','import type {subtle as operations} from "crypto"; operations.digest("SHA-256",input);','operations.digest("SHA-256",input)',false],
 ['cjs-nested','const {subtle:s}=require("node:crypto"); s.digest("SHA-384",payload);','s.digest("SHA-384",payload)',true],
 ['cjs-shadow','function scan(require){const {subtle:s}=require("node:crypto"); s.digest("SHA-384",payload);}','s.digest("SHA-384",payload)',false],
 ['mutation','const owner=require("crypto"); const s=owner.subtle; s.digest=alien; s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['cross-alias-mutation','const owner=require("crypto"); const s=owner.subtle; owner.webcrypto.subtle.digest=alien; s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['escape','import {subtle as s} from "node:crypto"; mutate(s); s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['local-shadow','import {subtle as s} from "node:crypto"; function use(s){return s.digest("SHA-512",data)}','s.digest("SHA-512",data)',false],
 ['direct-named','import {subtle} from "node:crypto"; subtle.digest("SHA-384",data);','subtle.digest("SHA-384",data)',true],
 ['existing-browser','const result=globalThis.crypto.subtle.digest("SHA-512",data);','globalThis.crypto.subtle.digest("SHA-512",data)',true],
 ['local-browser','const globalThis={crypto:local};globalThis.crypto.subtle.digest("SHA-512",data);','globalThis.crypto.subtle.digest("SHA-512",data)',false],
 ['detached','const {subtle:s}=require("crypto"); const f=s.digest; f("SHA-512",data);','f("SHA-512",data)',false],
 ['global-shadow','function demo(globalThis){return globalThis.crypto.subtle.digest("SHA-512",data)}','globalThis.crypto.subtle.digest("SHA-512",data)',false],
 ['node-escape','const c=require("crypto");const s=c.subtle;consume(c.webcrypto);s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['exported-alias','export const s=require("node:crypto").subtle;s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['node-namespace-default','import c from "crypto";c["subtle"].digest("SHA-256",data);','c["subtle"].digest("SHA-256",data)',true],
 ['prototype-mutation','import {subtle as s} from "node:crypto";Object.defineProperty(s,"digest",{value:alien});s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['constructor-escape','import {subtle as s} from "node:crypto";new Opaque(s);s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['tag-substitution-escape','import {subtle as s} from "node:crypto";tag`prefix ${s}`;s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['constructor-escape-original','const c=require("node:crypto");const s=c.webcrypto.subtle;new Opaque(s);s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['tag-substitution-escape-original','const s=globalThis.crypto.subtle;tag`prefix ${s}`;s.digest("SHA-512",data);','s.digest("SHA-512",data)',false],
 ['logical-escape','import {subtle as s} from "node:crypto";opaque(flag&&s);s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['nullish-escape','import {subtle as s} from "node:crypto";opaque(other??s);s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['comma-escape','import {subtle as s} from "node:crypto";opaque((x,s));s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['yield-escape','import {subtle as s} from "node:crypto";function* f(){yield s;}s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['eval-escape','import {subtle as s} from "node:crypto";eval(code);s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['optional-eval-escape','import {subtle as s} from "node:crypto";eval?.(code);s.digest("SHA-256",data);','s.digest("SHA-256",data)',false],
 ['with-browser','with(other){globalThis.crypto.subtle.digest("SHA-512",data);}','globalThis.crypto.subtle.digest("SHA-512",data)',false],
 ['eval-browser','eval(code);globalThis.crypto.subtle.digest("SHA-512",data);','globalThis.crypto.subtle.digest("SHA-512",data)',false],
 ['explicit-esm-require','require("node:crypto").subtle.digest("SHA-512",data);','require("node:crypto").subtle.digest("SHA-512",data)',false],
 ['explicit-esm-webcrypto-require','require("node:crypto").webcrypto.subtle.digest("SHA-512",data);','require("node:crypto").webcrypto.subtle.digest("SHA-512",data)',false],
 ['semicolon-scope','function run(){const globalThis={crypto:local};globalThis.crypto.subtle.digest("SHA-256",data);}globalThis.crypto.subtle.digest("SHA-512",data);','globalThis.crypto.subtle.digest("SHA-512",data)',true],
 ['local-eval','const eval=()=>{};globalThis.crypto.subtle.digest("SHA-512",data);','globalThis.crypto.subtle.digest("SHA-512",data)',true],
 ['await-receiver-escape','import {subtle as s} from "node:crypto";opaque(await s);s.digest("SHA-512",d);','s.digest("SHA-512",d)',false],
 ['throw-receiver-escape','import {subtle as s} from "node:crypto";try{throw s}catch(x){mutate(x)}s.digest("SHA-512",d);','s.digest("SHA-512",d)',false],
 ['prototype-path-write','import {subtle as s} from "node:crypto";s.__proto__.digest=other;s.digest("SHA-512",d);','s.digest("SHA-512",d)',false],
 ['constructor-prototype-write','import {subtle as s} from "node:crypto";s.constructor.prototype.digest=other;s.digest("SHA-512",d);','s.digest("SHA-512",d)',false],
 ['computed-opaque-write','import {subtle as s} from "node:crypto";s[unknown].digest=other;s.digest("SHA-512",d);','s.digest("SHA-512",d)',false],
 ['await-payload-positive','import {subtle as s} from "node:crypto";const d=await s.digest("SHA-512",payload);','s.digest("SHA-512",payload)',true],
 ['literal-computed-positive','import {subtle as s} from "node:crypto";s["digest"]("SHA-512",data);','s["digest"]("SHA-512",data)',true]
];
const tests=[];
for(const [id,source,call,want] of cases){
 const p=source.indexOf(call);
 const r=annotateSource(source,id==='type-only'?'entry.ts':id.startsWith('explicit-esm-')?'entry.mjs':'entry.js',[]);
 const findings=r.findings.filter(x=>x.dataFlow?.resolvedCallee==='webcrypto.subtle.digest');
 const digest=call.match(/SHA-\d+/)[0];
 const pass=r.status==='parsed'&&(want?findings.length===1&&findings[0].rule.name===digest&&findings[0].column===p+1&&findings[0].line===1&&r.boundSourceSites.some(x=>x.column===p+1&&x.line===1):findings.length===0);
 tests.push({id,pass,want,count:findings.length,site:findings.map(x=>({line:x.line,column:x.column,family:x.rule.name})),sourceSha256:createHash('sha256').update(source).digest('hex')});
}
console.log(JSON.stringify({tests,pass:tests.filter(x=>x.pass).length,total:tests.length}));
process.exitCode=tests.some(x=>!x.pass)?1:0;
