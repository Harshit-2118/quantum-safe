// Static, scanner-owned inert checks. No target source is evaluated.
import assert from 'node:assert/strict';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {auditFieldFinding} from '../src/lib/field-purpose.ts';
function run(files) {
  const result=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  if(result.files.some(f=>f.status!=='parsed'))throw Error('parse');
  const rows=result.files.flatMap(f=>{
    const anchors=new Map(f.boundSourceSites?.map(s=>[s.ordinal,s]));
    return f.findings.flatMap((x,i)=>{
      if(!x.dataFlow)return [];
      return [{rule:x.rule.name,callee:x.dataFlow.resolvedCallee,role:x.dataFlow.operation??null,anchor:anchors.get(i+1)??null,
        conditional:x.dataFlow.conditional,advice:auditFieldFinding(x).reason,rec:auditFieldFinding(x).recommendation,
        consumers:x.dataFlow.evidence.filter(e=>e.kind.startsWith('signature-')&&e.kind.endsWith('-consumer')).map(e=>[e.kind,e.line,e.column]),
        scoreCredit:auditFieldFinding(x).scoreCredit,runtime:auditFieldFinding(x).runtimeEvidence,assessment:x.assessment}];
    });
  });
  return {rows,issues:result.issues.map(i=>i.reason)};
}
const S=(source,path='input.ts')=>run({[path]:source}).rows;
const N='import * as c from "node:crypto";\n';
const H='import {createHmac as h} from "node:crypto";\n';
const W='import {webcrypto as w} from "node:crypto";\nconst s=w.subtle;\n';
const ids=new Set(),records=[];
function check(id,expected,fn){if(ids.has(id))throw Error('duplicate id');ids.add(id);let actual,state='pass';try{actual=fn();assert.deepEqual(actual,expected)}catch(e){state='fail';if(actual===undefined)actual={error:e.name}}records.push({id,expected,actual,state});}
const facts=source=>S(source).map(x=>[x.rule,x.callee,x.role,x.advice,x.scoreCredit,x.runtime]);
const mac=(rule='HMAC-SHA256')=>[rule,'node:crypto.createHmac',null,'authentication-purpose',0,'not-collected'];
check('MAC-NODE-DIRECT',[mac()],()=>facts(N+'c.createHmac("sha256",opaque);'));
check('MAC-NODE-ALIAS',[mac('HMAC-SHA512')],()=>facts(H+'const a=h; a("sha512",key);'));
check('MAC-NODE-COMMONJS',[mac()],()=>facts('const {createHmac:mac}=require("crypto");\nmac("sha256",key);'));
check('MAC-NODE-WRAPPER',[mac()],()=>facts(H+'function inner(a){return h(a,key)} inner("sha256");'));
check('MAC-NODE-WRONGOWNER',[],()=>facts('const x={createHmac(a,b){return a}};x.createHmac("sha256",key);'));
check('MAC-NODE-SHADOW',[],()=>facts(N+'function f(c){c.createHmac("sha256",key)}'));
check('MAC-NODE-DYNAMIC',[],()=>facts(H+'h(selector,key);'));
check('MAC-NODE-REBOUND',[],()=>facts(H+'let x=h;x=fake;x("sha512",key);'));
check('MAC-NODE-DEAD',[],()=>facts(H+'function f(){return;h("sha256",key)}'));
check('MAC-NODE-FOREIGN',[],()=>facts('import {createHmac as h} from "./unknown";h("sha512",key);'));
check('MAC-NODE-HASH',['SHA-256'],()=>S(N+'c.createHash("sha256");').map(x=>x.rule));
check('MAC-NODE-MUTATION',[mac()],()=>facts(H+'/* coordinate-only mutation */\n h(("sha256" as string),key);'));
check('MAC-NODE-LEGACY-SHA1',[mac('HMAC-SHA1')],()=>facts(H+'h("sha1",key);'));
check('MAC-NODE-INVENTORY',['inventory-only'],()=>S(H+'h("sha256",key);').map(x=>x.assessment));
const webAlgo='const a={name:"HMAC",hash:"SHA-256"};\n';
const web=(role,method,rule='HMAC-SHA256')=>[rule,'webcrypto.subtle.'+method,role,'authentication-purpose',0,'not-collected'];
check('MAC-WEB-GENERATE',[web('symmetric-key-generation','generateKey')],()=>facts(W+webAlgo+'const k=await s.generateKey(a,false,["sign","verify"]);'));
check('MAC-WEB-SIGNVERIFY',[web('verification','verify'),web('signing','sign'),web('symmetric-key-generation','generateKey')].sort(),()=>facts(W+webAlgo+'const k=await s.generateKey(a,false,["sign","verify"]);\nawait s.sign("HMAC",k,data);await s.verify("HMAC",k,tag,data);').sort());
check('MAC-WEB-512',[web('symmetric-key-generation','generateKey','HMAC-SHA512')],()=>facts(W+'const k=await s.generateKey({name:"HMAC",hash:{name:"SHA-512"}},false,["sign"]);'));
check('MAC-WEB-DIGEST',['SHA-256'],()=>S(W+'await s.digest("SHA-256",data);').map(x=>x.rule));
check('MAC-WEB-FAKE',[],()=>facts('const s={generateKey(){}};s.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign"]);'));
check('MAC-WEB-UNKNOWNKEY',[],()=>facts(W+'await s.verify("HMAC",opaque,tag,data);'));
check('MAC-WEB-DYNAMIC',[],()=>facts(W+'await s.generateKey({name:"HMAC",hash:runtime},false,["sign"]);'));
check('MAC-WEB-MUTATION',[web('symmetric-key-generation','generateKey')],()=>facts(W+'const k=await s["generateKey"]({hash:{name:"SHA-256"},name:"HMAC"},false,["sign"]);'));
const consumer=(source,method="createVerify")=>{
 const r=S(source).filter(x=>x.callee==="node:crypto."+method);
 assert.equal(r.length,1);return [r[0].role,r[0].rec,r[0].consumers.map(x=>x[0]),r[0].scoreCredit,r[0].runtime];
};
const yes=(method='verify')=>[method==='verify'?'verification-configuration':'signature-configuration','purpose-supported',['signature-'+method+'-consumer'],0,'not-collected'];
const no=(method='verify')=>[method==='verify'?'verification-configuration':'signature-configuration','verify-context',[],0,'not-collected'];
check('SIG-VERIFY-CLOSED',yes(),()=>consumer(N+'function work(){const r=c.createVerify("sha256");r.update(data);return r.verify(key,signature);}'));
check('SIG-SIGN-CHAIN',yes('sign'),()=>consumer(N+'function work(){return c.createSign("sha256").update(data).sign(key);}',"createSign"));
check('SIG-VERIFY-ALIASED',yes(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");const b=a;return b.verify(key,tag);}'));
check('SIG-VERIFY-NEIGHBOR',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");const b=external();b.verify(key,tag);}'));
check('SIG-VERIFY-WRONGROLE',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");a.sign(key);}'));
check('SIG-VERIFY-ESCAPE',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");external(a);return a.verify(key,tag);}'));
check('SIG-VERIFY-MUTATE',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");a.verify=foreign;return a.verify(key,tag);}'));
check('SIG-VERIFY-OPTIONAL',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");a.verify?.(key,tag);}'));
check('SIG-VERIFY-DYNAMICMEMBER',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");a[method](key,tag);}'));
check('SIG-VERIFY-UNUSED',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");}'));
check('SIG-VERIFY-CLOSURE-ESCAPE',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");return ()=>a.verify(key,tag);}'));
check('SIG-VERIFY-WRONGOWNER',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");{const a=external();a.verify(key,tag);}}'));
check('SIG-VERIFY-DEAD',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");return; a.verify(key,tag);}'));
check('SIG-VERIFY-SHORTCIRCUIT',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");false && a.verify(key,tag);}'));
check('SIG-VERIFY-SPREAD',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");a.verify(...args);}'));
check('SIG-VERIFY-PROTOTYPE',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");return a.verify(key,tag);} const o=x.prototype;'));
check('SIG-VERIFY-NAMED-EXPORT',no(),()=>consumer(N+'const a=c.createVerify("sha256");export {a};a.verify(key,tag);'));
check('SIG-VERIFY-ESCAPED-ALIAS',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");const b=a;outside(b);a.verify(key,tag);}'));
check('SIG-VERIFY-UNRELATED-FACTORY',no(),()=>consumer(N+'function work(){const a=c.createVerify("sha256");return fake(a).verify(key,tag);}'));
check('SIG-VERIFY-LOOP',yes(),()=>consumer(N+'function work(n){for(let i=0;i<n;i++){const a=c.createVerify("sha256");a.update(data);a.verify(key,tag);}}'));
check('SIG-VERIFY-MUTATION',yes(),()=>consumer(N+'function work(){const renamed=(c["createVerify"]("sha256"));(renamed)["verify"](key,tag);}'));
check('SIG-VERIFY-REPEATANCHORS',2,()=>new Set(S(N+'function work(){const a=c.createVerify("sha256");a.verify(key,tag);const b=c.createVerify("sha256");b.verify(key,tag);}').filter(x=>x.callee.endsWith('createVerify')).map(x=>JSON.stringify(x.anchor))).size);
check('SIDE-EFFECT-PARTIAL',[['SHA-256'],true],()=>{const r=run({'main.ts':'import "./missing";import {h} from "./other";h("sha256");','other.ts':'export {createHash as h} from "node:crypto";'});return [r.rows.map(x=>x.rule),r.issues.includes('missing-or-excluded-module')];});
check('PBKDF2-API-FAMILY',['PBKDF2 API','node:crypto.pbkdf2','key-derivation'],()=>{const x=S('import {promisify as p} from "node:util";import {pbkdf2 as d} from "node:crypto";const k=p(d);k(pw,salt,200,32,"sha256");')[0];return [x.rule,x.callee,x.role];});
const counts={pass:records.filter(x=>x.state==="pass").length,fail:records.filter(x=>x.state==="fail").length};
console.log(JSON.stringify({version:1,counts,records}));process.exitCode=counts.fail?1:0;
