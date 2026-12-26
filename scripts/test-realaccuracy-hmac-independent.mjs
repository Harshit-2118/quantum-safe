import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]);const protectedMode=process.argv.includes('--protected');globalThis.__dirname=join(root,'src/lib');
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await imp('scanner.ts'),{annotateJavaScriptProject}=await imp('javascript-project.ts'),{privateFindingMetadata}=await imp('private-flow.ts');
const prefix='import * as p from "node:crypto";';
const W=prefix+'const s=p.webcrypto.subtle;';
const tests=[
['HM01',prefix+'const init=p.createHmac; init("sha256",key).update(data).digest("hex");',['HMAC-SHA256']],
['HM02',prefix+'const {createHmac:make}=p; make("sha512",key);',['HMAC-SHA512']],
['HM03',prefix+'function wrap(selector,key){return p.createHmac(selector,key)}wrap("sha256",key);wrap("sha512",key);',['HMAC-SHA256','HMAC-SHA512']],
['HM04',prefix+'function f(p){return p.createHmac("sha256",key)} f(fake);',[]],
['HM05',prefix+'function f(algorithm){return p.createHmac(algorithm,key)} f(dynamic);',[]],
['HM06',prefix+'p.createHmac(...args);',[]],
['HM07',prefix+'p.createHash("sha256").update(data);p.createHmac("sha256",key);',['HMAC-SHA256','SHA-256']],
['HM08',prefix+'p.createHmac("sha1",key);',['HMAC-SHA1']],
['HM09',W+'const k=await s.generateKey({name:"HMAC",hash:{name:"SHA-512"}},false,["sign","verify"]);await s.sign("HMAC",k,data);await s.verify("HMAC",k,signature,data);',['HMAC-SHA512','HMAC-SHA512','HMAC-SHA512']],
['HM10',W+'const k=await s.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign"]);await s.sign("HMAC",unknownKey,data);',['HMAC-SHA256']],
['HM11',W+'await s.generateKey({name:"HMAC",hash:dynamicHash},false,["sign"]);',[]],
['HM12',W+'await s.generateKey({name:"HMAC",hash:"SHA-256",...options},false,["sign"]);',[]],
['HM13',W+'await s.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign"]);await s.digest("SHA-256",data);',['HMAC-SHA256','SHA-256']],
['HM14','const s=fake; await s.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign"]);',[]],
];
const rows=[];
for(const [id,source,expected] of tests){
 const path='fixture.ts';const r=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}]).files[0];
 const facts=r.findings.filter(v=>v.dataFlow && (v.dataFlow.resolvedCallee.startsWith('node:crypto.')||v.dataFlow.resolvedCallee.startsWith('webcrypto.')));
 const observed=facts.map(v=>v.rule.name).sort(); const metadata=facts.map(f=>privateFindingMetadata(f).rule.name).sort();
 const localMatch=JSON.stringify(expected)===JSON.stringify(observed)&&r.status==='parsed';const protectedMatch=JSON.stringify(observed)===JSON.stringify(metadata);
 rows.push({id,expected,observed,metadata,localStatus:localMatch?'pass':'fail',metadataStatus:protectedMatch?'pass':'fail',status:localMatch&&(!protectedMode||protectedMatch)?'pass':'fail'});
}
console.log(JSON.stringify(rows));
process.exitCode=rows.some(r=>r.status==='fail')?1:0;
