// Independent named matrix controls for Node and WebCrypto static inventory.
// All fixture programs are parsed as inert strings, never imported/executed.
import {createHash} from 'node:crypto';
import {resolve,dirname} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
const here=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const root=resolve(process.argv.find(a=>a.startsWith('--root='))?.slice(7)??here);
const selected=process.argv.find(a=>a.startsWith('--ids='))?.slice(6).split(',');
const load=p=>import(pathToFileURL(resolve(root,'src/lib',p)));
const {scanRecoveryJavaScript:recovery}=await load('recovery-javascript.mjs');
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const {scanConfigurationProof:config}=await load('configproof-analyzer.mjs');
const {annotateSource}=await load('source-context.ts');
const {scanText}=await load('scanner.ts');
const sha=x=>createHash('sha256').update(x).digest('hex');
const cp=s=>Array.from(s), slice=(s,a,b)=>cp(s).slice(a,b).join('');
const rows=[];
const provider='node:crypto', web='webcrypto';
const origin=(role)=>['digest-configuration','mac-configuration','signature-configuration','verification-configuration','key-exchange-configuration','configuration'].includes(role)?'configuration':'call';
const spec=(family,operation,role=operation,p=provider,o=origin(role))=>({family,operation,role,provider:p,origin:o,evidenceTier:'source-only',uncertainty:'provider-runtime-unverified'});
const S=(name,setup,call,expected,options={})=>({name,setup,call,expected,...options});
const c=(m,args)=>o=>o+'.'+m+'('+args+')';
const nw=(m,args)=>o=>o+'.subtle.'+m+'('+args+')';
const empty=()=>'';
const rec=(method,args,family,op,role=op)=>S(method,empty,c(method,args),spec(family,op,role));
const subtle=(method,args,family,op,role=op)=>S(method,empty,nw(method,args),spec(family,op,role,web));
const receiver=(name,maker,method,args,family,op,role=op)=>S(name,o=>'const recv='+o+'.'+maker+';\n',()=> 'recv.'+method+'('+args+')',spec(family,op,role),{receiver:true});
const pubImport=(alias,path)=>'import * as '+alias+' from '+JSON.stringify(path)+';\n';
const reqImport=(alias,path)=>'const '+alias+'=require('+JSON.stringify(path)+');\n';
const setup=(s,o)=>s.setup(o);
const subjects={
  13:[
    rec('hash',"'sha384',payload",'SHA-384','digest'),
    rec('createHash',"'sha512'",'SHA-512','digest','digest-configuration'),
    rec('createHmac',"'sha256',secret",'HMAC-SHA256','mac','mac-configuration'),
    receiver('update',"createHash('sha256')",'update','bytes','SHA-256','digest','update'),
    receiver('digest',"createHmac('sha512',secret)",'digest','','HMAC-SHA512','mac','mac'),
    S('copy',o=>"const recv="+o+".createHash('sha256'); const clone=recv.copy();\n",()=> 'clone.digest()',spec('SHA-256','digest'),{receiver:true}),
    receiver('sign prehash',"createSign('sha512')",'sign','key','Signature API','signing'),
    receiver('verify prehash',"createVerify('sha384')",'verify','key,signature','Signature API','verification'),
  ],
  14:[
    rec('createSign',"'SHA256'",'Signature API','signing','signature-configuration'),
    rec('createVerify',"'SHA256'",'Signature API','verification','verification-configuration'),
    rec('sign',"null,payload,key",'Signature API','signing'),
    rec('verify',"null,payload,key,signature",'Signature API','verification'),
    receiver('signer method',"createSign('sha1')",'sign','key','Signature API','signing'),
    receiver('verifier method',"createVerify('sha1')",'verify','key,signature','Signature API','verification'),
    rec('key import',"material",'Key API','key-import','private-key-import'),
    S('algorithm option',empty,c('sign',"'sha256',payload,{key,padding:mode}"),spec('Signature API','signing')),
  ],
  15:[
    rec('generateKeyPair',"'rsa',settings,cb",'RSA','key-generation'),
    rec('generateKeyPairSync',"'ed25519'",'Ed25519','key-generation'),
    rec('createPrivateKey','keyData','Key API','key-import','private-key-import'),
    rec('createPublicKey','keyData','Key API','key-import','public-key-import'),
    rec('createSecretKey','keyData','Key API','key-import','secret-key-import'),
    receiver('KeyObject export','createSecretKey(bytes)','export','','Key API','key-export','key-export'),
    subtle('wrapKey',"'raw',key,wrappingKey,'AES-KW'",'AES-KW','key-wrap','key-wrap'),
    S('opaque handle',()=> 'const recv=unknownHandle;\n',()=> 'recv.export()',null,{
      abstain:'handle',witness:{source:"import * as owner from 'node:crypto';const handle=owner.createSecretKey(bytes);handle.export();",call:'handle.export()',expected:spec('Key API','key-export','key-export')}
    }),
  ],
  16:[
    rec('createECDH',"'prime256v1'",'ECDH','key-agreement','key-exchange-configuration'),
    rec('diffieHellman','{privateKey:local,publicKey:peer}','Key API','kdf','key-derivation'),
    receiver('generateKeys',"createECDH(curve)",'generateKeys','','ECDH','key-generation'),
    receiver('computeSecret',"createECDH(curve)",'computeSecret','peer','ECDH','kdf','key-derivation'),
    rec('encapsulate','peer','Key API','encapsulate','encapsulation'),
    rec('decapsulate','local,ciphertext','Key API','decapsulate','decapsulation'),
    rec('public key import','blob','Key API','key-import','public-key-import'),
    S('hybrid selector',()=>"const hybrid=flag?'x25519-mlkem768':runtimeSelector;\n",c('generateKeyPairSync','hybrid'),spec('Key API','key-generation')),
  ],
  17:[
    rec('scrypt','secret,salt,32,options,cb','scrypt','kdf','key-derivation'),
    rec('scryptSync','secret,salt,32','scrypt','kdf','key-derivation'),
    rec('pbkdf2',"secret,salt,101,32,'sha256',cb",'PBKDF2','kdf','key-derivation'),
    rec('pbkdf2Sync',"secret,salt,303,32,'sha512'",'PBKDF2','kdf','key-derivation'),
    rec('hkdf',"'sha256',secret,salt,info,32,cb",'HKDF','kdf','key-derivation'),
    rec('hkdfSync',"'sha384',secret,salt,info,32",'HKDF','kdf','key-derivation'),
    S('options object',empty,c('scryptSync','secret,salt,32,{N:4096,r:8,p:1}'),null,{config:{category:'iterations',field:'N',state:'explicit'}}),
    S('callback forwarding',o=>"const {promisify}=require('node:util');const run=promisify("+o+".pbkdf2);\n",()=> "run(secret,salt,77,32,'sha512')",spec('PBKDF2','kdf','key-derivation')),
  ],
  18:[
    rec('randomBytes','16','CSPRNG','randomness','generation'),
    rec('randomFill','bytes,cb','CSPRNG','randomness','generation'),
    rec('randomFillSync','bytes','CSPRNG','randomness','generation'),
    rec('randomInt','1,21','CSPRNG','randomness','generation'),
    rec('randomUUID','','CSPRNG','randomness','generation'),
    rec('getRandomValues','bytes','CSPRNG','randomness','generation'),
    S('opaque generator',()=> 'const run=externalFactory();\n',()=> 'run(32)',null,{
      abstain:'generator',witness:{source:"import {randomBytes as g} from 'node:crypto';g(9);",call:'g(9)',expected:spec('CSPRNG','randomness','generation')}
    }),
    S('token helper',o=>"function pick(){return "+o+".randomBytes;}\nconst tokenMaker=pick();\n",()=> 'tokenMaker(19)',spec('CSPRNG','randomness','generation')),
  ],
  20:[
    subtle('digest',"'SHA-1',data",'SHA-1','digest'),
    subtle('sign',"{name:'HMAC',hash:'SHA-384'},key,data",'HMAC','mac','mac-signing'),
    subtle('verify',"{name:'ECDSA',hash:'SHA-256'},key,sig,data",'ECDSA','verification','verification'),
    subtle('encrypt',"{name:'AES-GCM',iv:randomIV},key,data",'AES-GCM','encryption'),
    subtle('decrypt',"{name:'RSA-OAEP'},key,data",'RSA-OAEP','decryption'),
    subtle('wrapKey',"'raw',key,wrappingKey,{name:'AES-KW'}",'AES-KW','key-wrap','key-wrap'),
    subtle('unwrapKey',"'raw',wrapped,key,'AES-KW','HMAC',false,['sign']",'AES-KW','key-unwrap','key-unwrap'),
    subtle('deriveBits',"{name:'HKDF',hash:'SHA-256',salt,info},key,128",'HKDF','kdf','key-derivation'),
  ],
  21:[
    subtle('importKey',"'raw',blob,{name:'AES-GCM'},false,['encrypt']",'AES-GCM','key-import','key-import'),
    subtle('exportKey',"'jwk',key",'Key API','key-export','key-export'),
    subtle('generateKey',"{name:'HMAC',hash:'SHA-512'},false,['sign']",'HMAC-SHA512','key-generation','key-generation'),
    subtle('deriveKey',"{name:'PBKDF2',hash:'SHA-256',salt,iterations:104},key,{name:'AES-GCM',length:128},false,['encrypt']",'PBKDF2','kdf','key-derivation'),
    S('key usages',empty,nw('generateKey',"{name:'AES-GCM',length:128},false,['encrypt']"),null,{config:{category:'key-usage',field:"['encrypt']",state:'explicit'}}),
    S('extractable flag',empty,nw('importKey',"'raw',blob,'AES-GCM',false,['decrypt']"),null,{config:{category:'extractability',field:'false',state:'explicit'}}),
    S('algorithm dictionary',()=> "const opts={name:'AES-GCM',length:192};\n",nw('generateKey',"opts,false,['encrypt']"),spec('AES-GCM','key-generation','key-generation',web)),
    S('parameter alias',()=> "function passAlgorithm(parameter){return parameter;} const algo=passAlgorithm('SHA-512');\n",nw('digest','algo,data'),spec('SHA-512','digest','digest',web)),
  ]
};
subjects[14][6].call=c('createPrivateKey','material');
subjects[16][6].call=c('createPublicKey','blob');
const ORD='webcrypto.subtle.digest';
const ordinarySubjects=[
 {name:'global crypto',make:(o,v)=>({body:v==='negative'?'const crypto=mock;\n':v==='uncertainty'?'const x=crypto; opaque(x);\n':'',call:(v==='transfer'?'r':'crypto')+'.subtle.digest("SHA-384",payload)',pre:v==='transfer'?'const r=crypto;\n':''})},
 {name:'globalThis crypto',make:(o,v)=>({body:v==='negative'?'const globalThis={crypto:mock};\n':v==='uncertainty'?'opaque(globalThis.crypto);\n':'',call:(v==='transfer'?'r':'globalThis.crypto')+'.subtle.digest("SHA-384",payload)',pre:v==='transfer'?'const r=globalThis.crypto;\n':''})},
 {name:'Node webcrypto',make:(o,v)=>({body:pubImport(o,v==='negative'?'fictional-crypto':provider)+(v==='uncertainty'?'opaque('+o+'.webcrypto);\n':''),call:(v==='transfer'?'r':o+'.webcrypto')+'.subtle.digest("SHA-384",payload)',pre:v==='transfer'?'const r='+o+'.webcrypto;\n':''})},
 {name:'subtle alias',make:(o,v)=>({body:pubImport(o,v==='negative'?'fictional-crypto':provider)+'const r='+o+'.subtle;\n'+(v==='uncertainty'?'opaque(r);\n':''),call:(v==='transfer'?'other':'r')+'.digest("SHA-1",payload)',pre:v==='transfer'?'const other=r;\n':''})},
 {name:'window crypto',make:(o,v)=>({body:v==='negative'?'const window={crypto:mock};\n':v==='uncertainty'?'opaque(window.crypto);\n':'',call:(v==='transfer'?'r':'window.crypto')+'.subtle.digest("SHA-384",payload)',pre:v==='transfer'?'const r=window.crypto;\n':''})},
 {name:'shadowed global',make:(o,v)=>{
    if(v==='negative')return {body:'function run(crypto){\n',call:'crypto.subtle.digest("SHA-384",payload)',post:'}',pre:''};
    if(v==='uncertainty')return {body:'const crypto=flag?globalThis.crypto:unknown;\n',call:'crypto.subtle.digest("SHA-384",payload)',pre:''};
    return {body:'const '+(v==='transfer'?'self':'crypto')+'=mock;\n',call:(v==='transfer'?'self.crypto':'crypto')+'.subtle.digest("SHA-384",payload)',pre:''};
  },abstain:true},
 {name:'imported crypto',make:(o,v)=>({body:pubImport(o,v==='negative'?'fictional-crypto':provider)+(v==='uncertainty'?'opaque('+o+');\n':''),call:(v==='transfer'?'r':o+'.subtle')+'.digest("SHA-512",payload)',pre:v==='transfer'?'const r='+o+'.subtle;\n':''})},
 {name:'worker context',make:(o,v)=>({body:v==='negative'?'const self={crypto:mock};\n':v==='uncertainty'?'opaque(self.crypto);\n':'',call:(v==='transfer'?'r':'self.crypto')+'.subtle.digest("SHA-256",payload)',pre:v==='transfer'?'const r=self.crypto;\n':''})},
];
const variants=['direct','transfer','negative','uncertainty','invariance'];
function makeCase(s,variant,idx){
 const o=variant==='transfer'?'sourceOwner':variant==='invariance'?'otherOwner':'nativeOwner';
 const path=variant==='negative'?'fictional-crypto':provider;
 let pre=variant==='transfer'?reqImport('loadedOwner',path)+'const '+o+'=loadedOwner;\n':pubImport(o,path);
 if(variant==='uncertainty')pre='const '+o+'=flag?require("node:crypto"):externalProvider;\n';
 let target=s.call(o), body=setup(s,o)+target+';';
 // Opaque-target subjects need distinct unknown/foreign/branch mechanisms,
 // not the same unproved call preceded by an irrelevant changed import.
 if(s.abstain==='handle'){
   if(variant==='transfer')body='const readHandle=()=>unknownHandle;const recv=readHandle();'+target+';';
   if(variant==='negative')body='const recv={export(){return fabricated;}};'+target+';';
   if(variant==='uncertainty'){pre=pubImport(o,provider);body='const recv=flag?'+o+'.createSecretKey(bytes):unknownHandle;'+target+';';}
 }
 if(s.abstain==='generator'){
   if(variant==='transfer')body='const bridge=()=>externalFactory();const run=bridge();'+target+';';
   if(variant==='negative')body='const run=(length)=>length;'+target+';';
   if(variant==='uncertainty'){pre=pubImport(o,provider);body='const run=flag?'+o+'.randomBytes:externalFactory();'+target+';';}
 }
 // Distinct workflow: alias namespace under CJS and enter isolated project.
 // No test relies on metadata to confer provider authority.
 if(variant==='invariance')body='// 🐍 changed layout\r\nconst unrelated = 271;\r\n'+body.replace(/\n/g,'\r\n');
 return {source:pre+body,call:target,path:variant==='transfer'?'unit.cts':'unit.js'};
}
function targetFacts(result,source,call){
 return result.facts.filter(f=>slice(source,f.start,f.end)===call);
}
function exactRecovered(result,source,call,e){
 const facts=targetFacts(result,source,call);
 if(e===null)return facts.length===0;
 const selector=call.slice(0,call.indexOf('(')).split('.').at(-1);
 return facts.length===1&&Object.entries(e).every(([k,v])=>facts[0][k]===v)&&
   slice(source,facts[0].anchorStart,facts[0].anchorEnd)===selector;
}
function sound(r,source){
 return (r.status==='parsed'||r.status==='partial')&&Array.isArray(r.facts)&&!r.reasons.some(x=>['syntax-error','parser-or-analysis-limit','source-worker-contract-rejected'].includes(x))&&r.facts.every(f=>{
 return f.start>=0&&f.start<f.end&&f.end<=cp(source).length&&f.anchorStart>=f.start&&f.anchorStart<f.anchorEnd&&f.anchorEnd<=f.end;
 });
}
function configExact(r,s,c,configValue,expected){
 const got=targetFacts(r,s,c).filter(x=>x.category===configValue.category);
 if(!expected)return got.length===0;
 return got.length===1&&slice(s,got[0].configStart,got[0].configEnd)===configValue.field&&
   // Input slot is a syntactically complete selector; no effective setting.
   got[0].completeness===configValue.state;
}
function semantic(r,s,call){return targetFacts(r,s,call).map(f=>Object.fromEntries(Object.entries(f).filter(([k])=>!['start','end','anchorStart','anchorEnd','configStart','configEnd','id','explanation'].includes(k))));}
function obSummary(r,s,c){return {parser:r.status,reasons:r.reasons??[],facts:semantic(r,s,c)};}
async function evaluate(s,caseData,variant,id){
 const d=caseData,c=s.config,expected=variant==='negative'||variant==='uncertainty'?null:s.expected;
 let r,mode='native'; // native AST worker; ordinary caller uses offline adapter for module resolution
 if(c){
  r=config(d.source,variant==='transfer'?'typescript':'javascript');
  mode='native';
 }else if(variant==='transfer'){
  // Exercise real collector, schema validation and sibling isolation.
  const foreign=makeCase(s,'negative',0);
  const report=await collectRecoveryFacts([
   {id:'actual',path:d.path,source:d.source,group:'target'},
   {id:'other',path:d.path,source:foreign.source,group:'other'},
  ],{mode:'project'});
  const redacted=restrictRecoveryReport(report);
  r=report.files[0];
  if(!sound(report.files[1],foreign.source)||targetFacts(report.files[1],foreign.source,foreign.call).length!==0||
      JSON.stringify(redacted).includes(d.path)||JSON.stringify(redacted).includes('sourceOwner'))throw Error('project isolation or redaction');
 }else r=recovery(d.source,'javascript');
 let pass=sound(r,d.source)&&(c?configExact(r,d.source,d.call,c,!(variant==='negative'||variant==='uncertainty')):exactRecovered(r,d.source,d.call,expected));
 if((expected===null||variant==='negative'||variant==='uncertainty')&&s.expected!==null||c&&(variant==='negative'||variant==='uncertainty')){
  // Positive sibling must work. A parse error or broken positive is not a
  // negative success, even if the checked call emitted no facts.
  const pos=makeCase(s,'direct',0);
  const pr=c?config(pos.source,'javascript'):recovery(pos.source,'javascript');
  pass&&=sound(pr,pos.source)&&(c?configExact(pr,pos.source,pos.call,c,true):exactRecovered(pr,pos.source,pos.call,s.expected));
 }
 if(s.expected===null&&!c){
   if(!s.witness)throw Error('missing matched positive witness');
   const {source,call,expected}=s.witness,pr=recovery(source,'javascript');
   pass&&=sound(pr,source)&&exactRecovered(pr,source,call,expected);
 }
 if(variant==='invariance'){
  const base=makeCase(s,'direct',0),br=c?config(base.source,'javascript'):recovery(base.source,'javascript');
  pass&&=JSON.stringify(semantic(br,base.source,base.call))===JSON.stringify(semantic(r,d.source,d.call));
 }
 return {id,subject:s.name,lane:c?'config':'optional',variant,mode,state:pass?'pass':'fail',expected:c?{...c,absence:variant==='negative'||variant==='uncertainty'}:expected,observed:obSummary(r,d.source,d.call),fixture:sha(d.source)};
}
function ordinaryData(s,variant){
 const o=variant==='invariance'?'renamed':'owner';
 const {body,call,pre,post=''}=s.make(o,variant);
 return {source:(variant==='invariance'?'// 👋\r\nconst other = 19;\r\n':'')+body+pre+call+';'+post,call};
}
function ordinaryFacts(source,call,path){
 const r=annotateSource(source,path,scanText(source,path));
 const at=source.indexOf(call),before=source.slice(0,at).split(/\r\n|\n|\r/),line=before.length,column=before.at(-1).length+1;
 const facts=r.findings.flatMap((f,i)=>f.dataFlow?.resolvedCallee===ORD&&r.boundSourceSites?.some(x=>x.ordinal===i+1&&x.line===line&&x.column===column)?[{callee:ORD,family:f.rule.name}]:[]);
 return {status:r.status,facts};
}
for(const [track,list] of Object.entries(subjects)){
 for(const [index,s] of list.entries())for(const [v,variant] of variants.entries()){
  const id=track+'-'+String(index*5+v+1).padStart(2,'0');if(selected&&!selected.includes(id))continue;
  try{rows.push(await evaluate(s,makeCase(s,variant,index),variant,id));}
  catch(e){rows.push({id,subject:s.name,variant,mode:'native',state:'fail',expected:s.expected??s.config??null,observed:{error:'test-or-collector-failure'}});}
 }
}
for(const [index,s] of ordinarySubjects.entries())for(const [v,variant] of variants.entries()){
 const id='19-'+String(index*5+v+1).padStart(2,'0');if(selected&&!selected.includes(id))continue;
 const d=ordinaryData(s,variant),neg=s.abstain||['negative','uncertainty'].includes(variant),family=d.call.match(/SHA-\d+/)?.[0];
 let observed,pass=false;
 try{
  observed=ordinaryFacts(d.source,d.call,variant==='transfer'?'case.ts':'case.js');
  const witness='crypto.subtle.digest("SHA-384",sibling)';
  const pos=s.abstain?{source:witness,call:witness}:ordinaryData(s,'direct');
  const w=ordinaryFacts(pos.source,pos.call,'witness.js');
  pass=observed.status==='parsed'&&(neg?observed.facts.length===0&&w.status==='parsed'&&w.facts.length===1&&w.facts[0].family===pos.call.match(/SHA-\d+/)?.[0]:
    observed.facts.length===1&&observed.facts[0].callee===ORD&&observed.facts[0].family===family);
  if(variant==='invariance'){const b=ordinaryData(s,'direct');pass&&=JSON.stringify(ordinaryFacts(b.source,b.call,'case.js').facts)===JSON.stringify(observed.facts);}
 }catch{observed={error:'ordinary-lane-exception'};}
 rows.push({id,subject:s.name,lane:'ordinary',variant,mode:'adapter',state:pass?'pass':'fail',expected:neg?null:{callee:ORD,family},observed,fixture:sha(d.source)});
}
if(!rows.length||selected&&rows.length!==selected.length)throw Error('unknown or duplicate selected row');
rows.sort((a,b)=>a.id.localeCompare(b.id));
console.log(JSON.stringify({rows,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state!=='pass').length}}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
