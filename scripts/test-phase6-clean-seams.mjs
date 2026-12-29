// Independent cold reviewer fixtures, authored before candidate archive exposure.
// All fixture strings are parsed source only; no target execution.
import {createHash} from "node:crypto";
import {resolve,dirname} from "node:path";
import {pathToFileURL,fileURLToPath} from "node:url";
const defaultRoot=resolve(dirname(fileURLToPath(import.meta.url)),"..");
const args=process.argv.slice(2), root=args[0]||defaultRoot, selected=args[1]||"all";
const imp=n=>import(pathToFileURL(resolve(root,n)).href);
const {scanText}=await imp("src/lib/scanner.ts"),{annotateJavaScriptProject}=await imp("src/lib/javascript-project.ts"),{scanRecoveryJavaScript}=await imp("src/lib/recovery-javascript.mjs");
const sha=x=>createHash("sha256").update(x).digest("hex");
let tests=[];
const want=(id,kind,lane)=>selected==="all"||selected===kind||selected===lane+"-"+kind||selected===id;
function ordinary(id,kind,files,target,call,expected,rule="SHA-512"){
 if(!want(id,kind,"ordinary"))return;
 const source=files[target], pos=source.indexOf(call),prefix=source.slice(0,pos), line=prefix.split("\n").length,column=prefix.split("\n").at(-1).length+1;
 const result=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const found=result.files.find(f=>f.path===target);
 const facts=found.findings.flatMap((f,i)=>f.dataFlow&&f.dataFlow.resolvedCallee?[{callee:f.dataFlow.resolvedCallee,rule:f.rule.name,anchor:found.boundSourceSites?.find(a=>a.ordinal===i+1)||null}]:[]);
 const bound=facts.filter(f=>f.callee==="node:crypto.createHash"||f.callee==="webcrypto.subtle.digest");
 // Positive requires exact reviewed caller geometry, provider and rule; negatives
 // require analyzer participation and no subject-specific definite attribution.
 const ok=!!found.flowSummary&&!found.flowSummary.limitReached&&(expected?bound.length===1&&bound[0].callee===expected&&bound[0].rule===rule&&bound[0].anchor?.line===line&&bound[0].anchor?.column===column:bound.length===0);
 tests.push({id,kind,lane:"ordinary",state:ok?"pass":"fail",fixtureSha256:sha(JSON.stringify(files)),expected:expected?{callee:expected,rule,line,column}:null,observed:bound,analysisPresent:!!found.flowSummary,graphIncomplete:found.flowSummary?.project?.incomplete??null});
}
function source(id,kind,text,expected){
 if(!want(id,kind,"source"))return;
 const r=scanRecoveryJavaScript(text,"javascript");
 const facts=r.facts.map(f=>({provider:f.provider,family:f.family,operation:f.operation,role:f.role,tier:f.evidenceTier,selector:[...text].slice(f.anchorStart,f.anchorEnd).join(""),uncertainty:f.uncertainty}));
 const got=facts.map(({provider,family,operation,selector})=>[provider,family,operation,selector]);
 const ok=r.status==="parsed"&&JSON.stringify(got)===JSON.stringify(expected)&&facts.every(f=>f.tier==="source-only"&&f.uncertainty!=="runtime-verified");
 tests.push({id,kind,lane:"source",state:ok?"pass":"fail",fixtureSha256:sha(text),expected,observed:got,status:r.status});
}
const C="node:crypto.createHash", W="webcrypto.subtle.digest";
const one=(id,k,s,call,c,rule)=>ordinary(id,k,{"sample.js":s},"sample.js",call,c,rule);
const c="import c from 'node:crypto';\n";
one("computed-positive","positive",c+"const sel='createHash'; const {[sel]:invoke}=c;\ninvoke('sha512');","invoke('sha512')",C);
one("computed-negative","negative","const c={createHash(x){return x}};\nconst sel='createHash'; const {[sel]:invoke}=c;\ninvoke('sha512');","invoke('sha512')",null);
one("computed-uncertain","uncertainty",c+"const sel=flag?'createHash':dynamic;const {[sel]:invoke}=c;\ninvoke('sha512');","invoke('sha512')",null);
for(const ext of ["cjs","cts"]){
 const entry="entry."+ext,provider="provider."+ext,call="run('sha512')";
 const client="const {maker:run}=require('./"+provider+"');\n"+call+";";
 ordinary("commonjs-"+ext+"-positive","positive",{[provider]:"const crypto=require('node:crypto');module.exports={maker:crypto.createHash};",[entry]:client},entry,call,C);
 ordinary("commonjs-"+ext+"-negative","negative",{[provider]:"const crypto=require('foreign-crypto');module.exports={maker:crypto.createHash};",[entry]:client},entry,call,null);
 ordinary("commonjs-"+ext+"-uncertain","uncertainty",{[provider]:"const crypto=require('node:crypto');module.exports=opaque(crypto);",[entry]:client},entry,call,null);
}
one("object-positive","positive","import {createHash as make} from 'node:crypto';\nconst box={pick:make};\nbox.pick('sha512');","box.pick('sha512')",C);
one("object-negative","negative","import {createHash as make} from 'node:crypto';\nconst box={pick:foreign};\nbox.pick('sha512');","box.pick('sha512')",null);
one("object-uncertain","uncertainty","import {createHash as make} from 'node:crypto';\nconst box={pick:make};box[key]=foreign;\nbox.pick('sha512');","box.pick('sha512')",null);
one("escape-positive","positive",c+"const h=c.createHash;\nh('sha512');","h('sha512')",C);
one("ctor-escape","uncertainty",c+"new Unknown(c); const h=c.createHash;\nh('sha512');","h('sha512')",null);
one("tag-escape","uncertainty",c+"unknown`x${c}`; const h=c.createHash;\nh('sha512');","h('sha512')",null);
one("yield-escape","uncertainty",c+"function* f(){yield c; const h=c.createHash;\nh('sha512');}","h('sha512')",null);
const w="import {subtle as imported} from 'node:crypto';\n";
one("webcrypto-alias-positive","positive",w+"const receiver=imported;\nreceiver.digest('SHA-1',data);","receiver.digest('SHA-1'",W,"SHA-1");
one("webcrypto-shadow-negative","negative",w+"function f(imported){const receiver=imported;\nreceiver.digest('SHA-1',data);}","receiver.digest('SHA-1'",null);
one("webcrypto-escape-uncertain","uncertainty",w+"const receiver=imported; opaque(receiver);\nreceiver.digest('SHA-1',data);","receiver.digest('SHA-1'",null);
one("globalThis-shadow-negative","negative","function f(globalThis){\nglobalThis.crypto.subtle.digest('SHA-1',data);}","globalThis.crypto.subtle.digest('SHA-1'",null);
source("receiver-source-positive","positive","import {webcrypto as w} from 'node:crypto'; const r=w.subtle; r.digest('SHA-512',data);",[["webcrypto","SHA-512","digest","digest"]]);
source("detached-source-negative","negative","import {webcrypto as w} from 'node:crypto'; const d=w.subtle.digest; d('SHA-512',data);",[]);
source("receiver-source-uncertain","uncertainty","import {webcrypto as w} from 'node:crypto'; const r=w.subtle; r.digest(choice,data);",[["webcrypto","Digest API","digest","digest"]]);
const dh="const derive=require('internal/crypto/diffiehellman'); ";
source("literal-ecdh","positive",dh+"derive.ecdhDeriveBits({name:'ECDH'},key,bits);",[["internal/crypto/diffiehellman","ECDH","kdf","ecdhDeriveBits"]]);
source("literal-x448","positive",dh+"derive.ecdhDeriveBits({name:'X448'},key,bits);",[["internal/crypto/diffiehellman","X448","kdf","ecdhDeriveBits"]]);
source("ecdh-unresolved-group","uncertainty",dh+"derive.ecdhDeriveBits(settings,key,bits);",[["internal/crypto/diffiehellman","KDF API","kdf","ecdhDeriveBits"]]);
source("ecdh-foreign-negative","negative","const derive=require('./internal/crypto/diffiehellman'); derive.ecdhDeriveBits({name:'ECDH'},key,bits);",[]);
source("hybrid-public-not-import","negative","const keyUtils=require('internal/crypto/kem_hybrids'); keyUtils.kemHybridGetPublicKey(key,usages);",[]);
source("hybrid-foreign-negative","negative","const keyUtils=require('./internal/crypto/kem_hybrids'); keyUtils.kemHybridGetPublicKey(key,usages);",[]);
source("rsa-source-positive","positive","import {publicEncrypt as seal} from 'node:crypto'; seal(key,payload);",[["node:crypto","RSA","encryption","seal"]]);
source("rsa-source-negative","negative","import {publicEncrypt as seal} from 'foreign-crypto'; seal(key,payload);",[]);
source("key-gen-source-positive","positive","const {generateKeyPairSync:build}=require('node:crypto'); build('rsa',{modulusLength:2048});",[["node:crypto","RSA","key-generation","build"]]);
source("key-gen-source-uncertain","uncertainty","const {generateKeyPairSync:build}=require('node:crypto'); build(dynamic,settings);",[["node:crypto","Key API","key-generation","build"]]);
if(!tests.length)throw Error("empty selected cases");
console.log(JSON.stringify({tests,pass:tests.filter(r=>r.state==="pass").length,fail:tests.filter(r=>r.state==="fail").length}));
if(tests.some(t=>t.state!=="pass"))process.exitCode=1;
