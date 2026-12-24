// Source-first paired transformations; compare operation multiset, not display coordinates.
// Never execute fixture source. Explicit expected before/after operation facts below.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {createHash} from 'node:crypto';
const [root,python]=process.argv.slice(2);if(!root||!python)throw Error('explicit root and interpreter');
globalThis.__dirname=join(resolve(root),'src/lib');
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await imp('scanner.ts'),{annotatePython,annotatePythonProject}=await imp('python-source-context.ts'),{annotateSource}=await imp('source-context.ts');
const digest=(family,callee)=>[family,callee,null];
const SHA256=[digest('SHA-256','hashlib.sha256')],SHA512=[digest('SHA-512','hashlib.sha512')];
const projection=f=>f.findings.flatMap(v=>v.dataFlow?[[v.rule.name,v.dataFlow.resolvedCallee,v.dataFlow.operation??null]]:[]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const rows=[];
const add=(id,e1,e2,a,b,meta={})=>rows.push({id,state:same(a,e1)&&same(b,e2)?'pass':'fail',expected:JSON.stringify([e1,e2]),observed:JSON.stringify([a,b]),mode:'native',...meta});
const py=async(s)=>projection(await annotatePython(s,python,scanText(s,'input.py'),'input.py'));
const js=s=>projection(annotateSource(s,'input.ts',scanText(s,'input.ts')));
const base='import hashlib\nhashlib.sha256(data)\n';
const cases=[
 ['18-01','import hashlib as h\nh.sha256(data)\n','import hashlib as renamed\nrenamed.sha256(payload)\n',SHA256,SHA256],
 ['18-02',base,'import hashlib\n\nhashlib . sha256 ( data )\n',SHA256,SHA256],
 ['18-03',base,'import hashlib\nhashlib.sha256(\n data,\n)\n',SHA256,SHA256],
 ['18-04','import hashlib\nhashlib.new("sha256",data)\n','import hashlib\nselector="sha256"\nhashlib.new(selector,data)\n',[digest('SHA-256','hashlib.new')],[digest('SHA-256','hashlib.new')]],
 ['18-05',base,'# mentions sha512 but not active\nimport hashlib\nhashlib.sha256(data) # md5 too\n',SHA256,SHA256],
 ['18-06',base,'from hashlib import sha256 as selected\nselected(data)\n',SHA256,SHA256],
 ['18-07',base,'import hashlib\ndef method(data):\n return hashlib.sha256(data)\nmethod(data)\n',SHA256,SHA256],
 ['18-08','import hashlib\nhashlib.sha256()\n','import hashlib\nhashlib.sha256(b"")\n',SHA256,SHA256],
 ['18-10',base,'import hashlib\nhashlib=local_object\nhashlib.sha256(data)\n',SHA256,[]],
 ['18-11',base,'import hashlib\nhashlib.sha512(data)\n',SHA256,SHA512],
 ['18-12','import hashlib\ncfg={"a":"sha512","a":"sha256"}\nhashlib.new(cfg["a"],data)\n','import hashlib\ncfg={"a":"sha256","a":"sha512"}\nhashlib.new(cfg["a"],data)\n',[digest('SHA-256','hashlib.new')],[digest('SHA-512','hashlib.new')]],
 ['18-15','import hashlib\nhashlib.new("sha256",data)\n','import hashlib\nhashlib.new(runtime_selector,data)\n',[digest('SHA-256','hashlib.new')],[]],
 ['18-17',base,'class Dummy:\n def sha256(self,data): return data\nhashlib=Dummy()\nhashlib.sha256(data)\n',SHA256,[]],
];
for(const [id,a,b,e1,e2] of cases)add(id,e1,e2,await py(a),await py(b));
const provider='from hashlib import sha512 as digest\n',caller='from provider import digest\ndigest(payload)\n';
const project=async(items)=>{const files=items.map(([path,source])=>({path,source,findings:scanText(source,path)}));const r=await annotatePythonProject(files,python,false,false,'auto');return r.files.flatMap(projection).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));};
const pairs=[['provider.py',provider],['caller.py',caller]];
add('18-09',SHA512,SHA512,await project(pairs),await project([...pairs].reverse()));
add('18-13',SHA512,[],await project(pairs),await project([pairs[1]]));
const aes='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc=AESGCM(key)\n';
const ctor=['AES-GCM','cryptography.hazmat.primitives.ciphers.aead.AESGCM','aead-configuration'];
const enc=['AES-GCM','cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt','encryption'];
const dec=['AES-GCM','cryptography.hazmat.primitives.ciphers.aead.AESGCM.decrypt','decryption'];
const ord=a=>a.sort((x,y)=>JSON.stringify(x).localeCompare(JSON.stringify(y)));
const ea=await py(aes+'c.encrypt(nonce,data,aad)\n'),ed=await py(aes+'c.decrypt(nonce,data,aad)\n');
add('18-14',ord([ctor,enc]),ord([ctor,dec]),ea,ed);
rows.push({id:'AUX-role-specific',state:ea.filter(r=>r[2]==='encryption').length===1&&!ea.some(r=>r[2]==='decryption')&&ed.filter(r=>r[2]==='decryption').length===1&&!ed.some(r=>r[2]==='encryption')?'pass':'fail',expected:'exact configuration plus only one appropriate consumer role',observed:JSON.stringify([ea,ed]),mode:'native'});
const web='import {webcrypto as c} from "node:crypto";\nconst s=c.subtle;\n';
const gen=['SHA-256','webcrypto.subtle.generateKey','symmetric-key-generation'],sign=['SHA-256','webcrypto.subtle.sign','signing'];
const kg='s.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign"]);\n';
add('18-16',ord([gen,sign]),[gen],js(web+'const key=await '+kg+'await s.sign("HMAC",key,data);\n'),js(web+'const key='+kg+'await s.sign("HMAC",key,data);\n'));
function settings(value){
 const req={version:1,files:[{path:'settings.py',source:'SESSION_COOKIE_SECURE='+value+'\n'}],selection:{settingsModule:'settings'}};
 const p=spawnSync(python,['-I','-B',join(root,'src/lib/python-settings-context.py'),'--settings-context-v1','--redact'],{input:JSON.stringify(req),encoding:'utf8',timeout:10000});
 try{const j=JSON.parse(p.stdout);return j.settings.filter(r=>r.key==='SESSION_COOKIE_SECURE'&&r.container==='selected-settings').map(r=>[r.key,r.state,r.value]);}catch{return [];}
}
add('18-18',[['SESSION_COOKIE_SECURE','known',true]],[['SESSION_COOKIE_SECURE','known',false]],settings('True'),settings('False'));
// Additional seeded generator integration. No extra task count or independent
// unseen-accuracy credit; this exercises the harness against real parser output.
const helper=join(root,'scripts/xxl-metamorphic-harness.py');
if(existsSync(helper)){
 const q=spawnSync(python,['-I','-B','-c','import json,runpy,sys;print(json.dumps(runpy.run_path(sys.argv[1])["seeded_variants"](42,10)))',helper],{encoding:'utf8',timeout:5000});
 const plan=JSON.parse(q.stdout);const files=plan.map((v,i)=>({path:`seeded${i}.py`,source:v.source,findings:scanText(v.source,`seeded${i}.py`)}));
 const result=await annotatePythonProject(files,python,false,false,'auto');
 const a=result.files.map(projection),ok=a.length===10&&a.every(x=>same(x,SHA256));
 rows.push({id:'AUX-seeded-native',state:ok?'pass':'fail',expected:'10 deterministic, distinct synthetic aliases/wrappers each produce one source-bound SHA256 site',observed:JSON.stringify({files:a.length,matched:a.filter(x=>same(x,SHA256)).length,planSha256:createHash('sha256').update(q.stdout).digest('hex')}),mode:'native'});
}
console.log(JSON.stringify({version:1,results:rows,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}}));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;
