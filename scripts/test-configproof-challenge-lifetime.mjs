// Post-exposure targeted controls for source-syntax capture ordering.
// Not credited as sealed challenge pairs. No fixture code execution.
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {scanConfigurationProof} from '../src/lib/configproof-analyzer.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const h="import {webcrypto as wc} from 'node:crypto';\n";
const start="const opts={name:'AES-GCM',length:128};\n";
const invoke="wc.subtle.generateKey(opts,false,['encrypt']);\n";
const cases=[
 ['const-object-forward',start+invoke,true],
 ['direct-write-before',start+'opts.length=256;\n'+invoke,false],
 ['direct-write-after',start+invoke+'opts.length=256;\n',true],
 ['alias-write-before',start+'const a=opts; a.length=256;\n'+invoke,false],
 ['alias-write-after',start+'const a=opts;\n'+invoke+'a.length=256;\n',true],
 ['escape-before',start+'opaque(opts);\n'+invoke,false],
 ['escape-after',start+invoke+'opaque(opts);\n',true],
 ['callback-deferred',start+'queue(()=>'+invoke.trim().slice(0,-1)+');\nopts.length=256;\n',false],
 ['function-deferred',start+'function later(){'+invoke+'}\nopts.length=256;\n',false],
 ['unknown-spread-before',"wc.subtle.generateKey({...opaque,name:'AES-GCM',length:128},false,['encrypt']);",true],
 ['unknown-spread-after',"wc.subtle.generateKey({name:'AES-GCM',length:128,...opaque},false,['encrypt']);",false],
 ['duplicate-static-key-last',"wc.subtle.generateKey({name:'AES-GCM',length:128,length:256},false,['encrypt']);",true],
 ['computed-key-constant',"const p='length';wc.subtle.generateKey({name:'AES-GCM',[p]:128},false,['encrypt']);",true],
 ['computed-key-mutated',"let p='length';p=opaque;wc.subtle.generateKey({name:'AES-GCM',[p]:128},false,['encrypt']);",false],
 ['getter-only',"wc.subtle.generateKey({name:'AES-GCM',get length(){return opaque}},false,['encrypt']);",false],
 ['getter-unrelated',"wc.subtle.generateKey({name:'AES-GCM',length:128,get unrelated(){return opaque}},false,['encrypt']);",true],
];
const tests={},rows=[];
for(const mode of ['isolated','project'])for(const [name,code,want] of cases){
 const s=h+code;
 const r=scanConfigurationProof(s,'typescript',{mode,modulePath:'entry.ts',moduleSources:new Map()});
 const a=r.facts.filter(f=>f.operationKind==='webcrypto-generate-key'&&f.category==='key-length'&&f.completeness==='explicit');
 let ok=want?a.length===1:a.length===0;
 if(name==='duplicate-static-key-last'&&a.length===1){
  const last=s.lastIndexOf('length:256');ok&&=a[0].configStart===last&&a[0].configEnd===last+'length'.length;
 }
 if(name==='computed-key-constant'&&a.length===1){
  const i=s.indexOf('[p]');ok&&=a[0].configStart===i&&a[0].configEnd===i+3;
 }
 const id=mode+'-'+name;tests[id]=ok?'pass':'fail';rows.push({id,mode,sourceSha256:sha(s),expectedExplicit:want,observed:a.length,status:r.status,reasons:r.reasons,pass:ok});
}
const fail=Object.values(tests).filter(v=>v==='fail').length;
const receipt={checks:Object.keys(tests).length,pass:Object.keys(tests).length-fail,fail,tests,rows};
if(process.argv[2])writeFileSync(process.argv[2],JSON.stringify(receipt,null,2)+'\n');
console.log(JSON.stringify({...receipt,rows:undefined}));process.exitCode=fail?1:0;
