import fs from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
const root=resolve(process.argv[2]),rq=createRequire(root+'/package.json');
const Ajv=rq('ajv'), ajv=new Ajv({allErrors:true});
const validate=ajv.compile(JSON.parse(fs.readFileSync(root+'/schemas/configproof-v1.schema.json','utf8')));
const lib=n=>import(pathToFileURL(root+'/src/lib/'+n+'.mjs'));
const {scanConfigurationProof:cfg}=await lib('configproof-analyzer');
const {scanRecoveryJavaScript:raw}=await lib('recovery-javascript');
const {collectConfigurationProof:collect,restrictConfigurationProof:restrict}=await lib('configproof-report');
const prefix='import {webcrypto as wc} from "node:crypto";';
const sibling='wc.subtle.generateKey({name:"AES-GCM",length:128},false,["encrypt"]);';
const detached='const imp=wc.subtle.importKey; imp("raw",k,"AES-GCM",true,["encrypt"]);';
const hybrid='const {kemHybridGetPublicKey:derive}=require("internal/crypto/kem_hybrids");derive(p,u);';
const foreign='const {kemHybridGetPublicKey:derive}=require("foreign");derive(p,u);';
const cases=[
 ['C01',prefix+detached+sibling,['unbound-webcrypto-method'],['unbound-method'],true],
 ['C02',prefix+hybrid+sibling,['unsupported-operation-taxonomy'],['parser-or-analysis-limit'],true],
 ['C03',prefix+detached+hybrid+sibling,['unbound-webcrypto-method','unsupported-operation-taxonomy'],['unbound-method','parser-or-analysis-limit'],true],
 ['C04',prefix+foreign+sibling,[],[],true],
 ['C05','const wc={subtle:{importKey(){},generateKey(){}}};'+detached+sibling,[],[],false],
 ['C06',prefix+detached,['unbound-webcrypto-method'],['unbound-method'],false],
 ['C07',hybrid,['unsupported-operation-taxonomy'],['parser-or-analysis-limit'],false],
 ['C08','const {kemHybridGetPublicKey:derive}=require("foreign");derive(p,u);',[],[],false],
 ['C09','const broken = ;',['syntax-error'],['syntax-error'],false],
];
const canon=f=>[f.operation,f.operationKind,f.relation,f.category,f.basis,f.completeness].join('|');
const expected=cfg(prefix+sibling,'javascript').facts.map(canon).sort();
const rows=[];
for(const [id,s,rr,cr,siblingExpected] of cases){
 const native=raw(s,'javascript'),res=cfg(s,'javascript');
 const actual=res.facts.map(canon).sort();
 const expectedFacts=siblingExpected?expected:[];
 for(const mode of ['isolated','project']){
  let accepted=false, schema=false, restricted=false, authority=false, reportFacts=-1, error=null;
  try{
   const r=await collect([{path:'fixture.js',source:s}],{mode});accepted=true;schema=validate(r);restricted=validate(restrict(r));authority=r.authenticatedAuthority==='not-established'&&r.runtime==='not-established';reportFacts=r.files[0].facts.length;
  }catch(e){error=e.message}
  const pass=rr.every(x=>native.reasons.includes(x))&&cr.every(x=>res.reasons.includes(x))&&JSON.stringify(actual)===JSON.stringify(expectedFacts)&&accepted&&schema&&restricted&&authority&&reportFacts===expectedFacts.length;
  rows.push({id:id+'-'+mode,pass,nativeReasons:native.reasons,configReasons:res.reasons,actualCount:actual.length,expectedCount:expectedFacts.length,accepted,schema,restricted,authority,reportFacts,error});
 }
}
console.log(JSON.stringify({pass:rows.filter(x=>x.pass).length,fail:rows.filter(x=>!x.pass).length,rows}));
process.exitCode=rows.some(x=>!x.pass)?1:0;
