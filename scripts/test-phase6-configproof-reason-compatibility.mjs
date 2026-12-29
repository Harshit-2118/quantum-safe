// Native, inert source-only ConfigProof contract regression.
// No target source or cryptographic operations executed. All CLI inputs generated
// locally; original supplied schema and Ajv remain unchanged.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {mkdtempSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]??fileURLToPath(new URL('../',import.meta.url)));
const load=rel=>import(pathToFileURL(join(root,'src/lib',rel)).href);
const {scanConfigurationProof}=await load('configproof-analyzer.mjs');
const {collectConfigurationProof}=await load('configproof-report.mjs');
const {scanRecoveryJavaScript}=await load('recovery-javascript.mjs');
const require=createRequire(pathToFileURL(join(root,'package.json')));
const Ajv=require('ajv');
const validator=new Ajv({allErrors:true}).compile(JSON.parse(readFileSync(join(root,'schemas/configproof-v1.schema.json'),'utf8')));
const sha=x=>createHash('sha256').update(x).digest('hex');
const W='import {webcrypto as w} from "node:crypto";\n';
const detached='const f=w.subtle.generateKey; leak(f); f({name:"AES-GCM",length:256},true,["encrypt"]);\n';
const validWeb='w.subtle.generateKey({name:"AES-GCM",length:128},false,["encrypt"]);\n';
const H='const {kemHybridGetPublicKey:get}=require("internal/crypto/kem_hybrids");\n';
const hybrid='get(key);\n';
const validHash='const {createHash}=require("node:crypto"); createHash("sha512");\n';
const decoy='const w={subtle:{generateKey(value){return value;}}};\n'+detached+validWeb;
const cases=[
 {id:'CP6-REASON-WEB-SIBLING',source:W+detached+validWeb,raw:'unbound-webcrypto-method',closed:'unbound-method',expectedFacts:4,anchor:'generateKey',after:(W+detached).length},
 {id:'CP6-REASON-WEB-ONLY',source:W+detached,raw:'unbound-webcrypto-method',closed:'unbound-method',expectedFacts:0},
 {id:'CP6-REASON-HYBRID-SIBLING',source:H+hybrid+validHash,raw:'unsupported-operation-taxonomy',closed:'parser-or-analysis-limit',expectedFacts:1,anchor:'createHash',after:(H+hybrid).length},
 {id:'CP6-REASON-HYBRID-ONLY',source:H+hybrid,raw:'unsupported-operation-taxonomy',closed:'parser-or-analysis-limit',expectedFacts:0},
 {id:'CP6-REASON-DECOY',source:decoy,raw:null,closed:null,expectedFacts:0},
];
const selection=new Set(process.argv.slice(3));const known=new Set(cases.flatMap(c=>['isolated','project'].map(mode=>c.id+'-'+mode)));for(const id of selection)assert(known.has(id));
let failures=0,checks=0;
const scratch=mkdtempSync(join(tmpdir(),'qs-cp6-reason-'));
try{
 for(const c of cases)for(const mode of ['isolated','project']){
  const id=c.id+'-'+mode;if(selection.size&&!selection.has(id))continue;checks++;
  const opts=mode==='project'?{modulePath:'entry.js',moduleSources:new Map([['entry.js',c.source]])}:{};
  const raw=scanRecoveryJavaScript(c.source,'javascript',opts);
  const config=scanConfigurationProof(c.source,'javascript',{mode,...opts});
  let nativeReport=null,collectRejected=false;
  try{nativeReport=await collectConfigurationProof([{id:'synthetic-inert',path:'entry.js',source:c.source,language:'javascript'}],{mode});}
  catch{collectRejected=true;}
  writeFileSync(join(scratch,'entry.js'),c.source);
  const args=['scripts/recovery-inventory.mjs','--root',scratch,'--file','entry.js','--mode',mode,'--config-proof'];
  const cmd=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024,env:{PATH:process.env.PATH??'',HOME:scratch,TMPDIR:scratch,TZ:'UTC',LANG:'C.UTF-8'}});
  let cli=null;try{cli=JSON.parse(cmd.stdout);}catch{}
  const expectedStatus=c.closed||mode==='project'?'partial':'parsed';
  const checkedFacts=x=>{
   if(!Array.isArray(x)||x.length!==c.expectedFacts)return false;
   return !c.expectedFacts||x.every(f=>f.start>=c.after&&c.source.slice(f.anchorStart,f.anchorEnd)===c.anchor&&f.start<=f.anchorStart&&f.anchorEnd<=f.end&&f.configStart>=f.start&&f.configEnd<=f.end);
  };
  const closedReasons=Array.isArray(config.reasons)&&(c.closed?config.reasons.includes(c.closed):!config.reasons.some(r=>r==='unbound-method'||r==='parser-or-analysis-limit'))&&!config.reasons.some(r=>r==='unbound-webcrypto-method'||r==='unsupported-operation-taxonomy');
  const rawReason=c.raw?raw.reasons.includes(c.raw):!raw.reasons.includes('unbound-webcrypto-method')&&!raw.reasons.includes('unsupported-operation-taxonomy');
  const nativeValid=nativeReport!==null&&validator(nativeReport)&&nativeReport.files.length===1&&nativeReport.files[0].status===expectedStatus&&checkedFacts(nativeReport.files[0].facts);
  const cliValid=cli!==null&&validator(cli)&&cli.files.length===1&&cli.files[0].status===expectedStatus&&checkedFacts(cli.files[0].facts)&&cmd.status===(expectedStatus==='parsed'?0:2);
  // Native report and actual CLI must retain identical fact geometry, reason code
  // and identifiers. Exact report has no generatedAt or absolute paths.
  const reportEqual=nativeReport!==null&&cli!==null&&JSON.stringify(nativeReport)===JSON.stringify(cli);
  const pass=rawReason&&closedReasons&&config.status===expectedStatus&&checkedFacts(config.facts)&&nativeValid&&cliValid&&reportEqual;
  if(!pass)failures++;
  console.log(JSON.stringify({id,state:pass?'pass':'fail',mode,expectedStatus,expectedFacts:c.expectedFacts,rawReasonRetained:rawReason,rawReasons:raw.reasons,configStatus:config.status,configReasons:config.reasons,configFacts:config.facts.length,checkedFactGeometry:checkedFacts(config.facts),collectRejected,nativeValid,cliValid,reportEqual,cliExit:cmd.status,cliStdoutBytes:Buffer.byteLength(cmd.stdout??''),cliStdoutSha256:sha(cmd.stdout??''),cliStderrSha256:sha(cmd.stderr??'')}));
 }
}finally{rmSync(scratch,{recursive:true,force:true});}
assert(checks>0);process.exitCode=failures?1:0;
