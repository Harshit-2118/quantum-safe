// Actual scanner CLI only, fixture modules inert. Compact receipt excludes private paths.
import {resolve,join,dirname} from 'node:path';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]||'.'),selected=new Set(process.argv.slice(3)),rows=[];
const sha=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const Ajv=createRequire(join(root,'package.json'))('ajv'),schema=new Ajv().compile(JSON.parse(readFileSync(join(root,'schemas/inventory-1.13.schema.json'),'utf8')));
const bar="export * from 'node:crypto';",src=f=>"import {createHash as make} from './"+f+"';\nmake('sha512');\n";
const fixtures=[
 ['js-builtin-star',{'entry.mjs':src('barrel.mjs'),'barrel.mjs':bar},0,1,2],
 ['ts-builtin-star',{'entry.mts':src('barrel.mjs'),'barrel.mts':bar},0,1,2],
 ['ts-overload-runtime-implementation',{'entry.mts':"import {make} from './helper.mjs';\nmake('sha512');",'helper.mts':"import {createHash as h} from 'node:crypto';\nexport function make(a:'sha512'):unknown;\nexport function make(a:'sha256'):unknown;\nexport function make(a:string){return h(a);}"},0,1,2],
 ['ts-cjs-erasure',{'entry.cts':"const {make}=require('./b.cjs');\nmake('sha512');",'b.cts':"import type {Foreign} from './missing';type Digest='sha512';const {createHash}=require('node:crypto');exports.make=createHash;"},0,1,2],
 ['js-star-conflict',{'entry.mjs':src('barrel.mjs'),'barrel.mjs':bar+"export * from './other.mjs';",'other.mjs':"export const createHash=x=>x;"},2,0,3],
 ['ts-empty-runtime-edge',{'entry.mts':src('barrel.mjs')+"import {} from './absent';",'barrel.mts':bar},2,1,2]
];
for(const [id,files,exit,native,fileCount] of fixtures){
 if(selected.size&&!selected.has(id))continue;
 const folder=mkdtempSync(join(tmpdir(),'qs-p9-routing-'));
 let observed={};
 try{
  for(const [file,content] of Object.entries(files)){mkdirSync(dirname(join(folder,file)),{recursive:true});writeFileSync(join(folder,file),content);}
  const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',process.env.QS_PHASE9_INSTALLED==='1'?'tsx':'./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',folder,'--format','json'],{cwd:root,env:{...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root},encoding:'utf8',timeout:90000,maxBuffer:16*1024*1024});
  const d=JSON.parse(p.stdout||'{}'),valid=!!schema(d),bound=(d.inventory||[]).filter(x=>x.algorithm==='SHA-512').flatMap(x=>x.locations.filter(l=>l.dataFlow?.resolvedCallee==='node:crypto.createHash'));
  const issues=[...new Set((d.syntaxAnalysis?.files||[]).flatMap(f=>(f.flow?.project?.issues||[]).map(i=>i.reason)))].sort();
  const privacy=!p.stdout.includes(folder)&&!bound.some(l=>l.dataFlow?.evidence?.some(t=>Object.hasOwn(t,'column')));
  observed={exit:p.status,native:bound.length,schema:valid,fileCount:d.summary?.totalFilesScanned,incomplete:d.summary?.incomplete,issues,privacy,inventoryOnly:bound.every(l=>l.assessment==='inventory-only')};
  const ok=observed.exit===exit&&observed.native===native&&observed.schema&&observed.fileCount===fileCount&&observed.incomplete===(exit===2)&&privacy&&observed.inventoryOnly;
  rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(files),expected:{exit,native,fileCount},observed});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
 finally{rmSync(folder,{recursive:true,force:true});}
}
if(selected.size&&rows.length!==selected.size)throw Error('unknown-case-id');
console.log(JSON.stringify({suite:'phase9-project-cli',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
