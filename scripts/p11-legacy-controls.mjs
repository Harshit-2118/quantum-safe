// Inert command-boundary controls, never import or execute fixture source.
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import {spawnSync} from 'node:child_process';import {createHash} from 'node:crypto';
const [scanner,out]=process.argv.slice(2).map(x=>path.resolve(x));if(!out)throw Error('scanner output');
const h=b=>createHash('sha256').update(b).digest('hex');const sentinel="import {createHash as anchor} from 'node:crypto';const marker=anchor('sha256');\n";
const cjsSentinel="const {createHash:anchor}=require('node:crypto');const marker=anchor('sha256');\n";
const checks=[
 ['esm-erased',{'input.ts':sentinel+"import type {Shape} from './missing.js';type T=Shape;"},0],
 ['esm-runtime-missing',{'input.ts':sentinel+"import './missing.js';"},2],
 ['esm-sibling-complete',{'input.mjs':sentinel+"import {name} from './sibling.mjs';void name;",'sibling.mjs':"export const name='test';"},0],
 ['esm-sibling-absent',{'input.mjs':sentinel+"import {name} from './sibling.mjs';void name;"},2],
 ['cjs-sibling-complete',{'input.cjs':cjsSentinel+"const f=require('./sibling.cjs');f();",'sibling.cjs':"module.exports=function(){return 1;}"},0],
 ['cjs-sibling-absent',{'input.cjs':cjsSentinel+"const f=require('./sibling.cjs');f();"},2],
 ['ordinary-dist-exclusion',{'input.mjs':sentinel,'dist/ignored.mjs':"import {createHash} from 'node:crypto';createHash('sha512');"},0],
];let rows=[];
for(const [id,files,expectedExit]of checks){const temp=fs.mkdtempSync(path.join(os.tmpdir(),'p11-cli-control-')),stage=path.join(temp,'stage');try{fs.mkdirSync(stage);for(const [name,source]of Object.entries(files)){const p=path.join(stage,name);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,source,{flag:'wx'})}
 const env={PATH:process.env.PATH,HOME:temp,TMPDIR:temp,TMP:temp,TEMP:temp,LC_ALL:'C.UTF-8',TZ:'UTC',NO_COLOR:'1',QS_PHASE1_RUNTIME:scanner,QS_PHASE1_SOURCE_ROOT:scanner,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1'};
 const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',stage,'--format','json'],{cwd:scanner,env,encoding:'utf8',maxBuffer:12*1024*1024,timeout:45000});let r;try{r=JSON.parse(p.stdout)}catch{}const inv=r?.inventory??[];const anchor=inv.filter(x=>x.algorithm==='SHA-256').flatMap(x=>x.locations??[]).filter(l=>l.dataFlow?.resolvedCallee?.endsWith('.createHash')).length;const other=inv.filter(x=>x.algorithm==='SHA-512').flatMap(x=>x.locations??[]).length;const expected={exit:expectedExit,anchor:1,distExcluded:id==='ordinary-dist-exclusion'};const observed={exit:p.status,anchor,other,accepted:!!r&&!p.stderr,summaryIncomplete:r?.summary?.incomplete??null,graphReasons:[...new Set((r?.syntaxAnalysis?.files??[]).flatMap(f=>f.flow?.project?.issues??[]).map(x=>typeof x.reason==='string'&&/^[a-z][a-z0-9-]{0,79}$/.test(x.reason)?x.reason:'other-withheld'))].sort()};const ok=p.status===expectedExit&&!!r&&!p.stderr&&anchor===1&&(id!=='ordinary-dist-exclusion'||other===0);rows.push({id,state:ok?'pass':'fail',expected,observed,fixtureDigest:h(JSON.stringify(files))});
 }finally{fs.rmSync(temp,{recursive:true,force:true});}}
fs.writeFileSync(out,JSON.stringify({suite:'phase11-legacy-command-controls',rows})+'\n',{flag:'wx'});console.log(JSON.stringify({passed:rows.filter(r=>r.state==='pass').length,total:rows.length,rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;
