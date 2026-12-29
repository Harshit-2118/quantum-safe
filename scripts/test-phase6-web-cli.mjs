// Actual scanner CLI report acceptance through supplied offline TS/Ajv adapter.
// Each inert file is scanned separately; public metadata coordinates only.
import {resolve,join} from 'node:path';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const temp=mkdtempSync(join(tmpdir(),'qs-p6-web-'));
const fixtures=[
 {id:'alias',path:'alias.mjs',source:"import {subtle as s} from 'node:crypto';s.digest('SHA-512', opaquePayload_Canary_683);",callee:"s.digest('SHA-512', opaquePayload_Canary_683)",algorithm:'SHA-512',want:true},
 {id:'shadow',path:'shadow.js',source:"const globalThis={crypto:local};globalThis.crypto.subtle.digest('SHA-512',opaquePayload_Canary_683);",callee:"globalThis.crypto.subtle.digest('SHA-512',opaquePayload_Canary_683)",algorithm:'SHA-512',want:false},
 {id:'browser',path:'browser.mjs',source:"globalThis.crypto.subtle.digest('SHA-384',opaquePayload_Canary_683);",callee:"globalThis.crypto.subtle.digest('SHA-384',opaquePayload_Canary_683)",algorithm:'SHA-384',want:true},
 {id:'wrong',path:'wrong.mjs',source:"import {subtle as s} from 'fictional-provider';s.digest('SHA-512',opaquePayload_Canary_683);",callee:"s.digest('SHA-512',opaquePayload_Canary_683)",algorithm:'SHA-512',want:false}
];
const sha=s=>createHash('sha256').update(s).digest('hex');
const tests=[];
const env={PATH:process.env.PATH,HOME:temp,TMPDIR:temp,LANG:'C.UTF-8',QS_PHASE1_SOURCE_ROOT:root,QS_PHASE1_RUNTIME:root};
const run=(args)=>spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs',...args],{cwd:root,env,encoding:'utf8',maxBuffer:8*1024*1024,timeout:60_000});
try{
 for(const f of fixtures){
  const stage=join(temp,f.id),file=join(stage,f.path),report=join(temp,f.id+'.json');
  mkdirSync(stage,{mode:0o700});
  writeFileSync(file,f.source,{mode:0o600});
  const r=run(['scripts/cli.ts',stage,'--format','json']);
  let expectedCount=null,validator=null,privateOmitted=false;
  if(r.status===0){
    const parsed=JSON.parse(r.stdout);writeFileSync(report,r.stdout,{mode:0o600});
    validator=run(['scripts/validate-report.ts','inventory',report]).status;
    const column=f.source.indexOf(f.callee)+1;
    expectedCount=parsed.inventory.flatMap(g=>g.algorithm===f.algorithm?g.locations:[]).filter(l=>l.line===1&&l.column===column).length;
    privateOmitted=!r.stdout.includes('opaquePayload_Canary_683')&&!r.stdout.includes(temp)&&!r.stdout.includes(f.path);
  }
  tests.push({id:f.id,pass:r.status===0&&validator===0&&privateOmitted&&expectedCount===Number(f.want),exit:r.status,validator,expectedCount,privateOmitted,sourceSha256:sha(f.source),reportSha256:r.stdout?sha(r.stdout):null});
 }
}finally{rmSync(temp,{recursive:true,force:true})}
console.log(JSON.stringify({tier:'node-type-stripping-adapter',tests,pass:tests.filter(t=>t.pass).length,total:tests.length}));
process.exitCode=tests.some(t=>!t.pass)?1:0;
