// Only inert generated syntax; never import target files, never expose arbitrary error content.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
const root=resolve(process.argv[2]||'.'), selector=new Set(process.argv.slice(3));
const cwd=mkdtempSync(join(tmpdir(),'phase8-canary-')),target=join(cwd,'opaque-path-QS8-00');
mkdirSync(target);
const req=createRequire(join(root,'package.json')),Ajv=req('ajv'),ajv=new Ajv({allErrors:true});
const sc=n=>ajv.compile(req(join(root,'schemas',n+'.schema.json')));
const path='opaque-filename-QS8-11.js',token='opaque-source-QS8-22',key='opaque-key-placeholder-QS8-33';
const option='opaque-config-QS8-44',id='opaque-user-identifier-QS8-55',err='opaque-exception-QS8-66';
const markers=[target,cwd,path,token,key,option,id,err];
const scrub=s=>markers.every(x=>!s.includes(x));
const good='import {createHmac} from "node:crypto";\nconst '+id.replaceAll('-','_')+'="'+token+'";\ncreateHmac("sha256","'+key+'");\n';
const unknown='import {createHash} from "node:crypto";\ncreateHash("' + option + '");\n';
const parsebad=good+'const '+err.replaceAll('-','_')+'=;\n';
const sha=s=>createHash('sha256').update(s).digest('hex');
const env={...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root,GOPROXY:'off',GOSUMDB:'off',GOTOOLCHAIN:'local',npm_config_offline:'true',NEXT_TELEMETRY_DISABLED:'1',PYTHONDONTWRITEBYTECODE:'1',TZ:'UTC',LANG:'C.UTF-8'};
const loader=['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',process.env.QS_PHASE8_INSTALLED==='1'?'tsx':'./scripts/test-phase1-writer-loader.mjs'];
const rows=[];
function run(script,args,adapter=true){
 const r=spawnSync(process.execPath,[...(adapter?loader:[]),'scripts/'+script,...args],{cwd:root,env,encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024});
 const o=r.stdout||'',e=r.stderr||'';
 if(r.error)throw Error('child-unavailable');
 return {exit:r.status,o,e,safe:scrub(o+e)&&!o.includes(id.replaceAll('-','_'))&&!e.includes(err.replaceAll('-','_')),receipt:{exit:r.status,stdoutSha256:sha(o),stderrSha256:sha(e),stdoutBytes:Buffer.byteLength(o),stderrBytes:Buffer.byteLength(e)},json:()=>JSON.parse(o)};
}
function cli(s,args=[]){writeFileSync(join(target,path),s);return run('cli.ts',[target,'--format','json',...args]);}
function optional(s,args=[]){writeFileSync(join(target,path),s);return run('recovery-inventory.mjs',['--root',target,'--file',path,...args],false);}
function check(name,expected,fn){
 if(selector.size&&!selector.has(name))return;
 try{rows.push({id:name,state:'pass',expected,observed:fn()});}
 catch(e){rows.push({id:name,state:'fail',expected,observed:{error:e.name}});}
}
try{
 check('hmac-key-placeholder','redacted ordinary CLI key placeholder and identifier withheld; inventory remains populated',()=>{
  const r=cli(good,['--redact']),v=r.json();assert.equal(r.exit,0);assert(sc('redacted-1.0')(v));assert(r.safe);assert(v.inventory.length>0);return r.receipt;
 });
 check('hmac-key-transfer','source-only redacted key placeholder and identifier withheld; group exists',()=>{
  const r=optional(good,['--redact']),v=r.json();assert.equal(r.exit,0);assert(sc('recovery-source-v1')(v));assert(r.safe);assert(v.groups.length>0);return r.receipt;
 });
 check('unknown-config-token','optional configuration report does not expose an arbitrary algorithm selector',()=>{
  const r=optional(unknown,['--config-proof','--redact']),v=r.json();assert([0,2].includes(r.exit));assert(sc('configproof-v1')(v));assert(r.safe);assert(v.authenticatedAuthority==='not-established');return {...r.receipt,groupCount:v.groups?.length};
 });
 check('config-token-mutation','changed unrecognized selector is not reflected in restricted configuration payload',()=>{
  const a=optional(unknown,['--config-proof','--redact']),b=optional(unknown.replace(option,option+'-changed'),['--config-proof','--redact']);assert.equal(a.exit,b.exit);assert(a.safe&&b.safe);assert.equal(a.o,b.o);return {same:true,first:a.receipt,second:b.receipt};
 });
 check('config-token-syntax-error','malformed optional config retains nonparsed status without exception marker',()=>{
  const r=optional(parsebad,['--config-proof','--redact']),v=r.json();assert([0,2].includes(r.exit));assert(sc('configproof-v1')(v));assert(r.safe);assert.equal(v.statuses.parsed||0,0);return r.receipt;
 });
 check('config-token-ordinary-transfer','ordinary restricted CLI never exposes arbitrary algorithm selector token',()=>{
  const r=cli(unknown,['--redact']),v=r.json();assert([0,2].includes(r.exit));assert(sc('redacted-1.0')(v));assert(r.safe);return r.receipt;
 });
 check('comparison-count-counterexample','actual valid restricted report with inconsistent changed total is rejected by comparator',()=>{
  const r=cli(good,['--redact']),v=r.json();assert.equal(r.exit,0);assert(sc('redacted-1.0')(v));
  const a=join(cwd,'before-count.json'),b=join(cwd,'after-count.json');writeFileSync(a,r.o);v.summary.totalFindings++;writeFileSync(b,JSON.stringify(v));
  const q=run('compare-reports.ts',[a,b]);assert.equal(q.exit,2);assert(q.safe);return q.receipt;
 });
 check('comparison-incomplete-count','valid before and genuinely incomplete after preserve partial coverage in comparison',()=>{
  const a=cli(good,['--redact']),b=cli(parsebad,['--redact']);const x=a.json(),y=b.json();assert.equal(a.exit,0);assert.equal(b.exit,2);assert(!x.summary.incomplete&&y.summary.incomplete);
  const p=join(cwd,'before-partial.json'),q=join(cwd,'after-partial.json');writeFileSync(p,a.o);writeFileSync(q,b.o);
  const r=run('compare-reports.ts',[p,q]);assert(r.safe);if(r.exit===2){assert.equal(r.o,'');return {...r.receipt,afterIncomplete:true,comparisonRefused:true};}const v=r.json();assert.equal(r.exit,0);assert(v.after.incomplete);assert(v.reasons.includes('partial-after')&&v.reasons.includes('coverage-lost'));return {...r.receipt,afterIncomplete:true,coverageLost:true};
 });
 // Malformed harmless comparison payloads must never produce a successful review;
 // valid first report is always supplied from actual redacted CLI.
 const r=cli(good,['--redact']);const valid=join(cwd,'valid.json');writeFileSync(valid,r.o);
 const mutants=['{}','null','[]','{"inventory":[],"inventory":[]}', '{"schemaVersion":null}', '{"format":"wrong"}', '{"summary":{"totalFindings":-1}}','{"summary":{"totalFindings":1.5}}','{"inventory":[null]}','{"inventory":[{"occurrences":"1"}]}','{"invalid":"' + err +'"}','{"inventory":'];
 for(const [i,s] of mutants.entries())check('malformed-report-'+(i+1),'actual comparator rejects malformed harmless report without echoing exception canaries',()=>{
  const p=join(cwd,'mutant-'+i+'.json');writeFileSync(p,s);
  const q=run('compare-reports.ts',[valid,p]);assert.equal(q.exit,2);assert(q.safe);return q.receipt;
 });
}finally{rmSync(cwd,{recursive:true,force:true});}
if(selector.size)assert.equal(rows.length,selector.size);
for(const r of rows)console.log(JSON.stringify(r));
process.exitCode=rows.some(x=>x.state!=='pass')?1:0;
