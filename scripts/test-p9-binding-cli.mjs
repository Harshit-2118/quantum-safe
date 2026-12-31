/* Public ordinary and native boundary assertions; source strings are never executed. */
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const root=resolve(process.env.QS_PHASE1_SOURCE_ROOT||'.');
const Ajv=createRequire(root+'/package.json')('ajv');
const validate=new Ajv().compile(JSON.parse(readFileSync(root+'/schemas/inventory-1.13.schema.json')));
const fixture=[];
for(const lang of ['js','ts']){
 const h="import {createHash as hash,createHmac as mac} from 'node:crypto';\n";
 const sentinel="\nhash('sha256');";
 fixture.push(
  {id:'ordinary-frozen-table-'+lang,lang,source:h+"const options=Object.freeze({digest:'sha512'});const api=Object.freeze({seal:mac});api.seal(options.digest,key);"+sentinel,mac:1},
  {id:'ordinary-mutable-snapshot-'+lang,lang,source:h+"let selected=mac;const before=selected;selected=hash;before('sha512',key);"+sentinel,mac:1},
  {id:'ordinary-service-wrapper-'+lang,lang,source:h+"const service={seal:(digest,k)=>mac(digest,k)};service.seal('sha512',key);"+sentinel,mac:1},
  {id:'ordinary-record-helper-'+lang,lang,source:h+"function run(options){return mac(options.digest,key)} run({digest:'sha512'});"+sentinel,mac:1},
  {id:'ordinary-record-destructure-'+lang,lang,source:h+"function run({seal,digest}){return seal(digest,key)} run({seal:mac,digest:'sha512'});"+sentinel,mac:1},
  {id:'ordinary-record-escaped-'+lang,lang,source:h+"function run(options){foreign(options);return mac(options.digest,key)} run({digest:'sha512'});"+sentinel,mac:0},
  {id:'ordinary-record-getter-'+lang,lang,source:h+"function run(options){return mac(options.digest,key)} run({get digest(){return 'sha512'}});"+sentinel,mac:0},
  {id:'ordinary-selector-mutated-'+lang,lang,source:h+"const options={digest:'sha512'};options.digest=unknown;mac(options.digest,key);"+sentinel,mac:0},
  {id:'ordinary-wrapper-receiver-mutated-'+lang,lang,source:h+"const api={seal:mac,change:function(a=(this.seal=foreign)){}};api.change();api.seal('sha512',key);"+sentinel,mac:0},
  {id:'ordinary-freeze-shadow-'+lang,lang,source:h+"const Object={freeze:x=>opaque};const api=Object.freeze({seal:mac});api.seal('sha512',key);"+sentinel,mac:0},
 );
}
const only=process.argv[2]?new Set(process.argv[2].split(',')):null;
const rows=[];
for(const c of fixture){
 if(only&&!only.has(c.id))continue;
 const dir=mkdtempSync(join(tmpdir(),'phase9-bind-cli-'));
 try {
  writeFileSync(join(dir,'entry.'+c.lang),c.source);
  const r=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',dir,'--format','json'],{cwd:root,env:{...process.env,QS_PHASE1_SOURCE_ROOT:root,QS_PHASE1_RUNTIME:root},encoding:'utf8',timeout:90000,maxBuffer:8*1024*1024});
  const report=JSON.parse(r.stdout||'{}');
  const valid=validate(report);
  const matches=(f,callee)=>(report.inventory||[]).filter(x=>x.algorithm===f).flatMap(x=>x.locations.filter(l=>l.dataFlow?.resolvedCallee===callee));
  const mac=matches('HMAC-SHA512','node:crypto.createHmac'),hash=matches('SHA-256','node:crypto.createHash');
  const otherMac=(report.inventory||[]).filter(x=>x.algorithm!=='HMAC-SHA512').flatMap(x=>x.locations.filter(l=>l.dataFlow?.resolvedCallee==='node:crypto.createHmac'));
  const ok=valid&&r.status===0&&!r.stderr&&mac.length===c.mac&&hash.length===1&&!otherMac.length;
  rows.push({id:c.id,state:ok?'pass':'fail',exit:r.status,valid,mac:mac.length,expectedMac:c.mac,digestSentinel:hash.length,otherMac:otherMac.length,stderrSha256:createHash('sha256').update(r.stderr||'').digest('hex'),fixtureSha256:createHash('sha256').update(c.source).digest('hex')});
 }catch(e){rows.push({id:c.id,state:'fail',error:e.name});}
 finally{rmSync(dir,{recursive:true,force:true});}
}
if(only&&only.size!==rows.length)throw Error('unknown case');
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.every(r=>r.state==='pass')?0:1;
