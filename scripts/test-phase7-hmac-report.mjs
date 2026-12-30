// Installed qualification must use the actual tsx launcher and commands.
const installed = process.env.QS_PHASE7_INSTALLED === '1';
const launcher = installed ? ['--import','tsx'] : ['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs'];
// Test-only CLI schema and private native coordinate compatibility. All input inert.
import {mkdtempSync,writeFileSync,mkdirSync,rmSync,readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';import {tmpdir} from 'node:os';import {spawnSync} from 'node:child_process';import {createRequire} from 'node:module';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),chosen=process.argv[3]?new Set(process.argv[3].split(',')):null;
const rq=createRequire(root+'/package.json'),Ajv=rq('ajv'),ajv=new Ajv(),compile=name=>ajv.compile(JSON.parse(readFileSync(join(root,'schemas',name+'.schema.json'))));
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const dir=mkdtempSync(join(tmpdir(),'phase7-hmac-')),rows=[],processes=[];
const sha=x=>createHash('sha256').update(x).digest('hex');
function test(id,expected,fn){if(chosen&&!chosen.has(id))return;try{const v=fn();rows.push({id,expected,observed:v,pass:!!v.ok});}catch(e){rows.push({id,expected,observed:{ok:false,reason:'test-error'},pass:false})}}
function scan(source,flags,schema){
 const f=join(dir,'case-'+processes.length);mkdirSync(f);writeFileSync(join(f,'inert.js'),source);
 const args=[...launcher,'scripts/cli.ts',f,'--format','json',...flags];
 const p=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',maxBuffer:8*1024*1024,timeout:90000,env:{...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root}});
 const info={exit:p.status,stdoutBytes:Buffer.byteLength(p.stdout||''),stderrSha256:sha(p.stderr||'')};processes.push(info);
 if(p.status!==0||p.stderr||!p.stdout)return {info,valid:false,x:null};
 const x=JSON.parse(p.stdout);return {info,valid:compile(schema)(x),x};
}
const mk=(alg,extra='')=>"import {createHmac as mac} from 'node:crypto';\nmac('"+alg+"', key)"+extra+"; // PRIVATE_INERT_QS7\n";
try{
 for (const [id,alg,extra] of [['hmac-256','sha256',''],['hmac-512','sha512',''],['hmac-chain','sha256','.update(data).digest()']])test(id,'actual ordinary JSON accepts canonical bound MAC and no independent digest double count',()=>{
  const {info,valid,x}=scan(mk(alg,extra),[],'inventory-1.13'),family=alg==='sha256'?'HMAC-SHA256':'HMAC-SHA512';
  const macar=x?.inventory.filter(v=>v.algorithm===family).flatMap(v=>v.locations),canonical=macar?.filter(v=>v.dataFlow?.resolvedCallee==='node:crypto.createHmac')??[];
  const noColumn=canonical.every(v=>v.dataFlow.evidence.every(e=>!Object.hasOwn(e,'column')));
  return {...info,valid,bound:canonical.length,ok:valid&&canonical.length===1&&noColumn&&!(x.inventory.some(v=>v.algorithm===alg.toUpperCase().replace('SHA','SHA-')&&v.locations.some(l=>l.dataFlow)))};
 });
 test('hmac-native-private-selector','native exact selector remains available while public serialized evidence has no extra column',()=>{
  const source=mk('sha256'),path='inert.js',r=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}]).files[0],f=r.findings.find(v=>v.rule.name==='HMAC-SHA256'&&v.dataFlow?.resolvedCallee==='node:crypto.createHmac');
  const sel=f?.dataFlow.evidence.find(x=>x.kind==='hmac-digest-selector'),expected=source.split('\n')[1].indexOf("'sha256'")+1;
  return {ok:sel?.column===expected&&sel?.line===2&&!Object.hasOwn(JSON.parse(JSON.stringify(sel)),'column')&&r.boundSourceSites?.some(a=>a.line===2&&a.column===1),nativeColumn:sel?.column===expected,serializedColumn:Object.hasOwn(JSON.parse(JSON.stringify(sel??{})),'column')};
 });
 test('hmac-restricted','actual restricted report retains canonical MAC count without path or private selector column',()=>{
  const {info,valid,x}=scan(mk('sha256'),['--redact'],'redacted-1.0');return {...info,valid,ok:valid&&x.inventory.some(v=>v.algorithm==='HMAC-SHA256'&&v.occurrences===1)&&!JSON.stringify(x).includes('PRIVATE_INERT_QS7')&&!JSON.stringify(x).includes('inert.js')};
 });
 test('hmac-scale','actual opt-in scale full report accepts canonical source-bound MAC at within-cap project',()=>{
  const {info,valid,x}=scan(mk('sha512'),['--scale-project'],'inventory-1.13');return {...info,valid,ok:valid&&x.inventory.some(v=>v.algorithm==='HMAC-SHA512'&&v.locations.some(l=>l.dataFlow?.resolvedCallee==='node:crypto.createHmac'))};
 });
 test('hmac-foreign','closest foreign provider twin cannot assert Node canonical MAC',()=>{
  const {info,valid,x}=scan(mk('sha256').replace('node:crypto','foreign'),[],'inventory-1.13');return {...info,valid,ok:valid&&x.inventory.every(v=>v.locations.every(l=>l.dataFlow?.resolvedCallee!=='node:crypto.createHmac'))};
 });
 test('hmac-unresolved','dynamic digest selection cannot assert canonical HMAC family',()=>{
  const {info,valid,x}=scan(mk('sha256').replace("'sha256'","unknown"),[],'inventory-1.13');return {...info,valid,ok:valid&&x.inventory.every(v=>v.algorithm!=='HMAC-SHA256')};
 });
}finally{rmSync(dir,{recursive:true,force:true})}
console.log(JSON.stringify({rows,processes,pass:rows.filter(r=>r.pass).length,fail:rows.filter(r=>!r.pass).length}));process.exitCode=rows.some(r=>!r.pass)?1:0;
