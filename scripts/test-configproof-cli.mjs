// Native ordinary source-inventory CLI; all target inputs below are inert text.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,symlinkSync,cpSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import Ajv from 'ajv';
import {collectConfigurationProof,restrictConfigurationProof,configurationFileId,configurationFactId,CONFIGPROOF_VOCAB} from '../src/lib/configproof-report.mjs';

const tree=fileURLToPath(new URL('../',import.meta.url));
const cli=fileURLToPath(new URL('./recovery-inventory.mjs',import.meta.url));
const base=process.argv[2]?resolve(process.argv[2],'scripts','recovery-inventory.mjs'):null;
const schema=JSON.parse(readFileSync(new URL('../schemas/configproof-v1.schema.json',import.meta.url),'utf8'));
const mSchema=JSON.parse(readFileSync(new URL('../schemas/configproof-manifest-v1.schema.json',import.meta.url),'utf8'));
const ajv=new Ajv({allErrors:true});const checkSchema=ajv.compile(schema),checkManifest=ajv.compile(mSchema);
const tmp=mkdtempSync(join(tmpdir(),'configproof cli % # Ã¼ ')),root=join(tmp,'input with spaces Ã¼');mkdirSync(root);
const cwd=join(tmp,'other cwd #');mkdirSync(cwd);
const canary='CONFIGPROOF_PRIVATE_CANARY_81017';
const filename='private file '+canary+'.ts';
const code='\ufeff// ðŸ¦„ '+canary+'\r\nimport {createHash as make} from "node:crypto";\r\n\tmake("'+canary+'");\r\nthrow Error("'+canary+'");';
const changed=code.replaceAll(canary,'ANOTHER_CONFIG_PRIVATE_VALUE_81017');
const secondary='import * as c from "node:crypto"; c.createHash("sha256");';
const fixtures={
 [filename]:code, 'secondary.js':secondary, 'secondary-copy.js':secondary,
 'none.js':'const crypto={createHash(x){return x}}; crypto.createHash("'+canary+'");',
 'bad.js':'const broken = "'+canary+'"; const x = ;',
 'ambient.d.ts':'declare function createHash(x:string):void;',
 'empty.py':'raise RuntimeError("'+canary+'")',
 'foreign.js':'import {createHash as make} from "not-crypto"; make("'+canary+'");'
};
for(const [name,source] of Object.entries(fixtures))writeFileSync(join(root,name),source);
const sha=s=>createHash('sha256').update(s).digest('hex');
const shaText=r=>sha(r.stdout||'');
const manifestPath=join(tmp,'manifest '+canary+'.json');
const reportPath=join(tmp,'output '+canary+'.json');
const mkArgs=(...names)=>['--root',root,...names.flatMap(n=>['--file',n])];
const flags=(...names)=>[...mkArgs(...names),'--config-proof'];
const records=[];
const elapsedSamples=[];
function run(args,entry=cli,dir=cwd,timeout=30000){
 const started=performance.now(),r=spawnSync(process.execPath,[entry,...args],{cwd:dir,encoding:'utf8',timeout,killSignal:'SIGKILL',maxBuffer:16*1024*1024,windowsHide:true});
 r.elapsedMs=performance.now()-started;
 if(r.error)throw Error(r.error.code==='ETIMEDOUT'?'timeout':'spawn-failed');
 if((r.stdout??'').includes(canary)||(r.stderr??'').includes(canary)){
  // Historical reports may legitimately include relative paths; this guard
  // applies only to new configuration mode and its rejected comparison paths.
  if(args.includes('--config-proof')||args.includes('--config-manifest')||args.includes('--compare'))throw Error('privacy-canary');
 }
 return r;
}
const valid=(p,exit)=>{
 if(exit===undefined)assert.ok([0,2].includes(p.status));else assert.equal(p.status,exit);
 assert.equal(p.stderr,'');const r=JSON.parse(p.stdout);assert.ok(checkSchema(r));return r;
};
const reject=p=>{assert.equal(p.status,2);assert.equal(p.stdout,'');assert.equal(p.stderr,'Source inventory: input, parser, or report contract rejected.\n');};
const enrollment=(n,body=fixtures[n])=>({path:n,sha256:sha(body),claim:'source-copy'});
const manifestWrite=x=>writeFileSync(manifestPath,JSON.stringify(x));
const sample=(r,digest=sha(code))=>r.files.find(x=>x.sourceSha256===digest);
const publicFact=f=>f.facts.find(x=>x.basis==='public-module-request'&&x.category==='algorithm-selector');
// Copy only scanner-owned modules and the bundled local parser/validator kit,
// never scanned source or target dependencies, to exercise real path handling.
function cloneScanner(destination,withParser){
 mkdirSync(join(destination,'scripts'),{recursive:true});
 mkdirSync(join(destination,'src','lib'),{recursive:true});
 mkdirSync(join(destination,'schemas'));mkdirSync(join(destination,'node_modules'));
 cpSync(cli,join(destination,'scripts','recovery-inventory.mjs'));
 for(const name of ['javascript-syntax.mjs','private-atomic-writer.mjs','recovery-inventory.mjs','configproof-report.mjs','configproof-analyzer.mjs','configproof-policy.mjs','recovery-javascript.mjs'])cpSync(join(tree,'src','lib',name),join(destination,'src','lib',name));
 for(const name of ['recovery-source-v1.schema.json','configproof-v1.schema.json','configproof-manifest-v1.schema.json'])cpSync(join(tree,'schemas',name),join(destination,'schemas',name));
 for(const name of ['ajv','fast-deep-equal','fast-json-stable-stringify','json-schema-traverse','punycode','uri-js',...withParser?['typescript']:[]])cpSync(join(tree,'node_modules',name),join(destination,'node_modules',name),{recursive:true});
 return join(destination,'scripts','recovery-inventory.mjs');
}
const summary=(r)=>({files:r.files.length,facts:r.files.reduce((n,f)=>n+f.facts.length,0),scope:r.scope,status:r.files.map(f=>f.status)});
async function test(id,expected,fn){
 try{const observed=await fn();records.push({id,state:'pass',expected,observed:observed??expected});}
 catch(e){records.push({id,state:'fail',expected,observed:e?.code==='ERR_ASSERTION'?'assertion-failed':e?.message==='timeout'?'timeout':'test-failed'});}
}
try{
 let local,restricted,defaultOut,defaultBase;
 await test('CPC-01','ordinary CLI parses native positive and never executes inert throw',()=>{
  const p=run(flags(filename));local=valid(p);const f=sample(local);assert.ok(publicFact(f));assert.ok(f.facts.length>0);assert.equal(local.authenticatedAuthority,'not-established');assert.equal(local.runtime,'not-established');return {...summary(local),exit:p.status,sha256:shaText(p)};
 });
 await test('CPC-02','explicit new local scope, stable file/fact IDs and no arbitrary keys',()=>{
  const f=sample(local);assert.equal(local.scope,'local-configuration-proof');assert.equal(local.version,1);
  assert.equal(f.id,configurationFileId(filename,sha(code)));for(const x of f.facts)assert.equal(x.id,configurationFactId(f.id,x));
  assert.deepEqual(Object.keys(f).sort(),['facts','id','language','reasons','sourceSha256','status'].sort());return {files:1,facts:f.facts.length};
 });
 await test('CPC-03','no default report change; pristine CLI exact same bytes',()=>{
  if(!base)throw Error('baseline-not-provided');
  defaultOut=run(mkArgs('secondary.js'));defaultBase=run(mkArgs('secondary.js'),base);
  assert.equal(defaultOut.status,defaultBase.status);assert.equal(defaultOut.stdout,defaultBase.stdout);assert.equal(defaultOut.stderr,defaultBase.stderr);assert.equal(JSON.parse(defaultOut.stdout).scope,'local-source-only');
  return {exit:defaultOut.status,sha256:shaText(defaultOut)};
 });
 await test('CPC-04','prior v3 authority opt-in exact bytes unchanged',()=>{
  const a=run([...mkArgs('secondary.js'),'--authority']),b=run([...mkArgs('secondary.js'),'--authority'],base);
  assert.equal(a.status,b.status);assert.equal(a.stdout,b.stdout);assert.equal(a.stderr,b.stderr);assert.equal(JSON.parse(a.stdout).version,3);return {exit:a.status,sha256:shaText(a)};
 });
 await test('CPC-05','ordinary restricted report unchanged',()=>{
  const a=run([...mkArgs('secondary.js'),'--redact']),b=run([...mkArgs('secondary.js'),'--redact'],base);
  assert.equal(a.status,b.status);assert.equal(a.stdout,b.stdout);assert.equal(a.stderr,b.stderr);return {exit:a.status,sha256:shaText(a)};
 });
 await test('CPC-06','config proof local schema valid; source path/value/payload omitted',()=>{
  const p=run(flags(filename));const r=valid(p);
  for(const x of [filename,root,canary,'createHash as make','throw Error','"path"','"source"','"value"','"keyMaterial"','"payload"'])assert.ok(!p.stdout.includes(x));
  assert.equal(r.files[0].sourceSha256,sha(code));return {checkedCanaries:10};
 });
 await test('CPC-07','restricted aggregate preserves facts and drops IDs/digests/coordinates',()=>{
  const p=run([...flags(filename),'--redact']);restricted=valid(p);
  assert.equal(restricted.scope,'restricted-configuration-proof');assert.equal(restricted.files,local.files.length);
  assert.equal(restricted.groups.reduce((n,x)=>n+x.count,0),local.files.reduce((n,x)=>n+x.facts.length,0));
  for(const x of ['cfgfile-','cfg1-','sourceSha256','anchorStart','configStart','configEnd','enrollment',filename,root,canary])assert.ok(!p.stdout.includes(x));return {groups:restricted.groups.length,checkedCanaries:10};
 });
 await test('CPC-08','valid source-copy manifest only asserts digest enrollment',()=>{
  manifestWrite({version:1,files:[enrollment(filename)]});const p=run([...flags(filename),'--config-manifest',manifestPath]),r=valid(p);
  assert.equal(r.enrollment,'asserted-content-match');assert.deepEqual(r.files,local.files);assert.equal(r.authenticatedAuthority,'not-established');return {files:1,hash:shaText(p)};
 });
 await test('CPC-09','stale source-copy digest rejected without stdout or leaked path',()=>{
  manifestWrite({version:1,files:[enrollment(filename,changed)]});reject(run([...flags(filename),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-10','forged metadata field rejected',()=>{
  manifestWrite({version:1,files:[{...enrollment(filename),provider:'node:crypto'}]});reject(run([...flags(filename),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-11','forged runtime claim rejected',()=>{
  manifestWrite({version:1,files:[{...enrollment(filename),claim:'authenticated-runtime'}]});reject(run([...flags(filename),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-12','duplicate source-copy rows rejected',()=>{
  manifestWrite({version:1,files:[enrollment(filename),enrollment(filename)]});reject(run([...flags(filename,'secondary.js'),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-13','forged duplicate JSON fields fail canonical manifest transport',()=>{
  writeFileSync(manifestPath,'{"version":1,"version":1,"files":'+JSON.stringify([enrollment(filename)])+'}');reject(run([...flags(filename),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-14','wrong root / wrong relative path with identical hash not enrolled',()=>{
  manifestWrite({version:1,files:[enrollment('secondary.js')]});reject(run([...flags('secondary-copy.js'),'--config-manifest',manifestPath]));return {exit:2};
 });
 await test('CPC-15','same source bytes at distinct admitted paths have distinct file and fact IDs',()=>{
  const r=valid(run(flags('secondary.js','secondary-copy.js')));assert.equal(r.files.length,2);
  assert.equal(r.files[0].sourceSha256,r.files[1].sourceSha256);assert.notEqual(r.files[0].id,r.files[1].id);
  assert.ok(r.files.every(f=>publicFact(f)));assert.notEqual(publicFact(r.files[0]).id,publicFact(r.files[1]).id);return {files:2};
 });
 await test('CPC-16','input reorder exact deterministic bytes across two source identities',()=>{
  const a=run(flags('secondary.js','secondary-copy.js')),b=run(flags('secondary-copy.js','secondary.js'));valid(a);valid(b);assert.equal(a.stdout,b.stdout);return {sha256:shaText(a)};
 });
 await test('CPC-17','private value mutation never appears; structural geometry/IDs separated',()=>{
  writeFileSync(join(root,filename),changed);try{
   const r=valid(run(flags(filename)));const f=sample(r,sha(changed));assert.ok(f);assert.notEqual(f.sourceSha256,sample(local).sourceSha256);
   assert.ok(!JSON.stringify(r).includes('ANOTHER_CONFIG_PRIVATE_VALUE_81017'));assert.ok(!JSON.stringify(r).includes(canary));
   const summarize=f=>f.facts.map(x=>[x.operation,x.operationKind,x.category,x.basis,x.relation,x.completeness]).sort();
   assert.deepEqual(summarize(f),summarize(sample(local)));assert.notEqual(f.id,sample(local).id);return {facts:f.facts.length};
  }finally{writeFileSync(join(root,filename),code);}
 });
 await test('CPC-18','A/B/A fresh CLI restores exact original receipt',()=>{
  const a=run(flags(filename));writeFileSync(join(root,filename),changed);let b;try{b=run(flags(filename));}finally{writeFileSync(join(root,filename),code);}
  const a2=run(flags(filename));valid(a);valid(b);valid(a2);assert.equal(a.stdout,a2.stdout);assert.notEqual(a.stdout,b.stdout);return {a:shaText(a),b:shaText(b)};
 });
 await test('CPC-19','syntactic parse error is partial/rejected, exact exit2, no leaked error text',()=>{
  const r=valid(run(flags('bad.js')),2);assert.equal(r.files[0].facts.length,0);assert.notEqual(r.files[0].status,'parsed');return {status:r.files[0].status};
 });
 await test('CPC-20','unsupported non-JS input gives explicit unavailable coverage not executed',()=>{
  const r=valid(run(flags('empty.py')),2);assert.equal(r.files[0].status,'unsupported');assert.equal(r.files[0].facts.length,0);return {status:r.files[0].status};
 });
 await test('CPC-21','declaration-only TS has parsed no runtime/operation evidence',()=>{
  const r=valid(run(flags('ambient.d.ts')),0);assert.equal(r.files[0].facts.length,0);assert.ok(r.files[0].reasons.includes('declaration-only'));return {status:r.files[0].status};
 });
 await test('CPC-22','benign lookalike lacks lexical provider-derived facts',()=>{
  const r=valid(run(flags('none.js')));assert.ok(r.files[0].facts.every(x=>x.basis!=='public-module-request'));return {facts:r.files[0].facts.length};
 });
 await test('CPC-23','foreign module substitution cannot establish public provider proof',()=>{
  const r=valid(run(flags('foreign.js')));assert.ok(r.files[0].facts.every(x=>x.basis!=='public-module-request'));return {facts:r.files[0].facts.length};
 });
 await test('CPC-24','half-open CP operation span including BOM/non-BMP/CRLF and tab; exact selector',()=>{
  const f=publicFact(sample(local)),cp=Array.from(code);assert.equal(cp.slice(f.start,f.end).join(''),'make("'+canary+'")');assert.equal(cp.slice(f.anchorStart,f.anchorEnd).join(''),'make');assert.equal(cp.slice(f.configStart,f.configEnd).join(''),'"'+canary+'"');return {call:[f.start,f.end],selector:[f.anchorStart,f.anchorEnd],config:[f.configStart,f.configEnd]};
 });
 await test('CPC-25','project mode partial coverage and stable unaffected site identity',()=>{
  const r=valid(run([...flags(filename,'secondary.js'),'--mode','project']),2);
  assert.ok(r.files.every(f=>f.status==='partial'));assert.deepEqual(sample(r).facts,sample(local).facts);return summary(r);
 });
 await test('CPC-26','new output file only and no private values in local file',()=>{
  const p=run([...flags(filename),'--output',reportPath]);assert.ok([0,2].includes(p.status));assert.equal(p.stdout,'');assert.equal(p.stderr,'');
  const saved=readFileSync(reportPath,'utf8');assert.deepEqual(JSON.parse(saved),local);assert.ok(!saved.includes(canary));const a=sha(saved);
  reject(run([...flags(filename),'--output',reportPath]));assert.equal(sha(readFileSync(reportPath)),a);return {sha256:a,overwriteExit:2};
 });
 const conflict=[
 ['CPC-27','--authority'],['CPC-28','--precision'],['CPC-29','--graph'],
 ['CPC-30','--python',process.execPath],['CPC-31','--authority-manifest',manifestPath],
 ['CPC-32','--config-proof'],['CPC-33','--mode','isolated','--mode','project']
 ];
 for(const [id,...extra] of conflict)await test(id,'conflicting or duplicate option rejected',()=>{reject(run([...flags(filename),...extra]));return {exit:2};});
 await test('CPC-34','orphan --config-manifest rejected',()=>{reject(run([...mkArgs(filename),'--config-manifest',manifestPath]));return {exit:2};});
 await test('CPC-35','config proof cannot enter legacy compare mode',()=>{reject(run(['--compare',manifestPath,'--compare',manifestPath,'--config-proof']));return {exit:2};});
 await test('CPC-36','redacted config report cannot enter legacy comparison even without flag',()=>{
  const p=join(tmp,'restricted.json');writeFileSync(p,JSON.stringify(restricted)+'\n');reject(run(['--compare',p,'--compare',p]));return {exit:2};
 });
 await test('CPC-37','duplicate path rejected',()=>{reject(run(flags('secondary.js','secondary.js')));return {exit:2};});
 await test('CPC-46','case-folded duplicate source entries rejected in product wrapper',async()=>{await assert.rejects(collectConfigurationProof([{path:'secondary.js',source:secondary},{path:'SECONDARY.js',source:secondary}]));return {rejects:1};});
 await test('CPC-38','traversal and unreadable root fail closed',()=>{
  reject(run(flags('../missing.js')));reject(run(['--root',join(tmp,'wrong '+canary),'--file','secondary.js','--config-proof']));return {rejects:2};
 });
 await test('CPC-39','symlink source rejected without leaking path',()=>{
  const link=join(root,'link.js');try{symlinkSync(join(root,'secondary.js'),link,'file');}catch{throw Error('symlink unavailable');}
  reject(run(flags('link.js')));return {exit:2};
 });
 await test('CPC-40','over-limit source rejected before parsing',()=>{
  writeFileSync(join(root,'oversize.js'),' '.repeat(1024*1024+1));reject(run(flags('oversize.js')));return {exit:2};
 });
 await test('CPC-41','invalid UTF-8 source rejected with no partial payload',()=>{
  writeFileSync(join(root,'invalid.js'),Buffer.from([0xff,0xfe,0x00]));reject(run(flags('invalid.js')));return {exit:2};
 });
 await test('CPC-42','path spaces Unicode percent hash and file URL roundtrip same native output',()=>{
  const relocated=cloneScanner(join(tmp,'scanner % # Ã¼'),true);
  // Direct file URL resolves only scanner-owned entry point and is tested from another cwd.
  const url=pathToFileURL(relocated);assert.equal(fileURLToPath(url),relocated);
  assert.ok(url.href.includes('%23')&&url.href.includes('%25')&&url.href.includes('%20'));
  const a=run(flags('secondary.js'),fileURLToPath(url),cwd),b=run(flags('secondary.js'),cli,tmp);valid(a);valid(b);assert.equal(a.stdout,b.stdout);return {sha256:shaText(a)};
 });
 await test('CPC-43','same in-memory report can be restricted; forged clones cannot',async()=>{
  const report=await collectConfigurationProof([{path:'secondary.js',source:secondary}]);
  assert.ok(Object.isFrozen(report));assert.ok(Object.isFrozen(report.files[0].facts));assert.ok(checkSchema(restrictConfigurationProof(report)));
  assert.throws(()=>restrictConfigurationProof(structuredClone(report)));return {rejects:1};
 });
 await test('CPC-44','cold ordinary CLI timings actual fresh processes, warm batch same input set',()=>{
  for(let i=0;i<3;i++){const p=run(flags('secondary.js'));valid(p);elapsedSamples.push(Math.round(p.elapsedMs*1000)/1000);}
  const b=run(flags('secondary.js','secondary-copy.js'));valid(b);
  return {coldMs:elapsedSamples,batchMs:Math.round(b.elapsedMs*1000)/1000,peakRssBytes:null};
 });
 await test('CPC-45','missing parser kit is explicit unavailable rather than a successful parse',()=>{
  const missing=join(tmp,'without parser');const missingCLI=cloneScanner(missing,false);
  assert.equal(existsSync(join(missing,'node_modules','typescript')),false);
  const p=run(flags('secondary.js'),missingCLI);const r=valid(p,2);
  assert.equal(r.files[0].status,'unavailable');assert.equal(r.files[0].facts.length,0);return {exit:2,status:r.files[0].status};
 });
 await test('CPC-47','manifest with incomplete or extra enrollment fails closed',()=>{
  manifestWrite({version:1,files:[enrollment('secondary.js')]});reject(run([...flags('secondary.js','secondary-copy.js'),'--config-manifest',manifestPath]));
  manifestWrite({version:1,files:[enrollment('secondary.js'),enrollment('secondary-copy.js')]});reject(run([...flags('secondary.js'),'--config-manifest',manifestPath]));return {rejects:2};
 });
 await test('CPC-48','input byte identity, foreign language, and root admission caps rejected before parser',async()=>{
  const e={path:'secondary.js',source:secondary};await assert.rejects(collectConfigurationProof([{...e,language:'python'}]));
  await assert.rejects(collectConfigurationProof([{...e,source:'\ud800'}]));
  await assert.rejects(collectConfigurationProof(Array.from({length:129},(_,i)=>({...e,path:'f'+i+'.js'}))));
  await assert.rejects(collectConfigurationProof([{...e,path:'/absolute.js'}]));return {rejects:4};
 });
 await test('CPC-51','unexpected caller authority and source digest metadata rejected at admission',async()=>{
  const x={path:'secondary.js',source:secondary};
  await assert.rejects(collectConfigurationProof([{...x,authenticatedAuthority:'forged'}]));
  await assert.rejects(collectConfigurationProof([{...x,sourceSha256:'a'.repeat(64)}]));return {rejects:2};
 });
 await test('CPC-52','caller cannot silently mix distinct project roots in sidecar',async()=>{
  await assert.rejects(collectConfigurationProof([{path:'secondary.js',source:secondary,group:'different-root'}],{mode:'project'}));return {rejects:1};
 });
 // Isolated scanner-worker contract fault injection. This is not detector
 // evidence; it exercises the same ordinary CLI's report boundary before Ajv.
 const faultDir=join(tmp,'scanner worker fault injector');const faultCLI=cloneScanner(faultDir,false);
 const fakeFile=join(faultDir,'src','lib','configproof-analyzer.mjs');
 const fakeFact={start:0,end:10,anchorStart:0,anchorEnd:1,configStart:2,configEnd:3,operation:'digest',operationKind:'digest-configuration',relation:'argument',category:'algorithm-selector',basis:'public-module-request',completeness:'explicit'};
 const malformedWorkers=[
  ['negative-span',x=>x.facts[0].start=-1],
  ['reversed-span',x=>x.facts[0].end=x.facts[0].start],
  ['outside-selector',x=>x.facts[0].anchorEnd=11],
  ['outside-config',x=>x.facts[0].configEnd=11],
  ['out-of-source-forward',x=>{x.facts[0].relation='forwarded';x.facts[0].configEnd=9999;}],
  ['duplicate-fact',x=>x.facts.push({...x.facts[0]})],
  ['forged-source-hash',x=>x.facts[0].sourceSha256='a'.repeat(64)],
  ['forged-id',x=>x.facts[0].id='cfg1-'+'a'.repeat(40)],
  ['unavailable-with-fact',x=>x.status='unavailable'],
  ['extra-secret',x=>x.facts[0].value=canary],
  ['fact-cap',x=>x.facts=Array(4097).fill(x.facts[0])],
  ['unknown-reason',x=>x.reasons.push(canary)],
  ['contradictory-coverage',x=>x.reasons.push('parser-or-analysis-limit')],
  ['forged-policy-provider',x=>Object.assign(x.facts[0],{operation:'configuration',operationKind:'policy-declaration',relation:'declaration',basis:'public-module-request'})],
  ['promoted-helper-proof',x=>Object.assign(x.facts[0],{operation:'configuration',operationKind:'policy-helper-request',relation:'argument',basis:'local-source-validation',completeness:'explicit'})]
 ];
 for(const [id,mutate] of malformedWorkers)await test('CPW-'+id,'actual CLI rejects malformed worker result (fault injection)',()=>{
  const r={status:'parsed',reasons:[],facts:[{...fakeFact}]};mutate(r);
  writeFileSync(fakeFile,'export function scanConfigurationProof(){return '+JSON.stringify(r)+';}');
  reject(run(flags('secondary.js'),faultCLI));return {exit:2};
 });
 await test('CPC-49','missing local validator fails closed without stack or path leakage',()=>{
  const noValidator=join(tmp,'scanner without validator');const entry=cloneScanner(noValidator,false);
  rmSync(join(noValidator,'node_modules','ajv'),{recursive:true,force:true});
  const p=run(flags('secondary.js'),entry);reject(p);assert.ok(!p.stderr.includes(noValidator));return {exit:2};
 });
 await test('CPC-50','actual verification deadline kills a stalled scanner worker',()=>{
  // Fault injection, not a production timing claim. The child is a scanner
  // clone and the scanned program remains inert.
  writeFileSync(fakeFile,'export function scanConfigurationProof(){while(true){}}');
  const started=performance.now(),p=spawnSync(process.execPath,[faultCLI,...flags('secondary.js')],{cwd,encoding:'utf8',timeout:1000,killSignal:'SIGKILL',maxBuffer:1024*1024,windowsHide:true});
  assert.equal(p.error?.code,'ETIMEDOUT');assert.equal(p.status,null);assert.ok(!p.stdout);assert.ok(!p.stderr);
  return {timeoutMs:1000,elapsedMs:Math.round(performance.now()-started),signal:p.signal};
 });
 // Real Ajv negative checks independently alter distinct contract fields.
 const mutations=[
 ['version',x=>x.version=2],['runtime',x=>x.runtime='established'],['auth',x=>x.authenticatedAuthority='authenticated'],
 ['scope',x=>x.scope='local-source-only'],['mode',x=>x.mode='absolute'],['extra-report',x=>x.secret=canary],
 ['bad-enrollment',x=>x.enrollment='authorized'],['no-files',x=>x.files=[]],['file-cap',x=>x.files=Array(129).fill(x.files[0])],
 ['id',x=>x.files[0].id='path'],['sha',x=>x.files[0].sourceSha256='bad'],['status',x=>x.files[0].status='verified'],
 ['reason',x=>x.files[0].reasons=[canary]],['extra-file',x=>x.files[0].path=filename],
 ['fact-id',x=>x.files[0].facts[0].id='verified'],['negative-coordinate',x=>x.files[0].facts[0].start=-1],
 ['fraction-coordinate',x=>x.files[0].facts[0].end=1.5],['operation',x=>x.files[0].facts[0].operation='secure'],
 ['operationKind',x=>x.files[0].facts[0].operationKind='executed'],['basis',x=>x.files[0].facts[0].basis='authenticated-runtime'],
 ['category',x=>x.files[0].facts[0].category='password='+canary],['relation',x=>x.files[0].facts[0].relation='effective'],
 ['completeness',x=>x.files[0].facts[0].completeness='enforced'],['extra-value',x=>x.files[0].facts[0].value=canary],
 ['duplicate',x=>x.files[0].facts.push(x.files[0].facts[0])],['missing-span',x=>delete x.files[0].facts[0].configStart]
 ];
 for(const [id,mutate] of mutations)await test('CPS-'+id,'actual Ajv rejects malformed local report',()=>{const copy=structuredClone(local);mutate(copy);assert.equal(checkSchema(copy),false);return {rejected:true};});
 const redMutations=[
 ['leak-id',x=>x.groups[0].id=sample(local).facts[0].id],['leak-coordinate',x=>x.groups[0].configStart=1],
 ['negative-count',x=>x.groups[0].count=-1],['promotion',x=>x.groups[0].basis='installed-runtime'],
 ['status-key',x=>x.statuses.authenticated=1],['zero-files',x=>x.files=0]
 ];
 for(const [id,mutate] of redMutations)await test('CPR-'+id,'actual Ajv rejects malformed restricted report',()=>{const copy=structuredClone(restricted);mutate(copy);assert.equal(checkSchema(copy),false);return {rejected:true};});
 const manifestMutations=[
 ['file-path-traversal',x=>x.files[0].path='../secret.js'],['absolute-path',x=>x.files[0].path='/secret.js'],
 ['backslash-path',x=>x.files[0].path='path\\x.js'],['extra-owner',x=>x.owner=canary],
 ['bad-hash',x=>x.files[0].sha256='bad'],['wrong-claim',x=>x.files[0].claim='installed'],
 ['empty',x=>x.files=[]],['duplicate',x=>x.files.push(x.files[0])]
 ];
 for(const [id,mutate] of manifestMutations)await test('CPM-'+id,'actual Ajv rejects malformed source-copy manifest',()=>{const x={version:1,files:[enrollment(filename)]};assert.equal(checkManifest(x),true);mutate(x);assert.equal(checkManifest(x),false);return {rejected:true};});
}finally{rmSync(tmp,{recursive:true,force:true});}
const summaryResult={pass:records.filter(x=>x.state==='pass').length,fail:records.filter(x=>x.state==='fail').length};
console.log(JSON.stringify({suite:'configproof-cli-schema-v1',runtime:{node:process.version,platform:process.platform,architecture:process.arch,typescript:JSON.parse(readFileSync(join(tree,'node_modules','typescript','package.json'),'utf8')).version,ajv:JSON.parse(readFileSync(join(tree,'node_modules','ajv','package.json'),'utf8')).version},records,summary:summaryResult},null,2));
if(summaryResult.fail)process.exitCode=1;
