// Ordinary CLI witnesses for a small independent sealed synthetic challenge subset.
// Writes inert source bytes to a disposable folder, never executes them; subprocess runs scanner only.
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
const [,,rootArg,planArg,nativeArg,outArg]=process.argv;
assert(rootArg&&planArg&&nativeArg&&outArg);
const root=resolve(rootArg), cli=join(root,'scripts/recovery-inventory.mjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const bytes=readFileSync(resolve(planArg));assert.equal(sha(bytes),'90aac7ade6e196a81d30c65eac608f989825e9fad6b95007666803094dfc73b2');
const plan=JSON.parse(bytes),native=new Map(readFileSync(nativeArg,'utf8').trim().split('\n').map(x=>{const r=JSON.parse(x);return[r.id,r]}));
const req=createRequire(join(root,'package.json'));const Ajv=req('ajv');const validate=new Ajv({allErrors:true}).compile(JSON.parse(readFileSync(join(root,'schemas/configproof-v1.schema.json'),'utf8')));
const cases=[['CP-145','positive'],['CP-145','negative'],['CP-146','positive'],['CP-140','positive'],['CP-140','negative'],['CP-139','positive']];
const tests={},rows=[];
const canonical=facts=>JSON.stringify(facts.map(({id,...f})=>Object.fromEntries(Object.entries(f).sort())).map(x=>JSON.stringify(x)).sort());
function check(id,x){assert(!Object.hasOwn(tests,id));tests[id]=x?'pass':'fail';}
const tmp=mkdtempSync(join(tmpdir(),'configproof witness # % '));const cwd=join(tmp,'outside work 🐍');mkdirSync(cwd);
try{
 for(const mode of ['isolated','project']) for(const [pid,kind] of cases){
  const c=plan.pairs.find(x=>x.id===pid), f=c[kind], id=pid+(kind==='positive'?'P':'N')+(mode==='isolated'?'-I':'-P'), oracle=native.get(id);
  assert(oracle&&sha(f.source)===f.sourceSha256);
  const dir=join(tmp,id);mkdirSync(dir);
  const name='entry file # % 🐍.'+(f.language==='typescript'?'ts':'js');
  writeFileSync(join(dir,name),Buffer.from(f.source));
  const depNames=Object.keys(f.dependencies).sort();depNames.forEach(k=>writeFileSync(join(dir,k),Buffer.from(f.dependencies[k])));
  const args=['--root',dir,'--file',name,...depNames.flatMap(k=>['--file',k]),'--mode',mode,'--config-proof'];
  const launch=extra=>{const t=performance.now(),r=spawnSync(process.execPath,[cli,...args,...extra],{cwd,encoding:'utf8',timeout:20000,maxBuffer:1024*1024});return {...r,elapsedMs:+(performance.now()-t).toFixed(3)};};
  const x=launch([]), report=(()=>{try{return JSON.parse(x.stdout)}catch{return null}})();
  const y=launch(['--redact']), restricted=(()=>{try{return JSON.parse(y.stdout)}catch{return null}})();
  const entry=report?.files?.find(q=>q.sourceSha256===f.sourceSha256);
  const parity=!!entry&&canonical(entry.facts)===canonical(oracle.observation.facts);
  const valid=!!report&&validate(report)===true;
  const restrictedValid=!!restricted&&validate(restricted)===true;
  const safe=[x.stdout,x.stderr,y.stdout,y.stderr].every(v=>typeof v==='string'&&![tmp,name,'node:crypto',"'sha256'","'sha512'","lookalike",'local-lookalike','createHash('].some(q=>v.includes(q)));
  const stdoutDigest=sha(x.stdout??''),stderrDigest=sha(x.stderr??'');
  check(id+'-cli-exit',!x.error&&[0,2].includes(x.status)&&x.signal===null);
  check(id+'-schema',valid&&restrictedValid);
  check(id+'-native-exact-parity',parity);
  check(id+'-privacy',safe&&report?.scope==='local-configuration-proof'&&restricted?.scope==='restricted-configuration-proof'&&report.authenticatedAuthority==='not-established'&&restricted.authenticatedAuthority==='not-established');
  check(id+'-redact-exit',!y.error&&[0,2].includes(y.status)&&y.signal===null);
  rows.push({id,mode,sourceSha256:f.sourceSha256,exit:x.status,redactExit:y.status,elapsedMs:x.elapsedMs,redactElapsedMs:y.elapsedMs,stdoutDigest,stderrDigest,redactDigest:sha(y.stdout??''),redactStderrDigest:sha(y.stderr??''),parity,valid,restrictedValid,safe,facts:entry?.facts?.length??null,aggregateFiles:restricted?.files??null,status:entry?.status??null});
 }
}finally{rmSync(tmp,{recursive:true,force:true})}
const fail=Object.values(tests).filter(x=>x==='fail').length;
const summary={tests,checks:Object.keys(tests).length,pass:Object.keys(tests).length-fail,fail,rows};
writeFileSync(outArg,JSON.stringify(summary,null,2)+'\n');
console.log(JSON.stringify({...summary,rows:undefined}));process.exitCode=fail?1:0;
