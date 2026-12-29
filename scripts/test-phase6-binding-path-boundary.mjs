// Adjudicated filesystem challenge: real synthetic symlinks, no target execution.
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, writeFile, readFile, symlink, rm, realpath} from 'node:fs/promises';
import {writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {ScaleAdmission} from '../src/lib/project-scale-plan.mjs';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {scanText} from '../src/lib/scanner.ts';
const args=process.argv.slice(2), opts={};
for(let i=0;i<args.length;i+=2){assert(['--out','--only'].includes(args[i])&&args[i+1]);opts[args[i]]=args[i+1]}
const only=opts['--only']?new Set(opts['--only'].split(',')):null;
const sha=b=>createHash('sha256').update(b).digest('hex');
const results=[];
for(const [id,parent] of [['03-21',false],['03-22',true]]){
 if(only&&!only.has(id))continue;
 const base=await mkdtemp(join(await realpath(tmpdir()),'qs-p6-binding-path-'));
 const area=join(base,'admitted'), outside=join(base,'outside');
 const provider=parent?'export {createHash as digestFromParent} from "node:crypto";':'export {createHash as digestFromLink} from "node:crypto";';
 const importPath=parent?'nested/leaf.js':'leaf.js';
 const call=parent?'digestFromParent':'digestFromLink';
 const consumer='import {'+call+'} from "./'+importPath+'";\n'+call+'("sha512");';
 let outcome='pass', reason, observed={};
 try{
  await mkdir(area);await mkdir(outside);
  await writeFile(join(area,'consumer.js'),consumer);
  await writeFile(join(outside,'leaf.js'),provider);
  if(parent)await symlink(outside,join(area,'nested'),'dir');
  else await symlink(join(outside,'leaf.js'),join(area,'leaf.js'),'file');
  const a=new ScaleAdmission(area);
  assert.equal(await a.read(join(area,importPath)),null);
  assert.equal(a.diagnostics.bytesRead,0);
  assert.equal(a.diagnostics.filesRead,0);
  assert.equal(a.diagnostics.reasonCounts[parent?'unsafe-path':'symbolic-link'],1);
  const ordinary=await a.read(join(area,'consumer.js'));
  assert.equal(ordinary.toString(),consumer);
  const scan=annotateJavaScriptProject([{path:'consumer.js',source:consumer,findings:scanText(consumer,'consumer.js')}]);
  assert.equal(scan.files[0].status,'parsed');
  assert.equal(scan.files[0].boundSourceSites.length,0);
  assert(scan.issues.some(i=>i.reason==='missing-or-excluded-module'));
  assert.equal(sha(await readFile(join(outside,'leaf.js'))),sha(provider));
  // Counterfactual verifier: same inputs admitted explicitly in-memory yield a
  // positive binding, so absence is not explained by an unsupported provider.
  const admitted=annotateJavaScriptProject([['consumer.js',consumer],[importPath,provider]].map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const file=admitted.files.find(f=>f.path==='consumer.js');
  const exact=file.boundSourceSites.filter(s=>s.line===2&&s.column===1&&file.findings[s.ordinal-1].dataFlow?.resolvedCallee==='node:crypto.createHash');
  assert.equal(exact.length,1);
  observed={linkRefused:true,parentLink:parent,sourceBytesRead:a.diagnostics.bytesRead,providerBytesRead:0,providerUnchanged:true,admittedCounterfactualExact:1,unsafeClaimCount:0,reasonCounts:a.diagnostics.reasonCounts};
 }catch(e){outcome=e?.code==='EPERM'||e?.code==='ENOSYS'?'partial':'fail';reason=e?.name??'Error';}
 finally{await rm(base,{recursive:true,force:true})}
 results.push({id,case:'PATH-'+id,seed:'phase6-binding-path-adjudication-v1',independentFirstLook:false,sourceHashes:{consumer:sha(consumer),provider:sha(provider)},ordinary:{outcome,...observed,...(reason?{reason}:{})}});
}
assert.equal(results.length,only?.size??2);
if(opts['--out'])writeFileSync(opts['--out'],results.map(r=>JSON.stringify(r)).join('\n')+'\n');
console.log(JSON.stringify({count:results.length,results}));
process.exitCode=results.every(r=>r.ordinary.outcome==='pass')?0:2;
