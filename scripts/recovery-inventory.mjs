#!/usr/bin/env node
// Public offline source-inventory command. Admits explicit files only, never
// recursively discovers source, invokes scanned code, imports target packages,
// or performs network/risk/remediation actions.
import {parseArgs} from 'node:util';
import {readFileSync,lstatSync,realpathSync,openSync,closeSync,fstatSync,readSync,constants} from 'node:fs';
import {resolve,join,sep,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {collectRecoveryFacts,restrictRecoveryReport,compareRecoveryReports,makeRecoveryGraph,RECOVERY_LIMITS,recoveryLanguage} from '../src/lib/recovery-inventory.mjs';
import {writePrivateArtifact} from '../src/lib/private-atomic-writer.mjs';
const decode=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const safePath=p=>typeof p==='string'&&p.length<=1024&&!isAbsolute(p)&&!p.includes('\\')&&!p.includes(':')&&p.split('/').every(s=>s&&s!=='.'&&s!=='..'&&!s.startsWith('.'));
// Check the admitted regular descriptor before allocating or reading. A
// post-stat size check alone would read a replaced/oversized file first.
// Nonblocking/no-follow flags are used where the host provides them.
const identity=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs;
function readBoundedRegular(path,limit,expected){
 const before=expected??lstatSync(path);
 if(!before.isFile()||before.size>limit)throw Error('bounded-input-rejected');
 const fd=openSync(path,constants.O_RDONLY|(constants.O_NONBLOCK??0)|(constants.O_NOFOLLOW??0));
 try{
  const st=fstatSync(fd);
  if(!st.isFile()||st.size>limit||!identity(st,before)||realpathSync(path)!==path)throw Error('bounded-input-rejected');
  const bytes=Buffer.alloc(st.size);
  for(let n=0;n<bytes.length;){const count=readSync(fd,bytes,n,bytes.length-n,n);if(!count)throw Error('input-changed-during-read');n+=count;}
  if(!identity(st,fstatSync(fd))||!identity(st,lstatSync(path))||realpathSync(path)!==path)throw Error('input-changed-during-read');
  return bytes;
 }finally{closeSync(fd);}
}
export async function main(args=process.argv.slice(2)){
 const {values:v,tokens}=parseArgs({args,tokens:true,options:{root:{type:'string'},file:{type:'string',multiple:true},python:{type:'string'},mode:{type:'string',default:'isolated'},redact:{type:'boolean'},graph:{type:'boolean'},precision:{type:'boolean'},authority:{type:'boolean'},'config-proof':{type:'boolean'},'config-manifest':{type:'string'},'authority-manifest':{type:'string'},output:{type:'string'},compare:{type:'string',multiple:true},help:{type:'boolean'}}});
 if(v['config-proof']||v['config-manifest']){
  const single=['config-proof','config-manifest','root','mode','redact','output'];
  if(single.some(n=>tokens.filter(t=>t.kind==='option'&&t.name===n).length>1))throw Error('duplicate-configuration-option');
 }
 if(v.help){console.log('Usage: npm run source-inventory -- --root ROOT --file RELPATH [--file RELPATH] [--python ABS_PYTHON] [--mode isolated|project] [--redact|--graph] [--precision|--authority [--authority-manifest MANIFEST]|--config-proof [--config-manifest MANIFEST]] [--output NEWFILE]\nCompare restricted reports: --compare BEFORE --compare AFTER. Source evidence only, no runtime, migration or deployed protection conclusions.');return 0;}
 // Resolve and compile within the guarded entrypoint so missing local
 // validator assets cannot expose a stack or absolute path on stderr.
 const {default:Ajv}=await import('ajv');
 const validate=new Ajv({allErrors:true}).compile(JSON.parse(readFileSync(new URL('../schemas/recovery-source-v1.schema.json',import.meta.url),'utf8')));
 let report;
 if(v.compare){
  if(v.compare.length!==2||v.root||v.file||v.python||v.redact||v.graph||v.precision||v.authority||v['authority-manifest']||v['config-proof']||v['config-manifest'])throw Error('invalid-compare-options');
  const docs=v.compare.map(p=>{const b=readBoundedRegular(realpathSync(resolve(p)),8*1024*1024);const text=decode.decode(b);const d=JSON.parse(text);if(JSON.stringify(d)!==text.trim()||!validate(d)||d.scope!=='restricted-source-only')throw Error('invalid-restricted-report');return d;});
  report=compareRecoveryReports(...docs);
 }else{
  if(v.graph&&(v.redact||v.precision||v.authority||v['config-proof'])||v.precision&&v.authority||v['authority-manifest']&&!v.authority||v['config-manifest']&&!v['config-proof']||v['config-proof']&&(v.precision||v.authority||v.python||v['authority-manifest']))throw Error('exclusive-export-mode');
  if(!v.root||!v.file?.length||v.file.length>RECOVERY_LIMITS.files)throw Error('explicit-files-required');
  const root=realpathSync(resolve(v.root));if(!lstatSync(root).isDirectory())throw Error('invalid-root');
  const entries=[];let bytes=0;
  for(const [i,p] of v.file.entries()){
   if(!safePath(p))throw Error('unsafe-path');
   let f=root;for(const part of p.split('/')){f=join(f,part);if(lstatSync(f).isSymbolicLink())throw Error('symlink-forbidden');}
   const st=lstatSync(f);if(!st.isFile()||realpathSync(f)!==f||!f.startsWith(root+sep)||st.size>RECOVERY_LIMITS.fileBytes||(bytes+=st.size)>RECOVERY_LIMITS.totalBytes)throw Error('unsafe-source');
   const b=readBoundedRegular(f,RECOVERY_LIMITS.fileBytes,st);const source=decode.decode(b);if(!Buffer.from(source,'utf8').equals(b))throw Error('decode-failed');
   entries.push({id:'file-'+(i+1),path:p,source,language:recoveryLanguage(p),group:'root'});
  }
  if(v['config-proof']){
   const {collectConfigurationProof,restrictConfigurationProof}=await import('../src/lib/configproof-report.mjs');
   let manifest;
   if(v['config-manifest']){
    const b=readBoundedRegular(realpathSync(resolve(v['config-manifest'])),256*1024);
    const text=decode.decode(b);manifest=JSON.parse(text);
    if(JSON.stringify(manifest)!==text.trim()||!new Ajv({allErrors:true}).compile(JSON.parse(readFileSync(new URL('../schemas/configproof-manifest-v1.schema.json',import.meta.url),'utf8')))(manifest))throw Error('invalid-configuration-manifest-format');
   }
   report=await collectConfigurationProof(entries,{mode:v.mode,manifest});
   if(v.redact)report=restrictConfigurationProof(report);
  }else if(v.authority){
   const {collectAuthorityFacts,restrictAuthorityReport}=await import('../src/lib/recovery-authority.mjs');
   let manifest;
   if(v['authority-manifest']){
    const b=readBoundedRegular(realpathSync(resolve(v['authority-manifest'])),256*1024);const text=decode.decode(b);
    manifest=JSON.parse(text);if(JSON.stringify(manifest)!==text.trim())throw Error('invalid-authority-manifest-format');
   }
   report=await collectAuthorityFacts(entries,{python:v.python,mode:v.mode,manifest});
   if(v.redact)report=restrictAuthorityReport(report);
  }else if(v.precision){
   const {collectPrecisionFacts,restrictPrecisionReport}=await import('../src/lib/recovery-precision.mjs');
   report=await collectPrecisionFacts(entries,{python:v.python,mode:v.mode});
   if(v.redact)report=restrictPrecisionReport(report);
  }else{
   report=await collectRecoveryFacts(entries,{python:v.python,mode:v.mode});
   if(v.redact)report=restrictRecoveryReport(report);
   else if(v.graph)report=makeRecoveryGraph(report);
  }
 }
 let check=validate;
 if(v['config-proof'])check=new Ajv({allErrors:true}).compile(JSON.parse(readFileSync(new URL('../schemas/configproof-v1.schema.json',import.meta.url),'utf8')));
 else if(report.version===2||report.version===3){
  const ajv=new Ajv({allErrors:true}),precisionSchema=JSON.parse(readFileSync(new URL('../schemas/recovery-precision-v2.schema.json',import.meta.url),'utf8'));
  if(report.version===2)check=ajv.compile(precisionSchema);
  else {ajv.addSchema(precisionSchema,'recovery-precision-v2');check=ajv.compile(JSON.parse(readFileSync(new URL('../schemas/recovery-authority-v3.schema.json',import.meta.url),'utf8')));}
 }
 if(!check(report))throw Error('report-contract-rejected');
 const out=JSON.stringify(report)+'\n';
 if(v.output)await writePrivateArtifact(resolve(v.output),out,{policy:'create-only'});else process.stdout.write(out);
 const coverage=report.version===3?report.precision:report;
 const incomplete=coverage.scope==='local-configuration-proof'?coverage.files.some(f=>f.status!=='parsed'):coverage.scope==='restricted-configuration-proof'?Object.entries(coverage.statuses).some(([s,n])=>s!=='parsed'&&n>0):(coverage.scope==='local-source-only'||coverage.scope==='local-source-graph'||coverage.scope==='local-source-precision')?coverage.files.some(f=>f.status!=='parsed'):(coverage.scope==='restricted-source-only'||coverage.scope==='restricted-source-precision')?Object.entries(coverage.statuses).some(([s,n])=>s!=='parsed'&&n>0):false;
 return incomplete?2:0;
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
 try{process.exitCode=await main();}catch{console.error('Source inventory: input, parser, or report contract rejected.');process.exitCode=2;}
}
