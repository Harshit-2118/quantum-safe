/** Independent source-free audit of *all* optional native facts, not a substitute for sealed exact matcher. */
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,sealPath,outPath,selection='all',shard='0/1']=process.argv.slice(2);
const sha=x=>createHash('sha256').update(x).digest('hex'),root=resolve(rootPath),raw=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));
if(sha(raw)!==seal.truthAndFixturesSha256)throw Error('fixture seal mismatch');
const rows=JSON.parse(raw).rows,[i,n]=shard.split('/').map(Number);if(!Number.isInteger(i)||!Number.isInteger(n)||i<0||i>=n)throw Error('bad shard');
const cases=rows.filter(c=>selection==='all'||c.split===selection||selection.split(',').includes(c.id)).filter((_,j)=>j%n===i);
const {collectRecoveryFacts}=await import(pathToFileURL(resolve(root,'src/lib/recovery-inventory.mjs')));
const output=[];
for(const c of cases){
 const inputs=Object.entries(c.files).map(([path,source],j)=>{if(sha(source)!==c.fileDigests[path])throw Error('source hash');return {id:c.id+'-'+j,group:c.id,path,source}});
 const report=await collectRecoveryFacts(inputs,{mode:'project'}),facts=[];
 for(const f of report.files)for(const x of f.facts??[]){
  const z={file:f.path,start:x.start,end:x.end,provider:x.provider,family:x.family,operation:x.operation,role:x.role,origin:x.origin,evidenceTier:x.evidenceTier};
  facts.push(z);
 }
 const overlaps=(x,l)=>l&&x.start<l.endByte&&x.end>l.startByte;
 const native=facts.filter(x=>x.provider==='node:crypto'&&x.origin==='call');
 const unexpected=native.filter(x=>x.file!==c.main||!(overlaps(x,c.target)||overlaps(x,c.sentinel)||overlaps(x,c.contextualTarget)));
 const adverse=native.filter(x=>x.file===c.main&&(c.truth.target==='abstain'&&overlaps(x,c.target)||c.truth.contextualTarget==='abstain'&&overlaps(x,c.contextualTarget)));
 // Other overlapping positive facts may be legitimate initialization/configuration and are separately retained for review.
 output.push({id:c.id,split:c.split,sourceDigest:sha(JSON.stringify(c.fileDigests)),factCount:facts.length,nativeCallCount:native.length,facts,unexpected,adverse});
}
writeFileSync(outPath,output.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
console.log(JSON.stringify({rows:output.length,facts:output.reduce((n,x)=>n+x.factCount,0),unexpectedRows:output.filter(x=>x.unexpected.length).length,adverseRows:output.filter(x=>x.adverse.length).length}));
if(output.some(x=>x.unexpected.length||x.adverse.length))process.exitCode=1;
