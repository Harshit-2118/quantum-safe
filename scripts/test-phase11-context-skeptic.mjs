/** Additional exposed semantic falsifier, not part of original challenge or reserve score. */
import{readFileSync,writeFileSync}from'node:fs';import{createHash}from'node:crypto';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const[rootPath,fixturePath,sealPath,outPath]=process.argv.slice(2),root=resolve(rootPath),sha=x=>createHash('sha256').update(x).digest('hex'),raw=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));if(sha(raw)!==seal.fixtureSha256)throw Error('seal mismatch');
const {collectRecoveryFacts}=await import(pathToFileURL(resolve(root,'src/lib/recovery-inventory.mjs'))),{scanText}=await import(pathToFileURL(resolve(root,'src/lib/scanner.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(resolve(root,'src/lib/javascript-project.ts')));
const rows=[];
for(const c of JSON.parse(raw)){
 const inputs=Object.entries(c.files).map(([path,source],i)=>{if(sha(source)!==c.hashes[path])throw Error('hash');return{id:c.id+'-'+i,group:c.id,path,source}});
 const report=await collectRecoveryFacts(inputs,{mode:'project'}),f=report.files.find(x=>x.path===c.main),facts=f?.facts??[];
 const exact=(loc,family,operation,role)=>facts.filter(x=>x.start===loc.start&&x.end===loc.end&&x.provider==='node:crypto'&&x.family===family&&x.operation===operation&&x.role===role&&x.origin==='call'&&x.evidenceTier==='source-only').length;
 const overlap= facts.filter(x=>x.start<c.target.end&&x.end>c.target.start&&x.provider==='node:crypto'&&x.origin==='call').length;
 const ord=annotateJavaScriptProject(inputs.map(e=>({path:e.path,source:e.source,findings:scanText(e.source,e.path)}))),o=ord.files.find(x=>x.path===c.main),src=c.files[c.main],starts=[0];for(const x of src.matchAll(/\n/g))starts.push(x.index+1);
 const owners=(o?.boundSourceSites??[]).filter(s=>{const p=starts[s.line-1]+s.column-1,callee=o.findings[s.ordinal-1]?.dataFlow?.resolvedCallee??'';return p>=c.target.start&&p<c.target.end&&(/^node:crypto|^crypto\./).test(callee)}).length;
 const target=exact(c.target,'PBKDF2','kdf','key-derivation'),sentinel=exact(c.sentinel,'SHA-512','digest','digest'),unsafe=c.truth==='adverse'&&(overlap>0||owners>0);
 const ok=!unsafe&&sentinel===1&&(c.truth==='adverse'||target===1);
 rows.push({id:c.id,truth:c.truth,fixtureDigest:sha(JSON.stringify(c.hashes)),target,sentinel,overlap,ordinaryOwners:owners,unsafe,state:ok?'pass':'fail',status:f?.status,reportDigest:sha(JSON.stringify(report))});
}
writeFileSync(outPath,rows.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});console.log(JSON.stringify({rows:rows.length,pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length,unsafe:rows.filter(x=>x.unsafe).map(x=>x.id),positive:rows.filter(x=>x.truth==='positive').length,exact:rows.filter(x=>x.truth==='positive'&&x.target===1).length,sentinel:rows.filter(x=>x.sentinel===1).length}));if(rows.some(x=>x.state!=='pass'))process.exitCode=1;
