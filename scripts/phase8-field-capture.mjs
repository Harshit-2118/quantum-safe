// Native static-inventory capture; fixture bytes are read only, never executed.
// Outputs PRIVATE local geometry and report claims for the separate frozen scorer.
import {readFileSync,writeFileSync,mkdirSync,realpathSync,lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';import {resolve,dirname,join,relative} from 'node:path';
import {pathToFileURL} from 'node:url';import {spawnSync} from 'node:child_process';
const [r,input,out,only]=process.argv.slice(2);if(!r||!input||!out)throw Error('usage: root private-input-manifest new-output');
const root=realpathSync(r),dest=resolve(out),sha=b=>createHash('sha256').update(b).digest('hex');
const manifest=JSON.parse(readFileSync(input,'utf8'));
if(!Array.isArray(manifest)||!manifest.length||manifest.length>128)throw Error('manifest-count');
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateSource}=await import(pathToFileURL(root+'/src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {auditFieldFinding}=await import(pathToFileURL(root+'/src/lib/field-purpose.ts'));
const {readCanonicalJavascriptHmac}=await import(pathToFileURL(root+'/src/lib/hmac-source-evidence.ts'));
const entries=manifest.map(m=>{
 if(!/^[A-Za-z0-9-]+$/.test(m.id)||!/^[A-Za-z0-9-]+$/.test(m.group)||typeof m.relativePath!=='string'||m.relativePath.split('/').some(x=>!x||x==='.'||x==='..'||x.startsWith('.'))||m.relativePath.includes('\\')||m.relativePath.includes(':'))throw Error('invalid-manifest');
 const raw=readFileSync(m.localPath);if(sha(raw)!==m.sha256)throw Error('source-digest-mismatch');
 const source=raw.toString('utf8');if(!Buffer.from(source,'utf8').equals(raw))throw Error('invalid-source-encoding');
 return {...m,source};
});
if(new Set(entries.map(x=>x.id)).size!==entries.length)throw Error('duplicate-id');
mkdirSync(dest,{mode:0o700});const groups=new Map();
for(const e of entries){if(!groups.has(e.group))groups.set(e.group,[]);groups.get(e.group).push(e);}
const runs=[],predictions=[],coverage=[],apiOrdinary=[];
const write=(n,d)=>writeFileSync(join(dest,n),JSON.stringify(d),{mode:0o600,flag:'wx'});
const opMap={
 createHash:['digest','digest-configuration'],hash:['digest','digest'],createHmac:['mac','mac-configuration'],
 createSign:['signing','signature-configuration'],createVerify:['verification','verification-configuration'],
 sign:['signing','signing'],verify:['verification','verification'],digest:['digest','digest'],createPrivateKey:['key-import','private-key-import'],createPublicKey:['key-import','public-key-import'],createSecretKey:['key-import','secret-key-import'],
 generateKeyPair:['key-generation','key-generation'],generateKeyPairSync:['key-generation','key-generation'],generateKey:['key-generation','key-generation'],generateKeySync:['key-generation','key-generation'],
 pbkdf2:['kdf','key-derivation'],pbkdf2Sync:['kdf','key-derivation'],scrypt:['kdf','key-derivation'],scryptSync:['kdf','key-derivation'],hkdf:['kdf','key-derivation'],hkdfSync:['kdf','key-derivation'],
 randomBytes:['randomness','generation'],randomUUID:['randomness','generation'],randomInt:['randomness','generation'],randomFill:['randomness','generation'],randomFillSync:['randomness','generation'],getRandomValues:['randomness','generation'],timingSafeEqual:['constant-time-compare','comparison'],importKey:['key-import','key-import'],exportKey:['key-export','key-export'],deriveKey:['kdf','key-derivation'],deriveBits:['kdf','key-derivation'],wrapKey:['key-wrap','key-wrap'],unwrapKey:['key-unwrap','key-unwrap'],encrypt:['encryption','encryption'],decrypt:['decryption','decryption'],decode:['token-decoding','token-decoding']
};
const cp=(s,n)=>{if(!Number.isInteger(n)||n<0||n>Array.from(s).length)throw Error('native-span');return Array.from(s).slice(0,n).join('').length;};
const start=(s,line,col)=>{
 const starts=[0];for(const m of s.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);
 if(!Number.isInteger(line)||!Number.isInteger(col)||line<1||line>starts.length||col<1)return null;
 const p=starts[line-1]+col-1;if(p>s.length)return null;
 if(p<s.length&&s.charCodeAt(p)>=0xdc00&&s.charCodeAt(p)<=0xdfff)return null;return p;
};
const pred=(e,command,mode,n,r)=>predictions.push({fileId:e.id,stratum:e.stratum,project:e.group,command,mode,predId:command+'-'+mode+'-'+e.id+'-'+String(n).padStart(5,'0'),...r});
function cli(eList,mode,kind,stage){
 const files=eList.map(e=>e.relativePath),args=kind==='ordinary'?['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',process.env.QS_PHASE8_INSTALLED==='1'?'tsx':'./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',stage,'--format','json']:['scripts/recovery-inventory.mjs','--root',stage,'--mode',mode,...files.flatMap(f=>['--file',f]),...(kind==='configuration'?['--config-proof']:[])];
 const p=spawnSync(process.execPath,args,{cwd:root,env:{...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root},encoding:'utf8',timeout:90000,maxBuffer:24*1024*1024});
 let report=null;try{report=JSON.parse(p.stdout||'');}catch{}
 const run={id:kind+'-'+mode+'-'+eList[0].id,kind,mode,files:eList.map(e=>e.id),exit:p.status,accepted:[0,2].includes(p.status)&&!p.stderr&&report!==null,stderrHash:sha(p.stderr||''),stdoutHash:sha(p.stdout||''),stdoutBytes:Buffer.byteLength(p.stdout||''),error:p.error?.code??null};
 runs.push(run);if(!run.accepted)return null;
 return report;
}
function ordinary(eList,mode,stage,report){
 let raw;
 const input=eList.map(e=>({path:e.relativePath,source:e.source,findings:scanText(e.source,e.relativePath)}));
 try{raw=mode==='project'?annotateJavaScriptProject(input).files:input.map(e=>({path:e.path,...annotateSource(e.source,e.path,e.findings)}));}catch{raw=[];}
 // Ordinary native anchor is an internal API witness. CLI presence is checked
 // separately against actual report locators; no invented end coordinate.
 for(const e of eList){
  const item=raw.find(x=>x.path===e.relativePath);
  coverage.push({fileId:e.id,command:'ordinary',mode,status:item?.status??'unavailable',cliAccepted:!!report,bound:item?.boundSourceSites?.length??0});
  if(!item)continue;
  for(const [i,f] of item.findings.entries()){
   const anchor=item.boundSourceSites?.find(a=>a.ordinal===i+1);
   const callee=f.dataFlow?.resolvedCallee??null,method=callee?.split('.').at(-1),owner=callee?.startsWith('node:crypto.')?'node:crypto':callee?.startsWith('webcrypto.')?'webcrypto':callee?.startsWith('jose.')?'jose':callee?.startsWith('jsonwebtoken.')?'jsonwebtoken':callee?.startsWith('jws.')?'jws':null;
   let [operation,role]=opMap[method]??[null,null];const h=readCanonicalJavascriptHmac(f);
   // Preserve the historical configuration projection by default. In the
   // explicit producer-role comparison retain the typed producer's MAC role.
   if(process.env.QS_PHASE8_PRODUCER_ROLE==='1'&&h?.role==='mac'&&callee==='node:crypto.createHmac')role=h.role;
   if(h){if(h.role==='mac-signing'||h.role==='mac-verification'){operation=h.role==='mac-signing'?'mac':'verification';role=h.role;}else if(h.role==='mac-key-generation'){operation='key-generation';role='key-generation';}}
   if(f.dataFlow?.operation==='signature-configuration'){operation='signing';role='signature-configuration';}
   if(f.dataFlow?.operation==='verification-configuration'){operation='verification';role='verification-configuration';}
   const advice=auditFieldFinding(f),normal=anchor?start(e.source,anchor.line,anchor.column):null;
   // Closed identity check: actual CLI uses root-relative paths in project mode,
   // basename for isolated scans. Never count a raw or unbound text hit as a call.
   const locs=report?.inventory?.filter(g=>g.algorithm===f.rule.name).flatMap(g=>g.locations??[])??[];
   const matched=locs.filter(l=>(l.path===e.relativePath||mode==='isolated'&&l.path===e.relativePath.split('/').at(-1))&&l.line===f.line&&l.dataFlow?.resolvedCallee===callee);
   const publicMatch=!!anchor&&!!callee&&matched.length===1;
   const x={start:normal,end:null,origin:anchor?'call':null,operation:anchor?operation:null,role:anchor?role:null,provider:anchor?owner:null,family:f.rule?.name??null,sourceKind:f.sourceContext?.kind??null,nativeBound:!!anchor,publicMatch,cliAccepted:!!report,claimTier:anchor?'bound-static':'unbound',purpose:advice.reason,recommendation:advice.recommendation,callers:item.boundCallerSites?.find(x=>x.ordinal===i+1)?.callers?.length??0};
   apiOrdinary.push({fileId:e.id,mode,index:i+1,...x});
   // Every bound API fact and every other actual ordinary observation is retained.
   // Exact native ordinary improvement requires publicMatch as a separate gate.
   pred(e,'ordinary',mode,i+1,x);
  }
 }
}
function optional(eList,mode,kind,report){
 const files=report?.files??[];
 for(const [i,e] of eList.entries()){
  const file=kind==='configuration'?files.find(f=>f.id==='cfgfile-'+sha(JSON.stringify([e.relativePath,e.sha256])).slice(0,40)):files.find(f=>f.path===e.relativePath);
  coverage.push({fileId:e.id,command:kind,mode,status:file?.status??'unavailable',cliAccepted:!!report});
  if(!file||(kind==='configuration'?file.sourceSha256:file.sha256)!==e.sha256)continue;
  for(const [j,f] of (file.facts??[]).entries()){
   const x={start:cp(e.source,f.start),end:cp(e.source,f.end),origin:f.origin??(kind==='configuration'?'configuration':null),operation:f.operation??null,role:f.role??null,provider:f.provider??null,family:f.family??null,claimTier:f.evidenceTier??null,uncertainty:f.uncertainty??null};
   if(kind==='configuration')Object.assign(x,{category:f.category??null,setting:f.operationKind??null,settingState:f.completeness??null,settingStart:cp(e.source,f.configStart),settingEnd:cp(e.source,f.configEnd),relation:f.relation??null});
   pred(e,kind,mode,j+1,x);
  }
 }
}
for(const [group,es] of groups){
 const stage=join(dest,'stage-'+group);mkdirSync(stage,{mode:0o700});
 for(const e of es){const p=join(stage,e.relativePath);mkdirSync(dirname(p),{recursive:true,mode:0o700});writeFileSync(p,e.source,{flag:'wx',mode:0o600});}
 for(const [mode,sets] of [['project',[es]],['isolated',es.map(x=>[x])]])for(const eList of sets){
  const runStage=mode==='isolated'?join(dest,'isolated-'+eList[0].id):stage;
  if(mode==='isolated'){const se=eList[0],p=join(runStage,se.relativePath);mkdirSync(dirname(p),{recursive:true,mode:0o700});writeFileSync(p,se.source,{flag:'wx',mode:0o600});}
  for(const kind of ['ordinary','optional','configuration']){
   if(only&&only!==kind)continue;
   const data=cli(eList,mode,kind,runStage);
   if(kind==='ordinary')ordinary(eList,mode,stage,data);else optional(eList,mode,kind,data);
  }
 }
}
write('predictions.json',predictions);write('coverage.json',coverage);write('runs.json',runs);write('ordinary-private.json',apiOrdinary);
console.log(JSON.stringify({runs:runs.length,accepted:runs.filter(x=>x.accepted).length,exit0:runs.filter(x=>x.exit===0).length,exit2:runs.filter(x=>x.exit===2).length,predictions:predictions.length,coverage:coverage.length}));
if(runs.some(x=>!x.accepted))process.exitCode=1;
