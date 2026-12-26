// Native scanner and real CLI with supplied TypeScript/Ajv. Fixtures inert;
// a browser serializer test is not a browser run. Never expose source text.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const [rootArg,python]=process.argv.slice(2);if(!rootArg||!python)throw Error('explicit scanner and Python required');
const root=resolve(rootArg);globalThis.__dirname=join(root,'src/lib');
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await imp('scanner.ts'),{annotateSource}=await imp('source-context.ts');
const {privateFindingMetadata}=await imp('private-flow.ts'),{discloseBrowserAesScope}=await imp('aes-disclosure.ts');
const {projectAdvancedClassical}=await imp('advanced-classical.ts'),{auditFieldFinding}=await imp('field-purpose.ts');
const {projectSourceFamily}=await import(pathToFileURL(join(root,'scripts/fieldproof-challenge/source-family-v2.mjs')).href);
const rows=[];function add(id,expected,fn){let observed;try{observed=fn()}catch(e){observed={error:e.name}}rows.push({id,expected,observed,state:observed===true?'pass':'fail'});}
const marker='QS_REALACCURACY_PRIVATE_CANARY';
const src=`import {createHmac as mac,createHash,webcrypto as c,createCipheriv} from "node:crypto";
const a=mac("sha256", key).update("${marker}").digest();
const b=mac("sha512", key);
const hash=createHash("sha256");
const k=await c.subtle.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
await c.subtle.sign("HMAC",k,data);
await c.subtle.verify("HMAC",k,signature,data);
await c.subtle.digest("SHA-256",data);
const enc=createCipheriv("aes-256-gcm",key,iv);
enc.update(data);enc.final();enc.getAuthTag();
`;
const path=marker+'.ts';
const r=annotateSource(src,path,scanText(src,path));
const bound=r.findings.filter(x=>x.dataFlow&&x.sourceContext?.kind==='resolved-call');
const h=bound.filter(x=>x.dataFlow.resolvedCallee==='node:crypto.createHmac'||x.dataFlow.evidence.some(e=>e.kind==='webcrypto-hmac-algorithm'));
const web=h.filter(x=>x.dataFlow.resolvedCallee.startsWith('webcrypto.'));
const node=h.filter(x=>x.dataFlow.resolvedCallee==='node:crypto.createHmac');
const desired={ 'node:crypto.createHmac':2,'webcrypto.subtle.generateKey':1,'webcrypto.subtle.sign':1,'webcrypto.subtle.verify':1 };
const nameOk=x=>['HMAC-SHA256','HMAC-SHA512'].includes(x.rule.name)&&x.rule.name===x.dataFlow.algorithm&&x.assessment==='inventory-only';
add('canonical-native','five bound MAC observations, exact canonical family and zero score',()=>h.length===5&&h.every(nameOk)&&Object.entries(desired).every(([k,n])=>h.filter(f=>f.dataFlow.resolvedCallee===k).length===n)&&h.every(f=>auditFieldFinding(f).scoreCredit===0));
add('plain-digest-preserved','Node SHA-256 call-argument plus WebCrypto SHA-256 resolved-call both retain their respective evidence tiers and digest family',()=>{
 const pure=r.findings.filter(x=>['node:crypto.createHash','webcrypto.subtle.digest'].includes(x.dataFlow?.resolvedCallee));
 return pure.length===2&&pure.every(x=>x.rule.name==='SHA-256'&&x.dataFlow.algorithm==='SHA-256')&&
 pure.some(x=>x.dataFlow.resolvedCallee==='node:crypto.createHash'&&x.sourceContext?.kind==='call-argument')&&
 pure.some(x=>x.dataFlow.resolvedCallee==='webcrypto.subtle.digest'&&x.sourceContext?.kind==='resolved-call');
});
add('direct-selector-no-duplicate','precise direct Node HMAC literal is represented inside its canonical MAC, not an extra SHA row; unrelated digest preserved',()=>{
 const nodes=r.findings.filter(f=>f.dataFlow?.resolvedCallee==='node:crypto.createHmac');
 const extra=r.findings.filter(f=>[2,3].includes(f.line)&&['SHA-256','SHA-512'].includes(f.rule.name)&&!f.dataFlow);
 return nodes.length===2&&nodes.every(f=>f.dataFlow.evidence.some(e=>e.kind==='hmac-digest-selector'&&e.line===f.line&&e.column>0))&&extra.length===0;
});
add('typed-mac-roles','typed detail preserves MAC family and key generation, signing, verification distinction',()=>h.length===5&&h.every(x=>{const q=projectAdvancedClassical(x);return q?.family===x.rule.name&&q.detail?.family===x.rule.name&&q.detail?.kind==='digest'&&q.detail?.purpose==='authentication-role'})&&new Set(web.map(x=>projectAdvancedClassical(x)?.operation)).size===3);
add('private-canonical','protected flow retains every valid MAC label with no source or trace',()=>h.length===5&&h.every(x=>{const q=privateFindingMetadata(x);return q.rule.name===x.rule.name&&nameOk(x)&&q.assessment==='inventory-only'&&!q.dataFlow&&q.matchedText==='Source excerpt withheld'&&!JSON.stringify(q).includes(marker)}));
add('browser-projection','closed browser adapter preserves each label with no private text, trace or original filename',()=>h.length===5&&h.every((x,i)=>{const q=discloseBrowserAesScope(x,i+1,1);return q?.rule.name===x.rule.name&&nameOk(x)&&!q.dataFlow&&q.matchedText===x.rule.name&&!JSON.stringify(q).includes(marker)}));
const valid=web.find(x=>x.dataFlow.resolvedCallee.endsWith('.verify')),nh=node[0];
for(const [id,mutate] of [
 ['wrong-provider',x=>({...x,dataFlow:{...x.dataFlow,resolvedCallee:'local.verify'}})],
 ['missing-provenance',x=>({...x,dataFlow:{...x.dataFlow,evidence:x.dataFlow.evidence.filter(v=>v.kind!=='webcrypto-hmac-key-provenance')}})],
 ['wrong-role',x=>({...x,dataFlow:{...x.dataFlow,operation:'signing'}})],
 ['unknown-algo',x=>({...x,dataFlow:{...x.dataFlow,algorithmStatus:'unresolved-key-type'}})],
 ['mismatched-family',x=>({...x,dataFlow:{...x.dataFlow,algorithm:'SHA-256'}})],
 ['digest-conflict',x=>({...x,dataFlow:{...x.dataFlow,evidence:[...x.dataFlow.evidence,{line:1,kind:'webcrypto-digest-algorithm'}]}})],
 ['wrong-method',x=>({...x,dataFlow:{...x.dataFlow,method:'untrusted'}})],
 ['wrong-assessment',x=>({...x,assessment:'needs-review'})],
 ['forged-reference',x=>({...x,sourceContext:{...x.sourceContext,kind:'reference'}})],
 ['bad-trace',x=>({...x,dataFlow:{...x.dataFlow,evidence:x.dataFlow.evidence.map(v=>({...v,line:0}))}})],
])add(id,'forged or unsupported canonical MAC must not cross metadata-only projection',()=>{if(!valid||!nameOk(valid))return false;const x=mutate(valid);return privateFindingMetadata(x).rule.name!==valid.rule.name&&!discloseBrowserAesScope(x,1,1)&&!projectAdvancedClassical(x)&&auditFieldFinding(x).recommendation!=='purpose-supported'&&projectSourceFamily(x)!==valid.rule.name});
add('node-wrong-site','non-call Node MAC cannot receive typed label',()=>{if(!nh||!nameOk(nh))return false;const x={...nh,dataFlow:{...nh.dataFlow,evidence:[]}};return privateFindingMetadata(x).rule.name!==nh.rule.name&&!discloseBrowserAesScope(x,1,1)&&!projectAdvancedClassical(x)&&auditFieldFinding(x).recommendation!=='purpose-supported'&&projectSourceFamily(x)!==nh.rule.name});
const tmp=mkdtempSync(join(tmpdir(),'qs-realaccuracy-'));
try{
 writeFileSync(join(tmp,path),src);
 const call=(redact)=>{const argv=['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',pathToFileURL(join(root,'scripts/pq-test-register.mjs')).href,join(root,'scripts/systems-cli-runner.mjs'),root,tmp,'--format','json','--python-syntax',python,...(redact?['--redact']:[])];const q=spawnSync(process.execPath,argv,{cwd:root,encoding:'utf8',timeout:100000,maxBuffer:16*1024*1024});return {exit:q.status,raw:q.stdout,report:JSON.parse(q.stdout)}};
 const local=call(false),restricted=call(true);
 const expected={'HMAC-SHA256':4,'HMAC-SHA512':1};
 const labels=x=>Object.fromEntries(x.report.inventory.filter(v=>v.algorithm.startsWith('HMAC-')).map(v=>[v.algorithm,v.occurrences]));
 const good=x=>[0,2].includes(x.exit)&&Object.entries(expected).every(([k,n])=>labels(x)[k]===n);
 add('cli-local-protected','native scanner CLI protected local report has 4 HMAC-SHA256/1 HMAC-SHA512 and no canary',()=>good(local)&&!local.raw.includes(marker)&&!local.raw.includes(tmp));
 add('cli-restricted','native scanner CLI redacted report preserves canonical inventory counts/no canary or path',()=>good(restricted)&&!restricted.raw.includes(marker)&&!restricted.raw.includes(tmp)&&restricted.report.format==='quantumsafe-redacted');
 add('cli-no-digest-promotion','both exports preserve SHA256 independent digest and AES labels with no AES API relabel',()=>[local,restricted].every(q=>q.report.inventory.some(v=>v.algorithm==='SHA-256')&&q.report.inventory.some(v=>v.algorithm==='AES-GCM')&&!q.report.inventory.some(v=>v.algorithm==='AES API')));
}catch(e){for(const id of ['cli-local-protected','cli-restricted','cli-no-digest-promotion'])rows.push({id,state:'fail',expected:'valid native reports',observed:{error:e.name}})}finally{rmSync(tmp,{recursive:true,force:true})}
console.log(JSON.stringify({version:1,fidelity:'real TypeScript and Ajv supplied kit, native Node scanner, protected browser serializer only',results:rows,counts:{pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}}));if(rows.some(x=>x.state==='fail'))process.exitCode=1;
