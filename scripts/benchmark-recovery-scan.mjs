// Versioned recovery projection. Prediction reads only admitted source, scanner
// receipts and split membership, never labels or historical predictions.
import {readFileSync,writeFileSync,lstatSync,realpathSync,existsSync} from 'node:fs';
import {resolve,join,sep,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {parseArgs} from 'node:util';
const sha=b=>createHash('sha256').update(b).digest('hex');
const json=p=>JSON.parse(readFileSync(p,'utf8'));
const ident=v=>typeof v==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(v);
function need(ok,msg='invalid recovery receipt'){if(!ok)throw Error(msg);}
const order=(a,b)=>a<b?-1:a>b?1:0;
const known=v=>typeof v==='string'&&!['unknown','unavailable','not-applicable','dynamic','ambiguous'].includes(v);
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
function sourceFile(root,path){
 need(typeof path==='string'&&!isAbsolute(path)&&!path.includes('\\')&&path.startsWith('expansion/')&&path.split('/').every(s=>/^[A-Za-z0-9_.@+-]+$/.test(s)&&s!=='.'&&s!=='..'),'unsafe path');
 let current=root;
 for(const part of path.split('/')){current=join(current,part);need(!lstatSync(current).isSymbolicLink(),'symlink not admitted');}
 need(realpathSync(current)===current&&lstatSync(current).isFile()&&current.startsWith(root+sep),'file not admitted');
 return current;
}
function point(source,offset){
 const prefix=Array.from(source).slice(0,offset).join('');
 const line=prefix.split('\n').length;
 return [line,prefix.length-prefix.lastIndexOf('\n')];
}
export function projectRecoveryFacts(file, source, previous, facts){
 const length=Array.from(source).length;const added=[],suppressed=[];const seen=new Set();
 for(const fact of facts){
  const {start,end,anchorStart,anchorEnd,provider,family,operation,role,evidenceTier,origin,uncertainty,explanation}=fact;
  need([start,end,anchorStart,anchorEnd].every(Number.isSafeInteger)&&0<=start&&start<=anchorStart&&anchorStart<anchorEnd&&anchorEnd<=end&&end<=length,'invalid fact bounds');
  need(evidenceTier==='source-only'&&['call','configuration','declaration'].includes(origin),'source-only contract violated');
  need(file.role!=='declaration','declaration file cannot emit operation');
  need([provider,family,operation,role,uncertainty,explanation].every(x=>typeof x==='string'&&x.length>0&&x.length<=512),'invalid fact taxonomy');
  const key=JSON.stringify([start,end,anchorStart,anchorEnd,provider,family,operation,role,origin]);
  need(!seen.has(key),'duplicate source-only fact');seen.add(key);
  // A stronger verified row can subsume this syntax fact only when the exact
  // selector lies in its span, provider/family/operation agree, or the bound
  // constructor has the independently documented exact API display name.
  const familyCompatible=(p)=>p.family===family||
    (p.family==='unknown'&&family==='Signature API'&&['signing','verification'].includes(operation))||
    ((p.family==='scrypt API'&&family==='scrypt'&&p.raw?.resolvedCallee==='hashlib.scrypt')||
     (p.family==='PBKDF2 API'&&family==='PBKDF2'&&p.raw?.resolvedCallee==='hashlib.pbkdf2_hmac'));
  const duplicate=previous.find(p=>p.evidenceTier==='bound-static'&&p.inclusion==='eligible'&&
    p.provider===provider&&familyCompatible(p)&&p.operation===operation&&(
      p.anchorStart!==null&&p.anchorStart>=anchorStart&&p.anchorStart<anchorEnd||
      p.start===start));
  if(duplicate){suppressed.push({id:fact.id,duplicateOf:duplicate.id,reason:'same native operation and compatible exact provider family'});continue;}
  const ordinal=previous.length+added.length+1;
  // Maintain exact old scorer vocabularies without rewriting native facts.
  // Role is secondary, whereas operation is primary. Only explicit constant-
  // time comparison families establish the more specific operation.
  const compareFamily=/^constant-time[- ]comparison$/i.test(family);
  const mappedOperation=operation==='comparison'?(compareFamily?'constant-time-compare':'unknown'):operation;
  const legacyRoles=new Set('configuration creation initialization execution use finalization validation signing verification encryption decryption generation derivation selection import export conversion update comparison declaration reference application implementation consumer producer wrapper signing-configuration verification-configuration digest mac digest-configuration mac-configuration key-generation key-derivation tls-policy transport-selection randomness digest-update digest-finalization mac-update mac-finalization algorithm-selection operation symmetric-key-generation aead-configuration signature-configuration token-encoding token-decoding password-hashing password-verification salt-generation rehash-check mac-key-generation mac-signing mac-verification sign-or-verify encapsulation decapsulation encrypt-or-decrypt masking unknown'.split(' '));
  const mappedRole=legacyRoles.has(role)?role:origin==='configuration'?'configuration':role==='key-import'||role==='secret-key-import'?'import':role==='key-export'?'export':'unknown';
  const [line,column]=point(source,start),[anchorLine,anchorColumn]=point(source,anchorStart);
  added.push({id:file.id+'-source-'+sha(key).slice(0,24),file:file.id,start,end,anchorStart,anchorEnd,locationKind:'span',operation:mappedOperation,role:mappedRole,provider,family,evidenceTier,
    reachability:'possible',purpose:'unknown',context:origin,parameters:{},consumer:'unknown',
    inclusion:known(provider)&&known(family)&&known(mappedOperation)?'eligible':'unknown',
    reason:'native-source-only-fact',mapping:'recovery-product-v1',
    recommendation:{status:'none',runtimeAssumptionDisclosed:true},productId:fact.id??null,origin,uncertainty,explanation,
    raw:{ordinal,line,column,anchorLine,anchorColumn,coordinateSystem:'one-based-utf16',nativeOperation:operation,nativeRole:role}});
 }
 return {added,suppressed};
}
export async function main(args=process.argv.slice(2)){
 const {values:v}=parseArgs({args,options:Object.fromEntries(['checkout','manifest','fixtures','split-map','split','mode','output','python','legacy-receipt'].map(k=>[k,{type:'string'}]))});
 for(const k of ['checkout','manifest','fixtures','split-map','split','mode','output','python','legacy-receipt'])need(v[k],'missing option');
 const checkout=realpathSync(resolve(v.checkout)),root=realpathSync(resolve(v.fixtures));
 need(root!==checkout&&!root.startsWith(checkout+sep),'fixture inside checkout');
 need(['repair','replication'].includes(v.split)&&['project','isolated'].includes(v.mode)&&isAbsolute(v.python),'invalid options');
 const mb=readFileSync(v.manifest),sb=readFileSync(v['split-map']),old=json(v['legacy-receipt']);
 need(old.version===1&&old.manifestSha256===sha(mb)&&old.splitSha256===sha(sb)&&old.split===v.split&&old.mode===v.mode,'legacy receipt identity');
 const manifest=JSON.parse(mb),split=JSON.parse(sb),by=new Map(manifest.map(f=>[f.id,f])),sm=new Map(split.map(f=>[f.id,f]));
 need(by.size===manifest.length&&sm.size===split.length&&by.size===sm.size,'duplicate input');
 const ids=manifest.filter(f=>sm.get(f.id)?.split===v.split).map(f=>f.id).sort(order);
 need(old.files.map(f=>f.id).sort(order).join(',')===ids.join(','),'legacy cohort mismatch');
 const entries=[];
 for(const f of old.files){
  const m=by.get(f.id),s=sm.get(f.id);
  need(ident(f.id)&&m.sha256===f.sha256&&m.path===f.path&&m.repo===f.repo&&m.role===f.role&&s.repo===m.repo&&s.sha256===m.sha256,'stale file identity');
  const b=readFileSync(sourceFile(root,f.path));need(sha(b)===f.sha256&&createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex')===m.blob,'source mismatch');
  const source=utf8.decode(b);need(Array.from(source).length===f.length,'source length');
  entries.push({id:f.id,path:f.path.split('/').slice(2).join('/'),source,language:f.language,group:f.path.split('/')[1]});
 }
 const productPath=join(checkout,'src/lib/recovery-inventory.mjs');
 const available=existsSync(productPath);
 let result={files:entries.map(f=>({id:f.id,status:'unavailable',reasons:['source-only-product-not-present'],facts:[]}))};
 if(available){
  const {collectRecoveryFacts}=await import(pathToFileURL(productPath).href);
  result=await collectRecoveryFacts(entries,{python:v.python,mode:v.mode});
 }
 const byResult=new Map(result.files.map(f=>[f.id,f]));
 need(byResult.size===entries.length&&result.files.length===entries.length&&entries.every(f=>byResult.has(f.id)),'product membership mismatch');
 const receipts=[],predictions=[],suppressed=[];
 for(const f of old.files){
  const entry=entries.find(e=>e.id===f.id),native=byResult.get(f.id),prev=old.predictions.filter(p=>p.file===f.id);
  need(prev.length===f.observations&&prev.every((p,i)=>p.raw.ordinal===i+1),'legacy sequence malformed');
  const {added,suppressed:dups}=projectRecoveryFacts(f,entry.source,prev,native.facts);
  predictions.push(...prev,...added);suppressed.push(...dups.map(d=>({...d,file:f.id})));
  receipts.push({...f,observations:prev.length+added.length,recoveryStatus:native.status,recoveryReasons:native.reasons,recoveryFacts:native.facts.length,recoveryAdded:added.length,recoverySuppressed:dups.length});
 }
 const out={...old,files:receipts,predictions,recoveryVersion:1,recoveryProductAvailable:available,legacyReceiptSha256:sha(readFileSync(v['legacy-receipt'])),suppressed};
 writeFileSync(v.output,JSON.stringify(out)+'\n',{flag:'wx'});
 return out;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{const r=await main();console.log(JSON.stringify({files:r.files.length,predictions:r.predictions.length,recoveryProductAvailable:r.recoveryProductAvailable,added:r.files.reduce((s,f)=>s+f.recoveryAdded,0)}));}
 catch(e){console.error('recovery projection failed:',e.message);process.exitCode=2;}
}
