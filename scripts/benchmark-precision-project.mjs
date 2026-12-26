// Additive exact taxonomy projection. Runs only on a sealed recovery receipt,
// never on benchmark labels, queue IDs or reference data.
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const hash=b=>createHash('sha256').update(b).digest('hex');
export function projectPrecision(receipt) {
 if(!receipt||receipt.recoveryVersion!==1||!Array.isArray(receipt.predictions)||!Array.isArray(receipt.files))throw Error('invalid recovery receipt');
 const ids=new Set();
 const transforms=[];
 const fileById=new Map(receipt.files.map(f=>[f.id,f]));
 if(fileById.size!==receipt.files.length)throw Error('duplicate file identity');
 const predictions=receipt.predictions.map(p=>{
  if(!p||typeof p.id!=='string'||!fileById.has(p.file))throw Error('prediction missing admitted file');
  if(ids.has(p.id))throw Error('duplicate prediction identity');ids.add(p.id);
  // Source-only exact comparison family spellings are already explicitly
  // accepted by the product vocabulary. Their operation semantics are
  // identical; no other family, provider, span or evidence tier changes.
  if(p.evidenceTier==='source-only'&&p.operation==='constant-time-compare'&&
     p.raw?.nativeOperation==='comparison'&&
     ['constant-time comparison','constant-time-comparison'].includes(p.family)){
    transforms.push({id:p.id,field:'family',from:p.family,to:'constant-time-compare',reason:'closed comparison family spelling equivalence'});
    return {...p,family:'constant-time-compare',raw:{...p.raw,nativeFamily:p.family},mapping:'precision-exact-comparison-v1'};
  }
  // pyOpenSSL's public Python package exposes the SSL submodule. Its
  // explicitly imported TLS-policy source observations retain their lexical
  // module identity in raw while this projection uses the public package.
  // No other provider namespace, caller or internal implementation is mapped.
  if(p.evidenceTier==='source-only'&&fileById.get(p.file)?.language==='python'&&
     p.provider==='OpenSSL.SSL'&&p.family==='TLS'&&p.operation==='tls-policy'&&
     p.raw?.nativeOperation==='tls-policy'&&['call','configuration'].includes(p.origin)){
    transforms.push({id:p.id,field:'provider',from:p.provider,to:'OpenSSL',reason:'public pyOpenSSL SSL submodule package identity'});
    return {...p,provider:'OpenSSL',raw:{...p.raw,nativeProvider:p.provider},mapping:'precision-openssl-package-v1'};
  }
  return p;
 });
 return {...receipt,predictions,precisionProjectionVersion:1,precisionTransforms:transforms};
}
export function main(args=process.argv.slice(2)){
 if(args.length!==2)throw Error('usage: benchmark-precision-project.mjs SEALED_RECOVERY_RECEIPT NEW_OUTPUT');
 const b=readFileSync(args[0]);const r=projectPrecision(JSON.parse(b));
 r.recoveryReceiptSha256=hash(b);
 writeFileSync(args[1],JSON.stringify(r)+'\n',{flag:'wx'});
 return r;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{const r=main();console.log(JSON.stringify({predictions:r.predictions.length,transforms:r.precisionTransforms.length}));}
 catch(e){console.error('precision projection rejected',e.message);process.exitCode=2}
}
