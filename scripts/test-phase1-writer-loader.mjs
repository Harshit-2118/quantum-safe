// Test-only native Node resolver for the self-contained Phase 1 source and
// supplied parser/validator kit. No scanner, provider or filesystem doubles.
import {registerHooks,createRequire} from 'node:module';
import {readFileSync,existsSync,realpathSync} from 'node:fs';
import {relative,resolve,dirname,sep,isAbsolute} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
const explicitRoot=process.env.QS_PHASE1_SOURCE_ROOT;
const explicitRuntime=process.env.QS_PHASE1_RUNTIME;
if(!explicitRuntime||!isAbsolute(explicitRuntime)||(explicitRoot&&!isAbsolute(explicitRoot)))throw Error('Explicit absolute Phase 1 runtime and source root required.');
const root=realpathSync(explicitRoot??fileURLToPath(new URL('../',import.meta.url)));
const runtime=realpathSync(explicitRuntime);
const requireFromKit=createRequire(pathToFileURL(resolve(runtime,'phase1-kit-entry.cjs')));
const relativeTo=(base,p)=>{const rel=relative(base,p);return !!rel&&!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep);};
const scoped=p=>relativeTo(root,p)&&/^(src|scripts)[/\\]/.test(relative(root,p))&&realpathSync(p)===p;
const kitPaths=new Map(['ajv','typescript'].map(name=>{
 const p=realpathSync(requireFromKit.resolve(name));
 if(!relativeTo(resolve(runtime,'node_modules'),p))throw Error('Unexpected parser kit location.');
 return[name,pathToFileURL(p).href];
}));
const allowedJson=new Set(['package.json','src/lib/rule-identifiers.json',
 ...['inventory-1.13','source-tls-1.0','actions-1.0','staging-1.0','reviews-1.0','redacted-1.0','python-snapshot-1.0'].map(x=>'schemas/'+x+'.schema.json')
].map(x=>pathToFileURL(resolve(root,x)).href));
registerHooks({
 resolve(spec,context,next){
  if(context.parentURL?.startsWith('file:')){
   const parent=fileURLToPath(context.parentURL);
   if(relativeTo(root,parent)&&/^(src|scripts)[/\\]/.test(relative(root,parent))){
    if(kitPaths.has(spec))return next(kitPaths.get(spec),context);
    if(spec.startsWith('.')&&!/\.[a-z]+$/i.test(spec)){
     const p=resolve(dirname(parent),spec+'.ts');
     if(existsSync(p)&&scoped(p))return next(pathToFileURL(p).href,context);
    }
   }
  }
  return next(spec,context);
 },
 load(url,context,next){
  if(allowedJson.has(url)){
   const p=fileURLToPath(url);
   if(realpathSync(p)!==p)throw Error('Linked schema rejected.');
   return{format:'module',shortCircuit:true,source:'export default '+JSON.stringify(JSON.parse(readFileSync(p,'utf8')))+';'};
  }
  // These scanner-owned modules use the CommonJS dirname supplied by tsx.
  // Node's native TS loader chooses ESM; restore only that lexical location
  // so the real Python worker file resolution is unchanged.
  if(['src/lib/source-tls-analysis.ts','src/lib/python-source-context.ts'].some(x=>url===pathToFileURL(resolve(root,x)).href)){
   const p=fileURLToPath(url);
   if(!scoped(p))throw Error('Linked scanner module rejected.');
   return {format:'module-typescript',shortCircuit:true,source:'const __dirname=import.meta.dirname;\n'+readFileSync(p,'utf8')};
  }
  return next(url,context);
 }
});
