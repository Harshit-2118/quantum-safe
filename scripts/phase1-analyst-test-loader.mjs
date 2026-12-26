// Scoped native type-stripping test resolver. No production or provider stubs.
// The baseline's NextResponse.json alone is adapted to native Response.json.
import {registerHooks} from 'node:module';
import {existsSync,realpathSync} from 'node:fs';
import {resolve,dirname,relative,isAbsolute} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
export function registerAnalystTestRoot(sourceRoot,{baselineFrameworkAdapter=false}={}) {
 const root=realpathSync(sourceRoot);
 const scoped=p=>{const r=relative(root,p);return !isAbsolute(r)&&/^(src)[/\\]/.test(r)&&!r.startsWith('..');};
 return registerHooks({resolve(spec,ctx,next){
  if(ctx.parentURL?.startsWith('file:')){
   const parent=fileURLToPath(ctx.parentURL);
   if(scoped(parent)){
    if(baselineFrameworkAdapter&&spec==='next/server')return {shortCircuit:true,url:'data:text/javascript,export%20const%20NextResponse%20%3D%20Response%3B%20export%20const%20NextRequest%20%3D%20Request%3B'};
    let path=null;
    if(spec.startsWith('@/'))path=resolve(root,'src',spec.slice(2)+'.ts');
    else if(spec.startsWith('.')&&!/\.[a-z]+$/i.test(spec))path=resolve(dirname(parent),spec+'.ts');
    if(path&&scoped(path)&&existsSync(path)&&realpathSync(path)===path)return next(pathToFileURL(path).href,ctx);
    if(spec.endsWith('.json')){const actual=next(spec,{...ctx,importAttributes:{...ctx.importAttributes,type:'json'}});return {...actual,importAttributes:{type:'json'}};}
   }
  }
  return next(spec,ctx);
 }});
}
