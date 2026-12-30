// Supplemental adapter for original matrix. CJS createRequire must retain normal
// Node require resolution to the installed local parser; no product changes.
import {registerHooks} from 'node:module';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {resolve,relative,sep,isAbsolute} from 'node:path';
import {existsSync,realpathSync} from 'node:fs';
const root=realpathSync(process.env.QS_PHASE1_SOURCE_ROOT);
registerHooks({resolve(spec,ctx,next){
 if (ctx.parentURL?.startsWith('file:')) {
   const parent=fileURLToPath(ctx.parentURL);
   const rel=relative(root,parent);
   if (!isAbsolute(rel)&&!rel.startsWith('..'+sep)&&/^(src|scripts)[/\\]/.test(rel)) {
     if(spec.startsWith('.')&&!/\.[a-z]+$/i.test(spec)){
       const p=resolve(parent,'..',spec+'.ts');
       if(existsSync(p)&&realpathSync(p)===p)return next(pathToFileURL(p).href,ctx);
     }
   }
 }
 return next(spec,ctx);
}});
