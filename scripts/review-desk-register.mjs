// Local native Node type-strip test resolver. No analyzer or validation adapters.
import {registerHooks} from "node:module";
import {existsSync,realpathSync} from "node:fs";
import {resolve,dirname,relative,sep,isAbsolute} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const root=realpathSync(fileURLToPath(new URL("../",import.meta.url)));
function scoped(path){
 const rel=relative(root,path);
 return !isAbsolute(rel)&&!rel.startsWith(".."+sep)&&/^(src|scripts)[/\\]/.test(rel);
}
registerHooks({resolve(spec,context,next){
 if(context.parentURL?.startsWith("file:")&&spec.startsWith(".")&&!/\.[a-z]+$/i.test(spec)){
  const parent=fileURLToPath(context.parentURL);
  const path=resolve(dirname(parent),spec+".ts");
  if(scoped(parent)&&scoped(path)&&existsSync(path)&&realpathSync(path)===path)return next(pathToFileURL(path).href,context);
 }
 return next(spec,context);
}});
