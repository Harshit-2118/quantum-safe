// LOCAL TEST LOADER ONLY. Node strips TS, actual Web APIs and scanner logic.
// Optional explicit offline TS kit path; Next shim is only for historical direct
// route/Request test entry points, never a native framework test claim.
import {registerHooks} from 'node:module';
import {existsSync,realpathSync,readFileSync} from 'node:fs';
import {resolve,dirname,relative,sep,isAbsolute} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
const root=realpathSync(process.env.PHASE1_SOURCE_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const within=p=>{const r=relative(root,p);return !isAbsolute(r)&&!r.startsWith('..'+sep)&&/^(src|scripts)[/\\]/.test(r)};
const shim='data:text/javascript,'+encodeURIComponent('export const NextRequest=globalThis.Request; export const NextResponse=globalThis.Response;');
registerHooks({resolve(spec,ctx,next){
 if(ctx.parentURL?.startsWith('file:')&&within(fileURLToPath(ctx.parentURL))){
  if(spec==='next/server')return next(shim,ctx);
  if(spec==='typescript'&&process.env.PHASE1_TYPESCRIPT)return next(pathToFileURL(resolve(process.env.PHASE1_TYPESCRIPT)).href,ctx);
  const p=spec.startsWith('@/')?resolve(root,'src',spec.slice(2)):spec.startsWith('.')?resolve(dirname(fileURLToPath(ctx.parentURL)),spec):null;
  if(p&&within(p))for(const c of [p,p+'.ts',p+'.tsx',p+'.mjs',resolve(p,'index.ts')])if(within(c)&&existsSync(c)&&realpathSync(c)===c)return next(pathToFileURL(c).href,ctx);
 }
 return next(spec,ctx);
},load(url,ctx,next){
 if(url.startsWith('file:')&&url.endsWith('.json')&&within(fileURLToPath(url)))
  return {format:'module',shortCircuit:true,source:'export default '+JSON.stringify(JSON.parse(readFileSync(fileURLToPath(url),'utf8')))+';'};
 return next(url,ctx);
}});
