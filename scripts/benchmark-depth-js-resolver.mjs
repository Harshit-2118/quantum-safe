// Pure resolver only; no parser, scanned source, or filesystem module loading.
import {performance} from 'node:perf_hooks';
import {resolve} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const {JavaScriptProjectResolver}=await import(pathToFileURL(resolve(root,'src/lib/javascript-project-resolver.ts')).href);
const paths=['main.mts',...Array.from({length:32},(_,i)=>'dep'+i+'.mts')];
const queries=Array.from({length:64},(_,i)=>'./dep'+i+'.mjs');
const run=()=>{
 const start=performance.now();let resolved=0,missing=0;
 for(let n=0;n<100;n++){
  const resolver=new JavaScriptProjectResolver(paths);
  for(const query of queries){const r=resolver.resolve('main.mts',query);if(r.status==='resolved')resolved++;else if(r.status==='missing')missing++;}
 }
 if(resolved!==3200||missing!==3200)throw Error('unexpected resolver result');
 return performance.now()-start;
};
run();const times=Array.from({length:5},run);const sorted=[...times].sort((a,b)=>a-b);
console.log(JSON.stringify({version:'pure-js-path-resolution-matched-v1',runtime:process.version,queriesPerRep:6400,warmups:1,repetitions:5,timesMs:times.map(v=>Number(v.toFixed(3))),medianMs:Number(sorted[2].toFixed(3)),scope:'Pure path resolver construction + query only; no parser semantics, no runtime claims.'}));
