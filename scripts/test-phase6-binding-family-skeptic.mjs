import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=resolve(process.argv[2]??fileURLToPath(new URL('..',import.meta.url)));
const {annotateSource}=await import(pathToFileURL(root+'/src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const p="import {subtle as s} from 'node:crypto';",q="s.digest('SHA-256',data)",g="globalThis.crypto.subtle.digest('SHA-256',data)";
const cases=[
 ['named',p+q,1],['named-type-only',"import type {subtle as s} from 'node:crypto';"+q,0],
 ['named-type-specifier',"import {type subtle as s} from 'node:crypto';"+q,0],
 ['namespace',"import * as c from 'node:crypto'; c.subtle.digest('SHA-256',data)",1],
 ['foreign',"import {subtle as s} from './crypto';"+q,0],
 ['local-shadow',p+"function f(s){"+q+"}",0],
 ['member-write',p+"s.digest=evil;"+q,0],
 ['namespace-write',"import * as c from 'node:crypto'; c.subtle.digest=evil; c.subtle.digest('SHA-256',data)",0],
 ['opaque-call',p+"opaque(s);"+q,0],['constructor-escape',p+"new Opaque(s);"+q,0],
 ['tagged-template-escape',p+"tag`${s}`;"+q,0],
 ['holder-escape',p+"const o={s};"+q,0],['array-escape',p+"const a=[s];"+q,0],
 ['prototype-mutation',p+"Object.setPrototypeOf(s,foreign);"+q,0],
 ['conditional-escape',p+"opaque(flag?s:other);"+q,0],['logical-escape',p+"opaque(flag&&s);"+q,0],
 ['nullish-escape',p+"opaque(other??s);"+q,0],['comma-escape',p+"opaque((x,s));"+q,0],
 ['yield-escape',p+"function* f(){yield s;}"+q,0],
 ['eval',p+"eval(code);"+q,0],['optional-eval',p+"eval?.(code);"+q,0],
 ['script-const-global',"const globalThis={crypto:fake};"+g,0],['script-var-global',"var globalThis={crypto:fake};"+g,0],
 ['script-destruct-global',"const {globalThis}=foreign;"+g,0],
 ['script-fn-global',"function globalThis(){};"+g,0],
 ['function-param-global',"function f(globalThis){"+g+"}",0],
 ['block-global',"{let globalThis=foreign;"+g+"} "+g,1],
 ['public-global',g,1],['module-global',"export {};const globalThis=foreign;"+g,0],
 ['dynamic-with',"with(other){"+g+"}",0,'main.js'],
 ['dynamic-eval-global',"eval(code);"+g,0],
 ['require-shadow',"function f(require){const c=require('node:crypto');c.subtle.digest('SHA-256',data)}",0],
 ['require-optional',"const c=require?.('node:crypto');c.subtle.digest('SHA-256',data)",0],
 ['require-mjs',"const c=require('node:crypto');c.subtle.digest('SHA-256',data)",0,'main.mjs'],
 ['require-cjs',"const c=require('node:crypto');c.subtle.digest('SHA-256',data)",1,'main.cjs'],
 ['export-subtle',p+"export {s};"+q,0],
 ['historical-webcrypto',"import {webcrypto as c} from 'node:crypto';c.subtle.digest('SHA-256',data)",1],
];
const rows=[];
for(const [id,src,want,path='main.ts'] of cases){
 const r=annotateSource(src,path,scanText(src,path));
 const got=r.findings.filter(f=>f.dataFlow?.resolvedCallee==='webcrypto.subtle.digest'&&f.rule.name==='SHA-256').map(f=>({line:f.line,column:f.column}));
 rows.push({id,want,got,pass:got.length===want,status:r.status});
}
for(const [id,files] of Object.entries({projectScriptGlobal:{'a.ts':"const globalThis=foreign;"+g,'b.ts':g},projectModuleGlobal:{'a.ts':"export {};const globalThis=foreign;"+g,'b.ts':g}})){
 const r=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const got=r.files.flatMap(f=>f.findings.filter(x=>x.dataFlow?.resolvedCallee==='webcrypto.subtle.digest').map(x=>f.path));
 rows.push({id,want:['b.ts'],got,pass:got.length===1&&got[0]==='b.ts',status:r.files.map(f=>f.status)});
}
console.log(JSON.stringify({rows,pass:rows.filter(x=>x.pass).length,total:rows.length}));
process.exitCode=rows.some(x=>!x.pass)?1:0;
