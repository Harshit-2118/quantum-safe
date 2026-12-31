/** Source-first inert counterexamples; no target module is imported/executed.
 * Each target has an independent immutable lexical randomBytes sentinel. */
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {writeFileSync} from 'node:fs';
const [rootPath,output,selection='all']=process.argv.slice(2),root=resolve(rootPath);
const load=m=>import(pathToFileURL(resolve(root,'src/lib',m)));
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject}=await load('javascript-project.ts');
const sha=x=>createHash('sha256').update(x).digest('hex');
const cases=[];
const mark='/*target*/',end='/*end*/',smark='/*sentinel*/',send='/*sentinel-end*/';
const head=`import {hash as builtin,randomBytes as entropy} from 'node:crypto';\nconst p=globalThis.payload;\nconst local=(...args)=>'preview';\n${smark}entropy(7)${send};\n`;
const add=(id,expected,body,files={},ext='js',prefix=head)=>cases.push({id,expected,target:'main.'+ext,files:{...files,['main.'+ext]:prefix+body}});
const op=`${mark}chosen('sha256',p)${end}`;
const table="const tbl={safe:builtin, preview:local};\n";
const facadeHead=`import {supplied as chosen} from './facade.js'; import {randomBytes as entropy} from 'node:crypto'; const p=globalThis.payload; ${smark}entropy(7)${send};\n`;
add('facade-executable-statement',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export const supplied=primitive; globalThis.modify()`},'js',facadeHead);
add('facade-missing-runtime-import',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; import {aux} from './missing.js'; export const supplied=primitive;`},'js',facadeHead);
add('facade-sibling-side-effect',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; import {aux} from './side.js'; export const supplied=primitive;`,'side.js':`export const aux=globalThis.modify()`},'js',facadeHead);
add('facade-late-lexical-tdz',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export const supplied=other; const other=primitive;`},'js',facadeHead);
add('facade-hoisted-import',true,op+';',{'facade.js':`export const supplied=primitive; import {hash as primitive} from 'node:crypto';`},'js',facadeHead);
add('facade-named-export-before-const',true,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export {sel as supplied}; const sel=primitive;`},'js',facadeHead);
add('facade-two-export-collision',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export const supplied=primitive; export {primitive as supplied};`},'js',facadeHead);
add('facade-case-collision',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export const supplied=primitive;`,'Facade.js':`export const supplied=()=>false;`},'js',facadeHead);
add('facade-emitted-collision',false,op+';',{'facade.js':`import {hash as primitive} from 'node:crypto'; export const supplied=primitive;`,'facade.ts':`export const supplied=()=>false;`},'js',facadeHead);
const tsHead=facadeHead.replace('./facade.js','./facade.ts');
add('ts-facade-erased-binding',false,op+';',{'facade.ts':`import type {hash as primitive} from 'node:crypto'; export const supplied=primitive;`},'ts',tsHead);
add('ts-facade-type-assertion',true,op+';',{'facade.ts':`import {hash as primitive} from 'node:crypto'; export const supplied=(primitive as typeof primitive);`},'ts',tsHead);
add('ts-facade-erased-edge',true,op+';',{'facade.ts':`import {hash as primitive} from 'node:crypto'; import type {Hidden} from './missing.ts'; export const supplied=primitive;`},'ts',tsHead);
add('table-object-assign',false,table+`Object.assign(tbl,{safe:local}); const chosen=tbl.safe; ${op};`);
add('table-reflect-set',false,table+`Reflect.set(tbl,'safe',local); const chosen=tbl.safe; ${op};`);
add('table-dynamic-destructure',false,table+`const { [globalThis.key]:chosen }=tbl; ${op};`);
add('table-foreign-destructure',false,`const {safe:chosen}={safe:local,preview:builtin}; ${op};`);
add('table-fallback-default',false,`const {safe:chosen=local}={preview:builtin}; ${op};`);
add('table-prototype-getter',false,`const tbl={preview:builtin}; Object.setPrototypeOf(tbl,{get safe(){return globalThis.dynamic}});const chosen=tbl.safe;${op};`);
add('table-closure-escape',false,table+`globalThis.run(()=>tbl); const chosen=tbl.safe; ${op};`);
add('table-mutation-after-capture',true,table+`const chosen=tbl.safe; globalThis.mutate(tbl); ${op};`);
add('table-shadowed-const',false,`const tbl={safe:builtin,preview:local}; {const tbl={safe:local};const chosen=tbl.safe;${op};}`);
const span=(s,a,b)=>{const i=s.indexOf(a)+a.length,j=s.indexOf(b,i);if(i<a.length||j<i)throw Error('marker');return {start:[...s.slice(0,i)].length,end:[...s.slice(0,j)].length};};
const at=(s,l,c)=>{const starts=[0];for(const m of s.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);return [...s.slice(0,(starts[l-1]??NaN)+c-1)].length;};
const truthSha=sha(JSON.stringify(cases));
const sel=new Set(selection.split(','));const out=[];
for(const c of cases.filter(c=>selection==='all'||sel.has(c.id))){
 const src=c.files[c.target],t=span(src,mark,end),s=span(src,smark,send),inputs=Object.entries(c.files).map(([path,source],i)=>({id:c.id+'-'+i,group:c.id,path,source}));
 let r;
 try{r=await collectRecoveryFacts(inputs,{mode:'project'});}catch(e){
  // Case-fold duplicate paths are whole-request invalid, not a valid
  // negative with a project sentinel. Verify isolated sentinel on the
  // unchanged main bytes separately, preserving the first exception.
  if(c.id!=='facade-case-collision'||e.message!=='duplicate-path')throw e;
  const single=await collectRecoveryFacts(inputs.filter(x=>x.path===c.target),{mode:'isolated'}),facts=single.files[0]?.facts??[];
  const sentinel=facts.filter(x=>x.start===s.start&&x.end===s.end&&x.family==='CSPRNG'&&x.operation==='randomness'&&x.provider==='node:crypto'&&x.evidenceTier==='source-only').length;
  const overlapping=facts.filter(x=>x.start<t.end&&x.end>t.start&&x.origin==='call').length;
  out.push({id:c.id,truthDigest:truthSha,sourceDigest:sha(JSON.stringify(c.files)),expected:false,target:0,sentinel,bad:overlapping,ordinaryDefinite:0,status:'project-rejected-duplicate-path',reportDigest:sha(JSON.stringify(single)),restrictedDigest:sha(JSON.stringify(restrictRecoveryReport(single))),state:sentinel===1&&!overlapping?'pass':'fail',sentinelScope:'isolated unchanged main only'});continue;
 }
 const f=r.files.find(f=>f.path===c.target),fs=f?.facts??[];
 const exact=(q,g,family,operation,role)=>q.start===g.start&&q.end===g.end&&q.provider==='node:crypto'&&q.family===family&&q.operation===operation&&q.role===role&&q.origin==='call'&&q.evidenceTier==='source-only';
 const target=fs.filter(q=>exact(q,t,'SHA-256','digest','digest')).length,sentinel=fs.filter(q=>exact(q,s,'CSPRNG','randomness','generation')).length;
 const overlapping=fs.filter(q=>q.start<t.end&&q.end>t.start&&q.origin==='call');
 const ordinary=annotateJavaScriptProject(inputs.map(e=>({...e,findings:scanText(e.source,e.path)}))),of=ordinary.files.find(f=>f.path===c.target);
 const definite=(of?.boundSourceSites??[]).filter(q=>{const x=at(src,q.line,q.column);const callee=of.findings[q.ordinal-1]?.dataFlow?.resolvedCallee??'';return x>=t.start&&x<t.end&&/^(?:node:crypto|crypto\.|webcrypto\.)/.test(callee)}).length;
 const bad=c.expected?overlapping.filter(q=>!exact(q,t,'SHA-256','digest','digest')&&!(q.start===t.start&&q.end===t.end&&q.family==='Digest API'&&q.provider==='node:crypto'&&q.operation==='digest')).length:overlapping.length;
 const pass=sentinel===1&&(c.expected?target===1&&bad===0:bad===0&&definite===0);
 out.push({id:c.id,truthDigest:truthSha,sourceDigest:sha(JSON.stringify(c.files)),expected:c.expected,target,sentinel,bad,ordinaryDefinite:definite,status:f?.status??'absent',reportDigest:sha(JSON.stringify(r)),restrictedDigest:sha(JSON.stringify(restrictRecoveryReport(r))),state:pass?'pass':c.expected?'fail':'fail'});
}
if(!out.length)throw Error('empty selection');
writeFileSync(output,out.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});console.log(JSON.stringify({truthSha,cases:out.length,pass:out.filter(x=>x.state==='pass').length,positive:out.filter(x=>x.expected).length,exact:out.filter(x=>x.expected&&x.target===1).length,adverse:out.filter(x=>!x.expected).length,unsafe:out.filter(x=>!x.expected&&(x.bad||x.ordinaryDefinite)).length,sentinel:out.filter(x=>x.sentinel===1).length}));if(out.some(x=>x.state!=='pass'))process.exitCode=1;
