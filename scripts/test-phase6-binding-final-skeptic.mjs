import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=resolve(process.argv[2]??fileURLToPath(new URL('..',import.meta.url)));
const {annotateSource}=await import(pathToFileURL(root+'/src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const prefix="import c from 'node:crypto'; ";
const h="const {['createHash']:h}=c; ";
const nativeCall="h('sha256')";
const legacyCall="c.createHash('sha256')";
const cases=[];
for(const [id,pre,post,want] of [
 ['throw','try{throw c}catch(e){e.createHash=local}; ','',0],
 ['throw-unrelated','try{throw other}catch(e){e.createHash=local}; ','',1],
 ['dynamic-member','c[unknown].createHash=local; ','',0],
 ['dynamic-member-unrelated','other[unknown].createHash=local; ','',1],
 ['indirect-eval-before','(0,eval)(code); ','',0],
 ['indirect-eval-after','','; (0,eval)(code)',0],
 ['comma-unrelated','(0,other)(code); ','',1],
]){
 cases.push({id:'computed-'+id,source:prefix+pre+h+nativeCall+post,want,anchor:nativeCall});
 cases.push({id:'direct-'+id,source:prefix+pre+legacyCall+post,want,anchor:legacyCall});
}
for(const [id,value,want] of [['await','c',0],['await-unrelated','other',1]]){
 cases.push({id:'computed-'+id,source:prefix+"async function run(){opaque(await "+value+"); "+h+nativeCall+"}; run()",want,anchor:nativeCall});
 cases.push({id:'direct-'+id,source:prefix+"async function run(){opaque(await "+value+"); "+legacyCall+"}; run()",want,anchor:legacyCall});
}
for(const [id,middle,want] of [['eval-before','(0,eval)(code); ',0],['unrelated-before','(0,other)(code); ',1]]){
 const source="import {createHash as h} from 'node:crypto'; const d={key:h}; "+middle+"d.key('sha256')";
 cases.push({id:'callable-object-'+id,source,want,anchor:"d.key('sha256')"});
 const files={'lib.cjs':"const c=require('crypto'); exports.h=c.createHash;",'main.cjs':"const a=require('./lib.cjs'); "+middle+"a.h('sha256')"};
 cases.push({id:'cjs-'+id,files,want,anchor:"a.h('sha256')"});
}
const rows=[];
for(const c of cases){
 const files=c.files??{'main.ts':c.source},input=Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const r=c.files?annotateJavaScriptProject(input):{files:input.map(f=>({...annotateSource(f.source,f.path,f.findings),path:f.path}))};
 const got=r.files.flatMap(f=>f.findings.flatMap((x,i)=>x.dataFlow?[{path:f.path,callee:x.dataFlow.resolvedCallee,rule:x.rule.name,anchor:f.boundSourceSites?.find(a=>a.ordinal===i+1)}]:[]));
 const path=Object.keys(files).find(x=>x.startsWith('main.')),src=files[path],start=src.indexOf(c.anchor),before=src.slice(0,start).split(/\r\n|\n|\r/);
 const expected={line:before.length,column:before.at(-1).length+1};
 const pass=got.length===c.want&&got.every(x=>x.path===path&&x.callee==='node:crypto.createHash'&&x.rule==='SHA-256'&&x.anchor?.line===expected.line&&x.anchor?.column===expected.column);
 rows.push({id:c.id,want:c.want,actual:got.length,pass,expected,...(got.length?{got}:{})});
}
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.pass).length,total:rows.length}));
process.exitCode=rows.every(r=>r.pass)?0:1;
