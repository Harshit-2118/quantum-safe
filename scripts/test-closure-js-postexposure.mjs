// Post-exposure general repairs; fixtures are authored inert source, not target execution.
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve,join} from 'node:path';
import {deepStrictEqual} from 'node:assert';
const root=resolve(process.env.XXL_JS_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await get('scanner.ts'),{annotateJavaScriptProject}=await get('javascript-project.ts');
const P='import {createHash as h} from "node:crypto";';
const tests=[
 ['JPOST-ARRAY-OWN',P+'const vals=["sha224","sha384"];h(vals[1]);',['SHA-384'],'main.js'],
 ['JPOST-TUPLE-OWN',P+'const vals=["sha512","sha1"] as const;h(vals[0]);',['SHA-512'],'main.ts'],
 ['JPOST-ARRAY-WRITE',P+'const vals=["sha384"];vals[0]=runtime;h(vals[0]);',[],'main.js'],
 ['JPOST-ARRAY-ESCAPE',P+'const vals=["sha384"];escape(vals);h(vals[0]);',[],'main.js'],
 ['JPOST-ARRAY-HOLE',P+'const vals=[, "sha384"];h(vals[1]);',[],'main.js'],
 ['JPOST-ARRAY-DYNAMIC',P+'const vals=["sha384"];h(vals[index]);',[],'main.js'],
 ['JPOST-ARRAY-OUTSIDE',P+'const vals=["sha384"];h(vals[3]);',[],'main.js'],
 ['JPOST-ARRAY-ALIAS',P+'const vals=["sha384"];const a=vals;h(a[0]);',[],'main.js'],
 ['JPOST-ARRAY-METHOD',P+'const vals=["sha384"];vals.push("sha1");h(vals[0]);',[],'main.js'],
 ['JPOST-TEMPLATE-DIRECT',P+'h(`sha${224}`);',['SHA-224'],'main.ts'],
 ['JPOST-TEMPLATE-ALIAS',P+'const n=384;h(`sha${n}`);',[],'main.ts'],
 ['JPOST-TEMPLATE-OBJECT',P+'h(`sha${runtime}`);',[],'main.ts'],
 ['JPOST-BOOL-TRUE',P+'const flag:boolean=true;const a=flag?"sha384":"sha512";h(a);',['SHA-384'],'main.ts'],
 ['JPOST-BOOL-FALSE',P+'const flag:boolean=false;h(flag?"sha384":"sha512");',['SHA-512'],'main.ts'],
 ['JPOST-BOOL-WRITE',P+'let flag=true;flag=runtime;h(flag?"sha384":"sha512");',[],'main.ts'],
 ['JPOST-BOOL-TYPE-ONLY',P+'const flag=runtime as true;h(flag?"sha384":"sha512");',[],'main.ts'],
 ['JPOST-BOOL-HOISTED',P+'f();const flag=true;function f(){h(flag?"sha384":"sha512")}',[],'main.ts'],
 ['JPOST-BOOL-SHADOW',P+'const flag=true;function f(flag){h(flag?"sha384":"sha512")}f(runtime);',[],'main.ts']
];
const rows=[];
for(const [id,source,expected,path] of tests){let actual,state='pass';try{const r=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}]);if(r.files.some(f=>f.status!=='parsed'))throw Error('parser-error');actual=r.files.flatMap(f=>f.findings.filter(v=>v.dataFlow).map(v=>v.rule.name)).sort();deepStrictEqual(actual,expected);}catch(e){state='fail';if(actual===undefined)actual={error:e.name};}rows.push({id,expected,actual,state});}
const counts={pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length};console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:0;
