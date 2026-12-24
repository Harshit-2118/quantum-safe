/** Post-exposure general controls, never part of first-look credit. */
import {fileURLToPath,pathToFileURL} from 'node:url';import {resolve,join} from 'node:path';import {deepStrictEqual} from 'node:assert';
const root=resolve(process.env.XXL_JS_ROOT??fileURLToPath(new URL('../',import.meta.url)));const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);const {scanText}=await get('scanner.ts'),{annotateJavaScriptProject}=await get('javascript-project.ts');
const P='import {createHash as h} from "node:crypto";';
const cases=[
 ['POST-JS-ARR-01',P+'const [a]=["sha512"] as const; h(a);',['SHA-512']],
 ['POST-JS-OBJ-01',P+'const {name:n}={name:"sha256"} as const; h(n);',['SHA-256']],
 ['POST-JS-ARR-02',P+'const [first,second]=["sha1","sha384"];h(second);',['SHA-384']],
 ['POST-JS-ARR-03',P+'const [,second]=["sha1","sha256"];h(second);',['SHA-256']],
 ['POST-JS-OBJ-02',P+'const {candidate}={candidate:"sha384",other:"unused"};h(candidate);',['SHA-384']],
 ['POST-JS-ARR-REST',P+'const [...a]=["sha512"];h(a[0]);',[]],
 ['POST-JS-ARR-SPREAD',P+'const [a]=[...unknown,"sha512"];h(a);',[]],
 ['POST-JS-ARR-HOLE',P+'const [a]=[, "sha512"];h(a);',[]],
 ['POST-JS-ARR-DEFAULT',P+'const [a="sha384"]=["sha512"];h(a);',[]],
 ['POST-JS-ARR-ITERATOR',P+'Array.prototype[Symbol.iterator]=custom;const [a]=["sha512"];h(a);',[]],
 ['POST-JS-ARR-ALIAS-ITERATOR',P+'const base=Array;unknown(base);const [v]=["sha384"];h(v);',[]],
 ['POST-JS-OBJ-COMPUTED',P+'const {["name"]:n}={name:"sha256"};h(n);',[]],
 ['POST-JS-OBJ-GETTER',P+'const {name:n}={get name(){return "sha256"}};h(n);',[]],
 ['POST-JS-OBJ-SPREAD',P+'const {name:n}={...runtime,name:"sha256"};h(n);',[]],
 ['POST-JS-OBJ-PROTO',P+'const {name:n}={__proto__:runtime,name:"sha256"};h(n);',[]],
 ['POST-JS-OBJ-DUP',P+'const {name:n}={name:"sha256",name:"sha384"};h(n);',[]],
 ['POST-JS-OBJ-WRITTEN',P+'let {name:n}={name:"sha256"};n=runtime;h(n);',[]],
 ['POST-JS-OBJ-SHADOW',P+'const {name:n}={name:"sha256"};function f(n){h(n)}',[]],
 ['POST-JS-ARR-EVAL',P+'eval(runtime);const [n]=["sha256"];h(n);',[]],
 ['POST-JS-OBJ-UNKNOWN',P+'const {name:n}={name:runtime};h(n);',[]]
];
const rows=[];const run=(id,files,expected,options={})=>{let actual,state='pass';try{const r=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})),false,options);if(!r.files.every(f=>f.status==='parsed'))throw Error('parse');actual=r.files.flatMap(f=>f.findings.filter(x=>x.dataFlow).map(x=>x.dataFlow.algorithm)).sort();deepStrictEqual(actual,expected);}catch(e){state='fail';if(actual===undefined)actual=e.name;}rows.push({id,state,expected,actual});};
for(const [id,source,expected] of cases)run(id,{'entry.ts':source},expected);
const files={'main.ts':'import {digest} from "@local/helper";digest("sha512");','helper.ts':'export {createHash as digest} from "node:crypto";'};
run('POST-JS-ALIAS-ROOT',files,['SHA-512'],{rootTsconfig:'{"compilerOptions":{"baseUrl":".","paths":{"@local/*":["*"]}}}'});
run('POST-JS-ALIAS-NONE',files,[]);
run('POST-JS-ALIAS-ESCAPE',files,[],{rootTsconfig:'{"compilerOptions":{"baseUrl":".","paths":{"@local/*":["../*"]}}}'});
run('POST-JS-ALIAS-MULTIPLE',files,[],{rootTsconfig:'{"compilerOptions":{"paths":{"@local/*":["*","src/*"]}}}'});
run('POST-JS-ALIAS-DUP',files,[],{rootTsconfig:'{"compilerOptions":{"paths":{"@local/*":["src/*"],"@local/*":["*"]}}}'});
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(r=>r.state===s).length]));console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:0;
