import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]);const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await get('scanner.ts'),{annotateJavaScriptProject}=await get('javascript-project.ts');
const {analyzeVirtualTypeScriptProject:inspect}=await get('typescript-virtual-project.mjs');
const control={
 positive:{'main.ts':"import {createHash as c} from 'node:crypto'; c('sha256');"},
 localStub:{'main.ts':"import {createHash as c} from './factory';c('sha256');",'factory.d.ts':"export declare function createHash(alg:string):unknown;"},
 localImplemented:{'main.ts':"import {createHash as c} from './factory';c('sha256');",'factory.ts':"export function createHash(alg:string){return alg;}"},
 unknownExternal:{'main.ts':"import {createHash as c} from 'unknown-crypto-lib';c('sha256');"}
};
const observed={};
for(const [name,files] of Object.entries(control)){
 const rows=Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const result=annotateJavaScriptProject(rows,false,{});
 const typed=inspect({version:1,files:[...Object.entries(files).map(([path,source])=>({path,source})),{path:'tsconfig.json',source:'{"compilerOptions":{"lib":["es5"]}}'}],config:'tsconfig.json',generatedPairs:[]});
 const facts=result.files.flatMap(f=>f.findings.filter(x=>x.dataFlow).map(x=>({family:x.dataFlow.algorithm,owner:x.dataFlow.resolvedCallee})));
 observed[name]={parsed:result.files.every(f=>f.status==='parsed'),facts,projectReasons:result.issues.map(x=>x.reason),checkerStatus:typed.status,checkerCalls:typed.files.find(x=>x.ordinal===1)?.checkerFacts.filter(x=>x.kind==='call').map(x=>({authority:x.authority,declaration:x.declaration}))??[],sourceDigests:Object.values(files).map(s=>createHash('sha256').update(s).digest('hex'))};
}
const positive=observed.positive.facts.length===1&&observed.positive.facts[0].family==='SHA-256'&&observed.positive.facts[0].owner==='node:crypto.createHash';
const negative=['localStub','localImplemented','unknownExternal'].every(n=>observed[n].facts.length===0);
const known=observed.localStub.checkerCalls.some(x=>x.declaration==='ambient-only'||x.authority==='type-only'||x.authority==='ambient-only');
const ok=positive&&negative&&known;
console.log(JSON.stringify({suite:'closure-library-stubs',results:[{id:'02-25-local',state:ok?'pass':'fail',expected:'real builtin bound, local declaration or implementation and unknown package not bound; actual checker distinguishes ambient evidence',observed,externalVersionContract:'unavailable'}]}));
process.exitCode=ok?0:1;
