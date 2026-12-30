/* Independent caller-ambiguity qualification controls, inert input only. */
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
const root=resolve(process.env.QS_PHASE1_SOURCE_ROOT||'.');
const schema=new (createRequire(root+'/package.json')('ajv'))().compile(JSON.parse(readFileSync(join(root,'schemas/inventory-1.13.schema.json'))));
const h="import {createHash as h} from 'node:crypto';\n";
const body="function run(fn){fn('sha512');}\n";
const cases=[
 ['unknown-second',h+body+'run(h);run(opaque);',true,1],
 ['unknown-first',h+body+'run(opaque);run(h);',true,1],
 ['known-local-function',h+body+'run(h);run(()=>0);',true,1],
 ['foreign-import',h+"import {createHash as other} from 'foreign';"+body+'run(h);run(other);',true,1],
 ['single-proven-caller',h+body+'run(h);',false,1],
 ['same-native-callee-two-callers',h+"import {createHash as other} from 'crypto';"+body+'run(h);run(other);',false,2],
 ['known-then-missing-selector',h+'function run(fn,a){fn(a);} run(h,"sha512");run(h,unknown);',true,1],
 ['unrelated-helper-unknown',h+body+'function separate(fn){fn("sha512")} separate(opaque);run(h);',false,1],
];
const rows=[],only=process.argv[2]?new Set(process.argv[2].split(',')):null;
const test=(id,fn)=>{if(only&&!only.has(id))return;try{const r=fn();rows.push({id,state:r.ok?'pass':'fail',...r});}catch(e){rows.push({id,state:'fail',error:e.name});}};
const matches=(r)=>r.files.flatMap(f=>f.findings.flatMap((x,i)=>x.rule.name==='SHA-512'&&x.dataFlow?.resolvedCallee==='node:crypto.createHash'?[{conditional:x.dataFlow.conditional,callers:f.boundCallerSites?.find(c=>c.ordinal===i+1)?.callers.length,anchor:Boolean(f.boundSourceSites?.find(a=>a.ordinal===i+1))}]:[]));
const native=files=>annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
for(const [id,source,conditional,callers] of cases)test(id,()=>{const m=matches(native({'entry.ts':source}));return{ok:m.length===1&&m[0].conditional===conditional&&m[0].callers===callers&&m[0].anchor,m};});
test('cross-module-unknown-caller',()=>{let m=matches(native({'entry.ts':h+"import {run} from './helper.ts';run(h);run(opaque);",'helper.ts':"export "+body}));return{ok:m.length===1&&m[0].conditional===true&&m[0].callers===1&&m[0].anchor,m};});
for(const [id,source,wanted] of [['ordinary-cli-unknown',h+body+'run(h);run(opaque);',true],['ordinary-cli-single',h+body+'run(h);',false]])test(id,()=>{const d=mkdtempSync(join(tmpdir(),'phase8-caller-'));try{
 writeFileSync(join(d,'entry.ts'),source);
 const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',process.env.QS_PHASE8_INSTALLED==='1'?'tsx':'./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',d,'--format','json'],{cwd:root,encoding:'utf8',timeout:90000,maxBuffer:8*1024*1024});
 const x=JSON.parse(p.stdout||'{}'),valid=schema(x),m=x.inventory?.filter(z=>z.algorithm==='SHA-512').flatMap(z=>z.locations.filter(l=>l.dataFlow?.resolvedCallee==='node:crypto.createHash').map(l=>({conditional:l.dataFlow.conditional})))||[];
 return{ok:valid&&p.status===0&&m.length===1&&m[0].conditional===wanted,exit:p.status,valid,m};
 }finally{rmSync(d,{recursive:true,force:true});}});
if(only&&only.size!==rows.length)throw Error('unknown case');
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));process.exitCode=rows.every(r=>r.state==='pass')?0:1;
