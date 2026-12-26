import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const project=(source,files,path='main.js',profile=false)=>scan(source,'javascript',{modulePath:path,moduleSources:new Map(Object.entries(files)),profile});
const basic="import {h} from './bridge.js'; h('sha256');";
const publicHash="export {createHash as h} from 'node:crypto';";
const results=[];
function check(id,f){try{const observed=f();results.push({id,status:'pass',...(observed?{observed}:{})});}catch(e){results.push({id,status:'fail',reason:String(e.message).slice(0,180)});}}
function fact(r,n,family='SHA-256'){assert.equal(r.facts.length,n);for(const x of r.facts){assert.equal(x.provider,'node:crypto');assert.equal(x.family,family);assert.equal(x.evidenceTier,'source-only');}}
check('JG01-default-namespace-reexport',()=>{fact(project("import c from './bridge.js'; c.createHash('sha256');",{'bridge.js':"export {default} from 'node:crypto';"}),1)});
check('JG02-default-import-export',()=>{fact(project("import c from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; export default c;"}),1)});
check('JG03-default-import-named-export',()=>{fact(project("import {c} from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; export {c};"}),1)});
check('JG04-namespace-export',()=>{fact(project("import {c} from './bridge.js'; c.createHash('sha256');",{'bridge.js':"export * as c from 'node:crypto';"}),1)});
check('JG05-namespace-import-reexport',()=>{fact(project("import {c} from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import * as c from 'node:crypto'; export {c};"}),1)});
check('JG06-named-default-alias',()=>{fact(project("import h from './bridge.js'; h('sha256');",{'bridge.js':"export {createHash as default} from 'node:crypto';"}),1)});
check('JG07-default-foreign',()=>{fact(project("import c from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import c from 'foreign'; export default c;"}),0)});
check('JG08-default-executable-refused',()=>{fact(project("import c from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; mutate(c); export default c;"}),0)});
check('JG09-default-call-refused',()=>{fact(project("import c from './bridge.js'; c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; export default make(c);"}),0)});
check('JG10-bare-star-refused',()=>{fact(project(basic,{'bridge.js':"export * from 'node:crypto';"}),0)});
check('JG11-type-only-reexport',()=>{fact(project(basic,{'bridge.js':"export type {createHash as h} from 'node:crypto';"}),0)});
check('JG12-duplicate-name',()=>{fact(project(basic,{'bridge.js':publicHash+"export {createHmac as h} from 'node:crypto';"}),0)});
check('JG13-moved-root-parity',()=>{const a=project(basic,{'bridge.js':publicHash}); const b=project(basic,{'moved/bridge.js':publicHash},'moved/main.js');fact(a,1);assert.deepEqual(a,b);});
check('JG14-missing-root',()=>{fact(project(basic,{'elsewhere/bridge.js':publicHash}),0)});
check('JG15-no-filesystem-resolution',()=>{fact(project(basic,{}),0)});
check('JG16-namespace-opaque-escape',()=>{fact(project("import c from './bridge.js'; opaque(c); c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; export default c;"}),0)});
check('JG17-namespace-captured-before-mutation',()=>{fact(project("import c from './bridge.js'; const h=c.createHash; c.createHash=evil; h('sha256');",{'bridge.js':"import c from 'node:crypto'; export default c;"}),1)});
check('JG18-namespace-after-mutation',()=>{fact(project("import c from './bridge.js'; c.createHash=evil; c.createHash('sha256');",{'bridge.js':"import c from 'node:crypto'; export default c;"}),0)});
const repeated="import {h} from './bridge.js';"+Array.from({length:100},()=>"h('sha256');").join('');
const chain={'bridge.js':"export {g as h} from './second.js';",'second.js':"export {createHash as g} from 'node:crypto';"};
check('JG19-repeat-memo',()=>{const r=project(repeated,chain,'main.js',true);fact(r,100);assert.equal(r.analysis.reexportParses,2);assert.equal(r.analysis.reexportResolutions,1);assert.ok(r.analysis.reexportMemoHits>=99);return r.analysis;});
check('JG20-fresh-parity',()=>{const a=project(repeated,chain,'main.js',true),b=project(repeated,chain,'main.js',true);assert.deepEqual(a,b);fact(a,100);return {facts:a.facts.length,...a.analysis};});
check('JG21-changed-module-invalidates',()=>{const a=project(repeated,chain,'main.js',true);const b=project(repeated,{...chain,'second.js':"export {createHash as g} from 'foreign';"},'main.js',true);fact(a,100);fact(b,0);assert.equal(b.analysis.reexportParses,2);return b.analysis;});
check('JG22-malformed-memo',()=>{const r=project(repeated,{'bridge.js':"export {createHash from 'node:crypto';"},'main.js',true);fact(r,0);assert.equal(r.analysis.reexportParses,1);assert.equal(r.analysis.reexportResolutions,1);assert.ok(r.analysis.reexportMemoHits>=99);return r.analysis;});
check('JG23-cycle-memo',()=>{const r=project(repeated,{'bridge.js':"export {g as h} from './second.js';",'second.js':"export {h as g} from './bridge.js';"},'main.js',true);fact(r,0);assert.equal(r.analysis.reexportParses,2);assert.equal(r.analysis.reexportResolutions,1);return r.analysis;});
check('JG24-fanout-admitted',()=>{const files={},source=[];for(let i=0;i<80;i++){files['f'+i+'.js']=publicHash;source.push("import {h as h"+i+"} from './f"+i+".js'; h"+i+"('sha256');");}const r=project(source.join(''),files,'main.js',true);fact(r,80);assert.equal(r.analysis.reexportParses,80);return r.analysis;});
check('JG25-fanout-cap',()=>{const files={};for(let i=0;i<129;i++)files['f'+i+'.js']=publicHash;const r=project("import {h} from './f0.js'; h('sha256');",files,'main.js',true);fact(r,0);assert.equal(r.analysis.reexportParses,0);return r.analysis;});
check('JG26-depth-cap',()=>{const files={};for(let i=0;i<9;i++)files['f'+i+'.js']=i===8?publicHash:"export {h} from './f"+(i+1)+".js';";const r=project("import {h} from './f0.js'; h('sha256');",files,'main.js',true);fact(r,0);assert.ok(r.analysis.reexportParses<=8);return r.analysis;});
check('JG27-declaration-refused',()=>{const r=project("import {h} from './f.d.ts'; h('sha256');",{'f.d.ts':publicHash},'main.js',true);fact(r,0);assert.equal(r.analysis.reexportParses,0);return r.analysis;});
check('JG28-profile-is-opt-in',()=>{const a=project(basic,{'bridge.js':publicHash});assert.ok(!Object.hasOwn(a,'analysis'));fact(a,1)});
const bridgeCall="import {h} from './bridge'; h('sha256');";
for(const [id,src,map,expected] of [
 ['ts-no-extension',bridgeCall,{'bridge.ts':publicHash},1],
 ['ts-js-substitution',basic,{'bridge.ts':publicHash},1],
 ['ts-ambiguous-js',basic,{'bridge.ts':publicHash,'bridge.js':publicHash},0],
 ['ts-declaration-collision',bridgeCall,{'bridge.ts':publicHash,'bridge.d.ts':publicHash},0],
 ['ts-case-collision',bridgeCall,{'bridge.ts':publicHash,'Bridge.ts':publicHash},0],
 ['ts-type-only',bridgeCall,{'bridge.ts':"export type {createHash as h} from 'crypto';"},0],
 ['ts-js-cycle',basic,{'bridge.ts':"export {h} from './bridge.js';"},0],
 ['ts-impure',basic,{'bridge.ts':publicHash+" sideEffect();"},0],
 ['uuid-optional',"import {randomUUID as id} from 'crypto';id?.();",{},1],
 ['uuid-local',"const id=undefined;id?.();",{},0],
 ['uuid-shadow',"import {randomUUID as id} from 'crypto';function f(id){id?.();}",{},0],
 ['optional-factory',"import {createHash as h} from 'crypto';h?.('sha256');",{},0]
])check(id,()=>{fact(scan(src,'typescript',{modulePath:'main.ts',moduleSources:new Map(Object.entries(map))}),expected,id==='uuid-optional'?'CSPRNG':'SHA-256');});
console.log(JSON.stringify({tests:results,passed:results.filter(x=>x.status==='pass').length,total:results.length}));
process.exitCode=results.some(x=>x.status==='fail')?1:0;
