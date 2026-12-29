import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const main="import c from './bridge.js'; c.createHash('sha256');";
const named="import {h} from './bridge.js'; h('sha256');";
const def="import c from 'node:crypto'; export default c;";
const forward="export {createHash as h} from 'node:crypto';";
const mutator="import c from 'node:crypto'; c.createHash=foreign; export const other=1;";
const pure="export {randomUUID as other} from 'node:crypto';";
const tests=[
 ['JPU01-sibling-import-executable',main,{'bridge.js':"import {other} from './mutator.js';"+def,'mutator.js':mutator},0],
 ['JPU02-sibling-export-executable',main,{'bridge.js':"export {other} from './mutator.js';"+def,'mutator.js':mutator},0],
 ['JPU03-sibling-unresolved-local',main,{'bridge.js':"import {other} from './missing.js';"+def},0],
 ['JPU04-sibling-unresolved-external',main,{'bridge.js':"import {other} from 'unknown';"+def},0],
 ['JPU05-sibling-pure-admitted',main,{'bridge.js':"import {other} from './helper.js';"+def,'helper.js':pure},1],
 ['JPU06-sibling-pure-public',main,{'bridge.js':"import {promisify} from 'node:util';"+def},1],
 ['JPU07-sibling-export-pure',main,{'bridge.js':"export {other} from './helper.js';"+def,'helper.js':pure},1],
 // Type-only imports are erased in TypeScript, but invalid in JavaScript.
 ['JPU08-sibling-typeonly',main.replace('bridge.js','bridge.ts'),{'bridge.ts':"import type {Other} from './missing';"+def},1,'typescript'],
 ['JPU08-invalid-js',main,{'bridge.js':"import type {Other} from './missing';"+def},0],
 ['JPU09-sideeffect-only-refused',main,{'bridge.js':"import './helper.js';"+def,'helper.js':pure},0],
 ['JPU10-named-sibling-executable',named,{'bridge.js':"import {other} from './mutator.js';"+forward,'mutator.js':mutator},0],
 ['JPU11-named-sibling-pure',named,{'bridge.js':"import {other} from './helper.js';"+forward,'helper.js':pure},1],
 ['JPU12-sibling-cycle',main,{'bridge.js':"import {other} from './cycle.js';"+def,'cycle.js':"export {default as other} from './bridge.js';"},0],
 ['JPU13-sibling-nul-path',main,{'bridge.js':"import {other} from './bad\\u0000.js';"+def,'bad\u0000.js':pure},0],
 ['JPU14-sibling-nested-executable',main,{'bridge.js':"import {other} from './helper.js';"+def,'helper.js':"export {other} from './mutator.js';",'mutator.js':mutator},0],
 ['JPU15-stale-replay',main,{'bridge.js':def},1],
];
const rows=tests.map(([id,source,files,n,language='javascript'])=>{const r=scan(source,language,{modulePath:language==='typescript'?'main.ts':'main.js',moduleSources:new Map(Object.entries(files))});try{assert.equal(r.facts.length,n);for(const f of r.facts){assert.equal(f.provider,'node:crypto');assert.equal(f.evidenceTier,'source-only');}return{id,status:'pass',count:r.facts.length};}catch{return{id,status:'fail',count:r.facts.length};}});
console.log(JSON.stringify({tests:rows,passed:rows.filter(r=>r.status==='pass').length,total:rows.length}));
process.exitCode=rows.some(r=>r.status==='fail')?1:0;
