// Phase 7 post-exposure contrasts: exact ordinary anchors and parse admission.
// No target code or dependency is run. No original fixture is overwritten.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {annotateSource} from '../src/lib/source-context.ts';
const args=Object.fromEntries(process.argv.slice(2).reduce((a,v,i,x)=>i%2?a:[...a,[v,x[i+1]]],[]));
const wanted=args['--only']?new Set(args['--only'].split(',')):null;
const fixtures=[];
const add=(id,files,path,positive,issues=[],parseRejected=[])=>fixtures.push({id,files,path,positive,issues,parseRejected});
const one=(id,text,positive,ext='ts')=>add(id,{['entry.'+ext]:text},'entry.'+ext,positive);
const I="import provider from 'node:crypto'; ";
const N="import {createHash as h} from 'node:crypto'; ";
one('namespace-field',I+"const methods={doHash:provider.createHash};/*site*/methods.doHash('sha512');",true);
one('namespace-field-shadow',"import provider from 'foreign-owner'; const methods={doHash:provider.createHash};/*site*/methods.doHash('sha512');",false);
one('namespace-field-mutation',I+"provider.createHash=foreign;const methods={doHash:provider.createHash};/*site*/methods.doHash('sha512');",false);
one('namespace-field-escape',I+"opaque(provider);const methods={doHash:provider.createHash};/*site*/methods.doHash('sha512');",false);
one('namespace-field-alias-write',I+"const methods={doHash:provider.createHash};const alias=methods;alias.doHash=foreign;/*site*/methods.doHash('sha512');",false);
one('shorthand-field',N+"const methods={h};/*site*/methods.h('sha512');",true);
one('shorthand-field-wrong-owner',"const h=foreign;const methods={h};/*site*/methods.h('sha512');",false);
one('shorthand-field-getter',N+"const methods={h,get other(){return foreign}};/*site*/methods.h('sha512');",false);
one('shorthand-field-escape',N+"const methods={h};opaque(methods);/*site*/methods.h('sha512');",false);
one('same-member-ternary',I+"const chosen=flag?provider.createHash:provider.createHash;/*site*/chosen('sha512');",true);
one('same-member-ternary-mutation',I+"provider.createHash=foreign;const chosen=flag?provider.createHash:provider.createHash;/*site*/chosen('sha512');",false);
one('same-member-ternary-other-owner',I+"import other from 'foreign-owner';const chosen=flag?provider.createHash:other.createHash;/*site*/chosen('sha512');",false);
one('same-member-ternary-different-member',I+"const chosen=flag?provider.createHash:provider.createHmac;/*site*/chosen('sha512');",false);
for(const ext of ['cjs','cts']){
 const path='entry.'+ext,provider='provider.'+ext,consumer="const {make:run}=require('./"+provider+"');/*site*/run('sha512');";
 add('direct-require-export-'+ext,{[path]:consumer,[provider]:"exports.make=require('node:crypto').createHash;"},path,true);
 add('direct-require-export-foreign-'+ext,{[path]:consumer,[provider]:"exports.make=require('foreign-owner').createHash;"},path,false);
 add('direct-require-export-shadow-'+ext,{[path]:consumer,[provider]:"const require=x=>({createHash:foreign});exports.make=require('node:crypto').createHash;"},path,false);
 add('direct-require-export-branch-'+ext,{[path]:consumer,[provider]:"exports.make=flag?require('node:crypto').createHash:foreign;"},path,false);
 add('direct-require-export-getter-'+ext,{[path]:consumer,[provider]:"module.exports={get make(){return require('node:crypto').createHash}};"},path,false);
 add('direct-require-export-mutation-'+ext,{[path]:"const c=require('node:crypto');c.createHash=foreign;"+consumer,[provider]:"exports.make=require('node:crypto').createHash;"},path,false);
 const target='entry.'+ext;
 add('unique-directory-counterpart-'+ext,{[target]:"const m=require('./dir');/*site*/m.run('sha512');",['dir/index.'+(ext==='cjs'?'cts':'cjs')]:"exports.run=require('node:crypto').createHash;"},target,true);
 add('ambiguous-directory-counterpart-'+ext,{[target]:"const m=require('./dir');/*site*/m.run('sha512');",'dir/index.cjs':"exports.run=require('node:crypto').createHash;",'dir/index.cts':"exports.run=x=>x;"},target,false,['ambiguous-local-module']);
}
add('rejected-cjs-emitted-shadow',{'entry.cjs':"const {run}=require('./helper.cjs');/*site*/run('sha512');",'helper.cjs':"const c=require('node:crypto');exports.run=(a:string)=>c.createHash(a);",'helper.cts':"const c=require('node:crypto');exports.run=(a:string)=>c.createHash(a);"},'entry.cjs',false,['parse-error','ambiguous-local-module'],['helper.cjs']);
add('rejected-js-emitted-shadow',{'entry.ts':"import {h} from './helper.js';/*site*/h('sha512');",'helper.js':"export const h:unknown=opaque;",'helper.ts':"export {createHash as h} from 'node:crypto';"},'entry.ts',false,['parse-error','ambiguous-local-module'],['helper.js']);
add('rejected-only-target',{'entry.ts':"import {h} from './helper.js';/*site*/h('sha512');",'helper.js':"export const h:unknown=opaque;"},'entry.ts',false,['parse-error','missing-or-excluded-module'],['helper.js']);
add('declaration-only-target',{'entry.mts':"import {h} from './helper.mjs';/*site*/h('sha512');",'helper.d.mts':"export declare const h: (x:string)=>unknown;"},'entry.mts',false,['missing-or-excluded-module']);
add('rejected-unrelated-sibling',{'entry.ts':N+"/*site*/h('sha512');",'helper.js':"export const h:unknown=opaque;"},'entry.ts',true,['parse-error'],['helper.js']);
const known="export {createHash as make} from 'node:crypto';";
const foreign="export {createHash as make} from 'foreign-owner';";
const entry="import {make} from './barrel.mjs';/*site*/make('sha512');";
add('star-foreign-conflict',{'entry.mjs':entry,'barrel.mjs':"export * from './one.mjs';export * from './two.mjs';",'one.mjs':known,'two.mjs':foreign},'entry.mjs',false,['ambiguous-star-export']);
add('star-missing-conflict',{'entry.mjs':entry,'barrel.mjs':"export * from './one.mjs';export * from './missing.mjs';",'one.mjs':known},'entry.mjs',false,['ambiguous-star-export','missing-or-excluded-module']);
add('star-external-conflict',{'entry.mjs':entry,'barrel.mjs':"export * from './one.mjs';export * from 'foreign-owner';",'one.mjs':known},'entry.mjs',false,['ambiguous-star-export']);
add('star-explicit-precedence',{'entry.mjs':entry,'barrel.mjs':"export {createHash as make} from 'node:crypto';export * from 'foreign-owner';"},'entry.mjs',true);
add('star-unrelated-name',{'entry.mjs':entry,'barrel.mjs':"export * from './one.mjs';export * from './two.mjs';",'one.mjs':known,'two.mjs':"export {createHash as other} from 'foreign-owner';"},'entry.mjs',true);
const rows=[];
for(const c of fixtures){
 if(wanted&&!wanted.has(c.id))continue;
 const src=c.files[c.path],at=src.indexOf('/*site*/')+8,prefix=src.slice(0,at),line=prefix.split('\n').length,column=prefix.split('\n').at(-1).length+1;
 assert(at>=8);
 const r=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const file=r.files.find(f=>f.path===c.path),issues=[...new Set(r.issues.map(x=>x.reason))].sort();
 const anchored=(file.boundSourceSites??[]).filter(a=>a.line===line&&a.column===column).map(a=>({rule:file.findings[a.ordinal-1].rule.name,callee:file.findings[a.ordinal-1].dataFlow?.resolvedCallee}));
 const rejected=c.parseRejected.map(path=>r.files.find(f=>f.path===path)?.status);
 const positive=anchored.length===1&&anchored[0].rule==='SHA-512'&&anchored[0].callee==='node:crypto.createHash';
 // A cross-module wrapper can emit at its callee body, not the consumer
 // anchor. Parse-rejected competing inputs must not cause that hidden
 // authority promotion either; explicitly inspect all bound source rows.
 const wholeProjectAbsence=c.id.startsWith('rejected-')&&!c.positive;
 const projectBound=r.files.reduce((n,f)=>n+(f.boundSourceSites??[]).length,0);
 const state=file.status==='parsed'&&!file.flowSummary?.limitReached&&(c.positive?positive:anchored.length===0)&&
   (!wholeProjectAbsence||projectBound===0)&&c.issues.every(reason=>issues.includes(reason))&&rejected.every(status=>status==='parse-error')?'pass':'fail';
 rows.push({id:c.id,state,expected:{positive:c.positive,issues:c.issues,parseRejections:c.parseRejected.length,wholeProjectAbsence},observed:{anchored,issues,rejected,projectBound,status:file.status}});
}
// Exact private HMAC selector survives native consumption; frozen trace
// JSON excludes its column and canonical family remains inventory-only.
if(!wanted||wanted.has('hmac-private-selector')){
 const src="import {createHmac as mac} from 'node:crypto';const x=mac('sha256',key);";
 const r=annotateSource(src,'entry.ts',scanText(src,'entry.ts'));
 const hit=r.findings.find(f=>f.rule.name==='HMAC-SHA256'&&f.dataFlow?.resolvedCallee==='node:crypto.createHmac');
 const trace=hit?.dataFlow?.evidence.find(t=>t.kind==='hmac-digest-selector'),column=src.indexOf("'sha256'")+1;
 const native=trace?.column===column,serialized=trace&&!Object.hasOwn(JSON.parse(JSON.stringify(trace)),'column');
 const state=native&&serialized&&hit.assessment==='inventory-only'?'pass':'fail';
 rows.push({id:'hmac-private-selector',state,expected:{nativeExact:true,serializedColumn:false,inventoryOnly:true},observed:{nativeExact:native,serializedColumn:!serialized,inventoryOnly:hit?.assessment==='inventory-only'}});
}
assert.equal(rows.length,wanted?.size??fixtures.length+1);
if(args['--out'])writeFileSync(args['--out'],rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
console.log(JSON.stringify({count:rows.length,pass:rows.filter(r=>r.state==='pass').length,failed:rows.filter(r=>r.state!=='pass')}));
if(rows.some(r=>r.state!=='pass'))process.exitCode=2;
