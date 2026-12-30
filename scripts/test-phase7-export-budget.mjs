// Static star-export graph workload controls, no target execution.
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const args=Object.fromEntries(process.argv.slice(2).reduce((a,v,i,x)=>i%2?a:[...a,[v,x[i+1]]],[]));
const selected=args['--only']?new Set(args['--only'].split(',')):null;
const positive="export {createHash as h} from 'node:crypto';",foreign="export const h=x=>x;";
const rows=[];
function graph(widths,conflict=false,explicit=false,reverse=false,unknown=false){
 const layers=widths.map((width,l)=>Array.from({length:width},(_,i)=>'l'+l+'-'+i+'.mjs'));
 const entries=[['entry.mjs',"import {h} from './barrel.mjs';h('sha512');"],
 ['barrel.mjs',(explicit?positive:'')+layers[0].map(p=>"export * from './"+p+"';").join('\n')]];
 for(let l=0;l<layers.length;l++)for(let i=0;i<layers[l].length;i++){
   const body=l===layers.length-1?(unknown?"export {createHash as h} from 'foreign-owner';":(conflict&&i===0)?foreign:positive):layers[l+1].map(p=>"export * from './"+p+"';").join('\n');
   entries.push([layers[l][i],body]);
 }
 if(reverse)entries.reverse();return entries;
}
function run(id,entries,want,issue){
 if(selected&&!selected.has(id))return;
 const r=annotateJavaScriptProject(entries.map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const f=r.files.find(x=>x.path==='entry.mjs'),bound=(f.boundSourceSites??[]).map(a=>f.findings[a.ordinal-1]).filter(x=>x.dataFlow?.resolvedCallee==='node:crypto.createHash'&&x.rule.name==='SHA-512').length;
 const issues=[...new Set(r.issues.map(x=>x.reason))].sort();
 const complete=!!f.flowSummary&&!f.flowSummary.limitReached&&!f.flowSummary.project?.incomplete;
 const state=f.status==='parsed'&&bound===want&&(issue?issues.includes(issue)&&!complete:complete)?'pass':'fail';
 rows.push({id,state,expected:{bound:want,issue:issue??null},observed:{files:entries.length,bound,issues,status:f.status,complete}});
}
run('diamond-3x12',graph(Array(12).fill(3)),1);
run('diamond-reversed',graph(Array(12).fill(3),false,false,true),1);
run('diamond-conflict',graph(Array(8).fill(3),true),0,'ambiguous-star-export');
// Unresolved leaves cannot be memoized as closed authority. Their repeated
// diamond paths reach the new export expansion limit before any claim.
run('unresolved-diamond-budget',graph(Array(12).fill(3),false,false,false,true),0,'module-export-expansion-limit');
run('unresolved-diamond-reversed',graph(Array(12).fill(3),false,false,true,true),0,'module-export-expansion-limit');
run('unresolved-diamond-explicit-precedence',graph(Array(12).fill(3),false,true,false,true),1);
// Separate preexisting resolver-edge cap; this dense graph is refused by
// resolver admission before export lookup can exhaust its own budget.
run('dense-resolver-budget',graph([31,31]),0,'module-resolution-limit');
run('duplicate-star-declarations',[
 ['entry.mjs',"import {h} from './barrel.mjs';h('sha512');"],
 ['barrel.mjs',"export * from './leaf.mjs';\n".repeat(700)],
 ['leaf.mjs',positive]],1);
// The shallow branch caches a four-file subtree. A later path reaches
// its root below the ordinary path cap but cannot reuse that result when
// the cached subtree's height would push the full path above the cap.
const depthEntries=[
 ['entry.mjs',"import {h} from './barrel.mjs';h('sha512');"],
 ['barrel.mjs',"export * from './shared0.mjs';export * from './deep0.mjs';"],
 ...Array.from({length:4},(_,i)=>['shared'+i+'.mjs',i===3?positive:"export * from './shared"+(i+1)+".mjs';"]),
 ...Array.from({length:13},(_,i)=>['deep'+i+'.mjs',i===12?"export * from './shared0.mjs';":"export * from './deep"+(i+1)+".mjs';"])
];
run('cached-height-depth-limit',depthEntries,0,'module-export-expansion-limit');
assert.equal(rows.length,selected?.size??9);
if(args['--out'])writeFileSync(args['--out'],rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
console.log(JSON.stringify({count:rows.length,pass:rows.filter(x=>x.state==='pass').length,failed:rows.filter(x=>x.state!=='pass')}));
if(rows.some(r=>r.state!=='pass'))process.exitCode=2;
