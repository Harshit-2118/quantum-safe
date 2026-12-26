// Synthetic graph workload. Instrument the original scanner only in-memory
// to count actual parse/resolution calls; prove diagnostic results equal the
// uninstrumented baseline. No acceptance cache across scans.
// Actual candidate profile is opt-in and never part of the ordinary report.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {join,resolve} from 'node:path';
import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
const [baseArg,candidateArg]=process.argv.slice(2);if(!baseArg||!candidateArg)throw Error('base and candidate required');
const base=resolve(baseArg),candidate=resolve(candidateArg),rel='src/lib/recovery-javascript.mjs';
const {scanRecoveryJavaScript:rawBase}=await import(pathToFileURL(join(base,rel)));
const {scanRecoveryJavaScript:rawCandidate}=await import(pathToFileURL(join(candidate,rel)));
const original=readFileSync(join(base,rel),'utf8');
const req=createRequire(join(base,rel)); const tsURL=pathToFileURL(req.resolve('typescript')).href;
function once(source,needle,replacement){assert.equal(source.split(needle).length,2,'baseline instrumentation shape drift');return source.replace(needle,replacement);}
let instrumented=once(original,"import ts from 'typescript';","import ts from "+JSON.stringify(tsURL)+";");
instrumented=once(instrumented,"  const moduleAst=new Map();","  const moduleAst=new Map();let observedParses=0,observedTopResolves=0;");
instrumented=once(instrumented,"  function exportExact(from,name,seen=new Set(),depth=0){","  function exportExact(from,name,seen=new Set(),depth=0){if(depth===0)observedTopResolves++;");
instrumented=once(instrumented,"      file=ts.createSourceFile(from,raw,","      observedParses++;file=ts.createSourceFile(from,raw,");
instrumented=once(instrumented,"  return {status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts};","  return {status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts,analysis:{reexportParses:observedParses,reexportResolutions:observedTopResolves}};");
const {scanRecoveryJavaScript:countedBase}=await import('data:text/javascript;base64,'+Buffer.from(instrumented).toString('base64'));
const entry=Array.from({length:100},(_,i)=>"import {h as h"+i+"} from './bridge.js'; h"+i+"('sha256');").join('\n');
const good=Map=>new Map([['bridge.js',"export {j as h} from './actual.js';"],['actual.js',"export {createHash as j} from 'node:crypto';"]]);
const fixtures=[
 ['valid-repeat',good(Map)],
 ['malformed-repeat',new Map([['bridge.js',"export {createHash as h from 'node:crypto';"]])],
 ['cycle-repeat',new Map([['bridge.js',"export {j as h} from './actual.js';"],['actual.js',"export {h as j} from './bridge.js';"]])],
 ['changed-provider',new Map([['bridge.js',"export {j as h} from './actual.js';"],['actual.js',"export {createHash as j} from 'foreign';"]])],
];
const clean=({analysis,...o})=>o,tests={},details=[];
function check(id,fn){try{fn();tests[id]='pass';}catch(e){tests[id]='fail';console.error(id+': '+e.message.slice(0,180));}}
for(const [id,modules] of fixtures){
 const input={modulePath:'main.js',moduleSources:modules,profile:true};
 const before=rawBase(entry,'javascript',input);let start=performance.now();const b=countedBase(entry,'javascript',input);const bms=performance.now()-start;
 start=performance.now();const c=rawCandidate(entry,'javascript',input);const cms=performance.now()-start;
 check('profile-original-parity-'+id,()=>assert.deepEqual(clean(b),before));
 check('profile-candidate-parity-'+id,()=>{const no=rawCandidate(entry,'javascript',{...input,profile:false});assert.deepEqual(clean(c),no);assert.ok(c.analysis);});
 check('profile-semantic-parity-'+id,()=>assert.deepEqual(clean(c),before));
 details.push({id,base:b.analysis,candidate:c.analysis,baseFacts:b.facts.length,candidateFacts:c.facts.length,baselineCountedMs:bms,candidateMs:cms,inputSha256:createHash('sha256').update(JSON.stringify([entry,[...modules]])).digest('hex')});
}
check('profile-malformed-parse-elimination',()=>{const m=details.find(x=>x.id==='malformed-repeat');assert.ok(m.base.reexportParses>m.candidate.reexportParses);assert.equal(m.candidate.reexportParses,1);});
check('profile-valid-resolve-elimination',()=>{const m=details.find(x=>x.id==='valid-repeat');assert.ok(m.base.reexportResolutions>m.candidate.reexportResolutions);assert.equal(m.candidate.reexportParses,2);});
check('profile-cycle-withheld',()=>{const m=details.find(x=>x.id==='cycle-repeat');assert.equal(m.candidateFacts,0);assert.equal(m.candidate.reexportParses,2);});
check('profile-no-cross-scan-stale',()=>{const m=details.find(x=>x.id==='changed-provider');assert.equal(m.candidateFacts,0);});
const beforeRss=process.memoryUsage().rss;const repeat=[];
for(let i=0;i<8;i++){const a=rawCandidate(entry,'javascript',{modulePath:'main.js',moduleSources:good(Map),profile:true});repeat.push({parses:a.analysis?.reexportParses,facts:a.facts.length,rss:process.memoryUsage().rss});}
check('profile-repeated-graph-bounded',()=>assert.ok(repeat.every(x=>x.parses===2&&x.facts===100)));
console.log(JSON.stringify({tests,details,repeat,observedRssBefore:beforeRss,hostMaxRssKiB:process.resourceUsage().maxRSS,
 baselineWorkerSha256:createHash('sha256').update(original).digest('hex'),instrumentedSha256:createHash('sha256').update(instrumented).digest('hex'),scope:'synthetic native graph diagnostic, baseline in-memory counters proven equal actual original output; cumulative host RSS (not isolated per run) and elapsed descriptive only'}));
process.exitCode=Object.values(tests).includes('fail')?1:0;
