// Matched, in-process alternating pure resolver measurement.
// Imports only the two explicitly supplied trusted scanner modules.
import {performance} from 'node:perf_hooks';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const before=resolve(process.env.DEPTH_BASELINE_ROOT),after=resolve(process.env.DEPTH_CANDIDATE_ROOT);
const get=async root=>(await import(pathToFileURL(resolve(root,'src/lib/javascript-project-resolver.ts')).href)).JavaScriptProjectResolver;
const [Baseline,Candidate]=await Promise.all([get(before),get(after)]);
const paths=['main.mts',...Array.from({length:32},(_,i)=>'dep'+i+'.mts')];
const queries=Array.from({length:64},(_,i)=>'./dep'+i+'.mjs');
function run(Class){
 let construct=0,query=0,resolved=0,missing=0;
 const start=performance.now();
 for(let n=0;n<100;n++){
  const a=performance.now(),resolver=new Class(paths),b=performance.now();construct+=b-a;
  for(const spec of queries){const r=resolver.resolve('main.mts',spec);if(r.status==='resolved')resolved++;else if(r.status==='missing')missing++;}
  query+=performance.now()-b;
 }
 const total=performance.now()-start;
 if(resolved!==3200||missing!==3200)throw Error('unexpected resolver result counts');
 return {totalMs:total,constructMs:construct,queryMs:query,resolved,missing};
}
const classes={baseline:Baseline,candidate:Candidate};
for(let i=0;i<2;i++)for(const lane of (i%2?['candidate','baseline']:['baseline','candidate']))run(classes[lane]);
const reps=[];
for(let n=0;n<10;n++){
 const order=n%2?['candidate','baseline']:['baseline','candidate'];
 const lane={};for(const name of order)lane[name]=run(classes[name]);
 reps.push({rep:n+1,order,baseline:lane.baseline,candidate:lane.candidate});
}
const median=a=>{const v=[...a].sort((x,y)=>x-y);return (v[v.length/2-1]+v[v.length/2])/2};
const metrics={};
for(const k of ['totalMs','constructMs','queryMs'])metrics[k]={baseline:median(reps.map(r=>r.baseline[k])),candidate:median(reps.map(r=>r.candidate[k])),medianPairedRatio:median(reps.map(r=>r.candidate[k]/r.baseline[k]))};
const round=x=>typeof x==='number'?Number(x.toFixed(3)):Array.isArray(x)?x.map(round):x&&typeof x==='object'?Object.fromEntries(Object.entries(x).map(([k,v])=>[k,round(v)])):x;
console.log(JSON.stringify(round({version:'depth-m2-paired-pure-resolver-v1',runtime:process.version,warmupsPerLane:2,measuredRepetitionsPerLane:10,queriesPerRep:6400,metrics,reps,nativeParserCredit:0,scope:'Matched alternating pure resolver only; separate construction/query clocks, no TypeScript or actual app performance.'}),null,2));
