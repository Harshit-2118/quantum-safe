// Batch native static analysis only. The fixtures are data, never imported or executed.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve,join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
const [,, rootArg, planArg, outArg, phase='first', analyzerArg='src/lib/configproof-analyzer.mjs']=process.argv;
assert(rootArg&&planArg&&outArg&&['first','post','clean','geometry'].includes(phase));
const root=resolve(rootArg),out=resolve(outArg);mkdirSync(out);
const sha=b=>createHash('sha256').update(b).digest('hex');
const data=readFileSync(resolve(planArg));
const seal='90aac7ade6e196a81d30c65eac608f989825e9fad6b95007666803094dfc73b2';
assert.equal(sha(data),seal,'source oracle changed');
const plan=JSON.parse(data);
assert(plan.pairs.length>=130&&plan.ambiguous.length>=40);
const {default:ts}=await import(pathToFileURL(join(root,'node_modules/typescript/lib/typescript.js')));
const {scanConfigurationProof}=await import(pathToFileURL(join(root,analyzerArg)));
assert.equal(typeof scanConfigurationProof,'function');
const cp=(s,u)=>Array.from(s.slice(0,u)).length;
const pair=(a,b)=>Array.isArray(a)&&Array.isArray(b)&&a.length===2&&b.length===2&&a[0]===b[0]&&a[1]===b[1];
const intersect=(a,b)=>a[0]<b[1]&&b[0]<a[1];
const within=(a,b)=>a[0]>=b[0]&&a[1]<=b[1];
const range=(s,n,sf)=>[cp(s,n.getStart(sf)),cp(s,n.end)];
const cs=(s,n,sf)=>ts.isPropertyAccessExpression(n.expression)?range(s,n.expression.name,sf):ts.isElementAccessExpression(n.expression)?range(s,n.expression.argumentExpression,sf):range(s,n.expression,sf);
const ids=new Set(), tests={}, rows=[];
const inputs=plan.pairs.flatMap(p=>['positive','negative'].map(k=>({id:p.id+(k==='positive'?'P':'N'),pair:p.id,kind:k,family:p.family,feature:p.feature,category:p.category,relation:p.relation,input:p[k]}))).concat(plan.ambiguous.map(x=>({id:x.id,pair:null,kind:'ambiguous',family:x.family,feature:x.feature,category:x.category,relation:x.relation,input:x.case})));
function witness(c, sf) {
  const {source,spans}=c.input;
  let callNode=null, keySpan=spans.key??null;
  const candidates=[];
  function visit(n){
    if(ts.isCallExpression(n)&&pair(cs(source,n,sf),spans.sel)) candidates.push(n);
    if(ts.isPropertyAssignment(n)&&spans.val&&pair(range(source,n.initializer,sf),spans.val)) keySpan=range(source,n.name,sf);
    ts.forEachChild(n,visit);
  }
  visit(sf);
  callNode=candidates.find(n=>pair(range(source,n,sf),spans.call))??null;
  // Config key vs argument span is an oracle derived independently from the marked literal;
  // a computed key is the full key AST span including brackets, not the value expression.
  const targetConfig=c.relation==='object-field'?keySpan??spans.cfg:spans.cfg;
  return {call:callNode?range(source,callNode,sf):null,config:targetConfig,parseDiagnostics:sf.parseDiagnostics.length};
}
function geom(source,f) {
  const a=Array.from(source), len=a.length;
  for(const [lo,hi] of [[f.start,f.end],[f.anchorStart,f.anchorEnd],[f.configStart,f.configEnd]]) {
    if(!Number.isSafeInteger(lo)||!Number.isSafeInteger(hi)||lo<0||lo>=hi||hi>len) return false;
    const prefix=a.slice(0,lo).join(''), value=a.slice(lo,hi).join('');
    if(cp(source,prefix.length)!==lo||cp(source,prefix.length+value.length)!==hi) return false;
    if(!Buffer.from(source,'utf8').subarray(Buffer.byteLength(prefix),Buffer.byteLength(prefix)+Buffer.byteLength(value)).equals(Buffer.from(value))) return false;
  }
  if(!within([f.anchorStart,f.anchorEnd],[f.start,f.end])) return false;
  return true;
}
function idForMode(id,mode){return id+'-'+(mode==='isolated'?'I':'P')}
function record(k,ok){assert(!Object.hasOwn(tests,k));tests[k]=ok?'pass':'fail';}
const allowed=['start','end','anchorStart','anchorEnd','configStart','configEnd','operation','operationKind','category','relation','basis','completeness'];
const start=performance.now();
for(const mode of ['isolated','project']) {
 for(const c of inputs){
  const f=c.input, id=idForMode(c.id,mode);assert(!ids.has(id));ids.add(id);assert.equal(sha(f.source),f.sourceSha256);
  const modulePath='entry.'+(f.language==='typescript'?'ts':'js');
  const sf=ts.createSourceFile(modulePath,f.source,ts.ScriptTarget.Latest,true,f.language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
  const geometry=witness(c,sf);
  const t=performance.now();
  let report, error=null;
  try{
   report=await scanConfigurationProof(f.source,f.language,{mode,modulePath,moduleSources:mode==='project'?new Map(Object.entries(f.dependencies)):new Map()});
   assert(report&&Array.isArray(report.facts));
  }catch(e){error='worker-error';report={status:'unavailable',reasons:['worker-error'],facts:[]};}
  const safeFields=report.facts.map(x=>Object.fromEntries(allowed.map(k=>[k,x[k]])));
  const schema=report.facts.every(x=>Object.keys(x).length===allowed.length&&allowed.every(k=>Object.hasOwn(x,k)));
  const allCoordinates=safeFields.every(x=>geom(f.source,x));
  const anchored=safeFields.filter(x=>pair([x.anchorStart,x.anchorEnd],f.spans.sel));
  const overlapping=safeFields.filter(x=>intersect([x.start,x.end],f.spans.call));
  const exactCall=anchored.filter(x=>pair([x.start,x.end],f.spans.call));
  const matching=exactCall.filter(x=>x.category===c.category&&x.relation===c.relation&&x.completeness==='explicit');
  const exact=matching.filter(x=>pair([x.configStart,x.configEnd],geometry.config));
  // In isolated mode a project-only provider has no binding; asking it to prove one would overclaim.
  const projectOnly=Object.keys(f.dependencies).length>0&&c.family==='authority';
  const expectedVisible=c.kind==='positive'&&!(projectOnly&&mode==='isolated');
  const semantic=expectedVisible?matching.length===1:matching.length===0;
  const exactPass=expectedVisible?exact.length===1:matching.length===0;
  const anchorNegative=expectedVisible?null:matching.length===0;
  const overlapNegative=expectedVisible?null:overlapping.filter(x=>x.category===c.category&&x.relation===c.relation&&x.completeness==='explicit').length===0;
  const broadAuthorityNegative=expectedVisible?null:anchored.length===0;
  const privacy=safeFields.every(x=>Object.keys(x).every(k=>allowed.includes(k)))&&schema;
  const geometryPass=geometry.call!==null&&allCoordinates;
  record(id+'-semantic',semantic&&!error);
  record(id+'-exact',exactPass&&!error);
  record(id+'-coordinate',geometryPass&&!error);
  record(id+'-privacy',privacy&&!error);
  if(!expectedVisible){record(id+'-anchor-negative',anchorNegative&&!error);record(id+'-overlap-negative',overlapNegative&&!error);}
  rows.push({id,pair:c.pair,kind:c.kind,mode,family:c.family,feature:c.feature,language:f.language,sourceSha256:f.sourceSha256,
   dependencySha256s:Object.entries(f.dependencies).sort().map(([k,v])=>[k,sha(v)]),
   status:report.status,reasons:report.reasons,error,elapsedMs:+(performance.now()-t).toFixed(3),
   target:{...f.spans,category:c.category,relation:c.relation,config:geometry.config},parseDiagnostics:geometry.parseDiagnostics,
   expectation:expectedVisible?'visible':'withhold',semantic,exact:exactPass,anchorNegative,overlapNegative,broadAuthorityNegative,coordinate:geometryPass,privacy,
   observation:{facts:safeFields,anchored:anchored.length,overlapping:overlapping.length,matching:matching.length,exact:exact.length}});
 }
}
const elapsedMs=+(performance.now()-start).toFixed(3);
const byMode={};
for(const mode of ['isolated','project']){
 const rr=rows.filter(x=>x.mode===mode),pos=rr.filter(x=>x.expectation==='visible'),neg=rr.filter(x=>x.expectation==='withhold'&&x.kind!=='ambiguous'),amb=rr.filter(x=>x.kind==='ambiguous');
 const summarize=a=>({n:a.length,semantic:a.filter(x=>x.semantic&&!x.error).length,exact:a.filter(x=>x.exact&&!x.error).length,anchorNegative:a.filter(x=>x.anchorNegative).length,overlapNegative:a.filter(x=>x.overlapNegative).length,broadAuthorityNegative:a.filter(x=>x.broadAuthorityNegative).length,coordinate:a.filter(x=>x.coordinate&&!x.error).length,privacy:a.filter(x=>x.privacy&&!x.error).length});
 byMode[mode]={positive:summarize(pos),negative:summarize(neg),ambiguous:summarize(amb),unavailable:rr.filter(x=>x.error).length};
}
const fail=Object.values(tests).filter(x=>x==='fail').length;
const jsonl=(p,z)=>writeFileSync(join(out,p),z.map(x=>JSON.stringify(x)).join('\n')+'\n');
jsonl('detail-configproof-challenge-'+phase+'.jsonl',rows);
const summary={phase,planSha256:seal,analyzerSha256:sha(readFileSync(join(root,analyzerArg))),counts:plan.counts,placements:rows.length,elapsedMs,node:process.version,typescript:ts.version,byMode,assertions:Object.keys(tests).length,pass:Object.keys(tests).length-fail,fail,tests};
writeFileSync(join(out,'summary.json'),JSON.stringify(summary,null,2)+'\n');
console.log(JSON.stringify({...summary,tests:undefined}));process.exitCode=fail?1:0;
