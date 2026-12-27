// Real native benchmark challenge over inert, independently sealed source data.
// No target module imports or execution. All entries kept in memory and isolated by case/mode.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {performance} from 'node:perf_hooks';
const [, ,rootArg,authorArg,outputArg,phase="post"]=process.argv;
if(!["first","post"].includes(phase))throw Error("invalid phase");
if(!rootArg||!authorArg||!outputArg)throw Error('usage: node scripts/jsbench-challenge-native.mjs <root> <plan> <new-output-dir>');
const root=resolve(rootArg), planPath=resolve(authorArg),out=resolve(outputArg);
mkdirSync(out);
const sha=x=>createHash('sha256').update(x).digest('hex');
const bytes=readFileSync(planPath);
const seal='529bd21e6750be733e6370c5fcec11a9899c157b07f70d6e7f7a7692479bd78f';
assert.equal(sha(bytes),seal);
const plan=JSON.parse(bytes);
assert.ok(plan.distinctPairs>=100&&plan.unknown.length>=30);
const {default:ts}=await import(pathToFileURL(join(root,'node_modules/typescript/lib/typescript.js')));
const {collectAuthorityFacts,validateAuthorityEnrollment}=await import(pathToFileURL(join(root,'src/lib/recovery-authority.mjs')));
const rows=[],aux=[],tests={};
const start=performance.now();
const cpIndex=(s,u)=>Array.from(s.slice(0,u)).length;
function exactCall(input){
  const sf=ts.createSourceFile(input.path,input.source,ts.ScriptTarget.Latest,true,input.language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
  const calls=[];
  function visit(node){
    if(ts.isCallExpression(node)){
      const cs=cpIndex(input.source,node.expression.getStart(sf)),ce=cpIndex(input.source,node.expression.end);
      if(cs<=input.selector.start&&input.selector.end<=ce){
        calls.push({start:cpIndex(input.source,node.getStart(sf)),end:cpIndex(input.source,node.end),calleeStart:cs,calleeEnd:ce});
      }
    }
    ts.forEachChild(node,visit);
  }
  visit(sf);
  const candidate=calls.sort((a,b)=>(a.end-a.start)-(b.end-b.start)||a.start-b.start)[0]??null;
  return {call:candidate,parseDiagnostics:sf.parseDiagnostics.length};
}
const check=(id,test,detail)=>{assert.ok(!Object.hasOwn(tests,id));tests[id]=test?'pass':'fail';aux.push({id,pass:!!test,...detail});};
function independentCoordinate(source,coord,expected){
  const points=Array.from(source),prefix=points.slice(0,expected).join('');
  // The initial assay incorrectly assumed codepoint columns and bare-CR lines.
  // Frozen precision v2 specifies one-based UTF-16 columns, LF only.
  const lines=phase==='first'?prefix.split(/\r\n|[\r\n]/):prefix.split('\n'),last=lines.at(-1);
  return coord.codepoint===expected&&coord.utf16===prefix.length&&coord.utf8===Buffer.byteLength(prefix,'utf8')&&
    coord.line===lines.length&&coord.column===(phase==='first'?Array.from(last).length:last.length)+1;
}
const all=plan.pairs.flatMap(p=>['positive','negative'].map(k=>({id:p.id+(k==='positive'?'P':'N'),pair:p.id,kind:k,scenario:p.scenario,input:p[k]}))).concat(plan.unknown.map(u=>({id:u.id,kind:'unknown',pair:null,scenario:u.scenario,input:u.input})));
for(const mode of ['isolated','project']){
 for(const c of all){
  const {input}=c;assert.equal(sha(input.source),input.sha256);
  const call=exactCall(input);
  const entries=[{id:'entry',path:input.path,source:input.source,language:input.language,group:'admitted'}].concat(Object.entries(input.depends).map(([path,source],n)=>({id:'dep'+n,path,source,language:path.endsWith('.ts')?'typescript':'javascript',group:'admitted'})));
  const t=performance.now();
  let report,error=null;
  try{report=await collectAuthorityFacts(entries,{mode});}catch(e){error=String(e.message).slice(0,150);}
  if(error){rows.push({id:c.id,pair:c.pair,kind:c.kind,scenario:c.scenario,mode,language:input.language,sourceSha256:input.sha256,expected:input.expected,selector:input.selector,call:call.call,status:'unavailable',error,pass:false});continue;}
  const entry=report.precision.files.find(x=>x.id==='entry'),auth=report.files.find(x=>x.id==='entry');
  assert.equal(entry.sha256,input.sha256);assert.equal(report.authenticatedAuthority,'not-established');
  const fields=entry.facts.map(f=>{
    const p=auth.facts.find(x=>x.id===f.id).proof;
    return {id:f.id,span:[f.start,f.end],selector:[f.anchorStart,f.anchorEnd],provider:f.provider,operation:f.operation,family:f.family,role:f.role,evidenceTier:f.evidenceTier,origin:f.origin,proof:p.qualification,authenticated:p.authenticatedAuthority,coordinateCheck:
      ['operation','selector'].every((k,i)=>['start','end'].every((q,j)=>{
        const offset=i?(j?f.anchorEnd:f.anchorStart):(j?f.end:f.start);
        return independentCoordinate(input.source,f.coordinates[k][q],offset);
      }))};
  });
  const anchored=fields.filter(f=>f.selector[0]===input.selector.start&&f.selector[1]===input.selector.end);
  const exact=call.call?anchored.filter(f=>f.span[0]===call.call.start&&f.span[1]===call.call.end):[];
  const sourceExpected=input.expected.source&&(!input.expected.projectOnly||mode==='project');
  const semantic=exact.filter(f=>f.operation===input.expected.operation&&f.family===input.expected.family&&f.role===input.expected.role);
  const operation=sourceExpected?semantic.length===1:anchored.length===0;
  const lexical=input.expected.lexical;
  const qualification=sourceExpected&&['public','public-receiver'].includes(lexical)?semantic.some(f=>f.proof===(lexical==='public'?'public-lexical':'public-const-receiver')):lexical==='unresolved'||!sourceExpected?anchored.every(f=>f.proof==='unresolved'):true;
  const authority=fields.every(f=>f.evidenceTier==='source-only'&&f.authenticated==='not-established');
  const coordinate=fields.every(f=>f.coordinateCheck);
  const requiredStatus=input.expected.status;
  const status=!requiredStatus||entry.status===requiredStatus;
  rows.push({id:c.id,pair:c.pair,kind:c.kind,scenario:c.scenario,mode,language:input.language,path:input.path,sourceSha256:input.sha256,selector:input.selector,call:call.call,parseDiagnostics:call.parseDiagnostics,status:entry.status,reasons:entry.reasons,expected:input.expected,sourceExpected,fields,exactCount:exact.length,targetCount:anchored.length,semanticCount:semantic.length,checks:{operation,qualification,authority,coordinate,status},pass:operation&&qualification&&authority&&coordinate&&status,elapsedMs:Math.round((performance.now()-t)*1000)/1000});
 }
 // Real enrollment controls independently compare bytes, path, and manifest keys;
 // no authenticated inference can be obtained merely by self-assertion.
 const s="import {randomBytes as fetchEntropy} from 'node:crypto'; fetchEntropy(10);";
 const e=[{id:'entry',path:'root/entropy.js',source:s,language:'javascript',group:'manifest'}];
 const m={version:1,files:[{path:e[0].path,sha256:sha(s),claim:'source-copy'}]};
 const good=await collectAuthorityFacts(e,{mode,manifest:m});
 const bare=await collectAuthorityFacts(e,{mode});
 check(`manifest-good-${mode}`,good.files[0].enrollment==='asserted-content-match'&&good.authenticatedAuthority==='not-established'&&JSON.stringify(good.precision)===JSON.stringify(bare.precision),{mode,case:'self-assertion binds bytes only'});
 for(const [name,alter] of [
   ['stale-content',()=>({...m,files:[{...m.files[0],sha256:'0'.repeat(64)}]})],
   ['wrong-root',()=>({...m,files:[{...m.files[0],path:'entropy.js'}]})],
   ['extra-owner',()=>({...m,files:[{...m.files[0],owner:'node:crypto'}]})],
   ['unknown-version',()=>({...m,version:8})],
   ['missing-entry',()=>({...m,files:[]})],
   ['duplicate-entry',()=>({...m,files:[m.files[0],m.files[0]]})],
   ['forged-claim',()=>({...m,files:[{...m.files[0],claim:'authenticated'}]})],
   ['traversal',()=>({...m,files:[{...m.files[0],path:'../root/entropy.js'}]})],
 ]){
   let rejected=false;try{validateAuthorityEnrollment(e,alter());}catch{rejected=true;}
   check(`manifest-${name}-${mode}`,rejected,{mode,case:name});
 }
 check(`manifest-missing-${mode}`,bare.files[0].enrollment!=='asserted-content-match'&&bare.authenticatedAuthority==='not-established',{mode,case:'missing manifest does not imply installed proof'});
 const inherited=JSON.parse(readFileSync(join(root,'scripts/jsproof-challenge-plan.json'),'utf8')).cases.find(x=>x.id==='JP-046N');
 assert.equal(sha(inherited.source),inherited.sha256);
 const old=await collectAuthorityFacts([{id:'historical-negative',path:inherited.path,source:inherited.source,language:inherited.language}],{mode});
 const facts=old.precision.files[0].facts;
 const overlapping=facts.filter(f=>f.start<inherited.end&&f.end>inherited.start),selectorOverlap=facts.filter(f=>f.anchorStart<inherited.end&&f.anchorEnd>inherited.start);
 const actual={target:[inherited.start,inherited.end],outer:overlapping.map(f=>({span:[f.start,f.end],selector:[f.anchorStart,f.anchorEnd],operation:f.operation})),wholeIntervalNegative:overlapping.length===0,targetAnchorNegative:selectorOverlap.length===0,mode,sourceSha256:inherited.sha256};
 check(`historical-overlap-${mode}`,!actual.wholeIntervalNegative&&actual.targetAnchorNegative,{...actual,case:'expected contrary assertions, original whole-interval failure preserved'});
}
const file=(name,records)=>writeFileSync(join(out,name),records.map(x=>JSON.stringify(x)).join('\n')+'\n');
file('detail-jsbench-challenge-native.jsonl',rows);
file('detail-jsbench-challenge-native-controls.jsonl',aux);
const summary={kind:'native-'+phase,planSha256:seal,nativeWorkerSha256:sha(readFileSync(join(root,'src/lib/recovery-javascript.mjs'))),authorityWorkerSha256:sha(readFileSync(join(root,'src/lib/recovery-authority.mjs'))),typescript:ts.version,modeCounts:{},tests,elapsedMs:Math.round(performance.now()-start)};
for(const mode of ['isolated','project']){
 const group=rows.filter(x=>x.mode===mode);
 summary.modeCounts[mode]={total:group.length,pass:group.filter(x=>x.pass).length,fail:group.filter(x=>!x.pass).length,unknown:group.filter(x=>x.kind==='unknown').length,unknownSafeAuthority:group.filter(x=>x.kind==='unknown'&&x.checks?.authority).length,positiveExpected:group.filter(x=>x.kind==='positive'&&x.sourceExpected).length,positiveOperation:group.filter(x=>x.kind==='positive'&&x.sourceExpected&&x.checks?.operation).length,negativeTargets:group.filter(x=>x.kind==='negative'&&!x.sourceExpected).length,negativeSafe:group.filter(x=>x.kind==='negative'&&!x.sourceExpected&&x.checks?.operation).length,semanticContrastExpected:group.filter(x=>x.kind==='negative'&&x.sourceExpected).length,semanticContrastMatched:group.filter(x=>x.kind==='negative'&&x.sourceExpected&&x.checks?.operation).length,coordinateSafe:group.filter(x=>x.checks?.coordinate).length,authoritySafe:group.filter(x=>x.checks?.authority).length,failIds:group.filter(x=>!x.pass).map(x=>[x.id,Object.entries(x.checks??{}).filter(([,v])=>!v).map(([k])=>k)])};
}
file('detail-jsbench-challenge-native-summary.jsonl',[summary]);
console.log(JSON.stringify(summary));
process.exitCode=rows.some(x=>!x.pass)||Object.values(tests).includes('fail')?1:0;
