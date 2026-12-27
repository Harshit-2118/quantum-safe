// Independent targeted AST-coordinate and overlap controls; no target execution.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {scanConfigurationProof} from '../src/lib/configproof-analyzer.mjs';
const tests={}, detail=[];
const sha=s=>createHash('sha256').update(s).digest('hex');
const cp=(s,i)=>Array.from(s.slice(0,i)).length;
const locate=(s,v)=>{let i=s.indexOf(v);assert(i>=0&&s.indexOf(v,i+v.length)<0);return [cp(s,i),cp(s,i+v.length)];};
const eq=(a,b)=>a[0]===b[0]&&a[1]===b[1];
const ov=(a,b)=>a[0]<b[1]&&b[0]<a[1];
const check=(id, fn)=>{try{assert(fn());tests[id]='pass';}catch{tests[id]='fail';}};
const digest=facts=>sha(JSON.stringify(facts));
for(const mode of ['isolated','project']){
 const options={mode,modulePath:'entry.js',moduleSources:new Map()};
 const s="const c=require('node:crypto'); outer(c.createHash('sha256'));";
 const outer=locate(s,"outer(c.createHash('sha256'))"),outerSel=locate(s,'outer');
 const inner=locate(s,"c.createHash('sha256')"),innerSel=locate(s,'createHash'),cfg=locate(s,"'sha256'");
 const r=scanConfigurationProof(s,'javascript',options);
 const matched=r.facts.filter(f=>eq([f.start,f.end],inner)&&eq([f.anchorStart,f.anchorEnd],innerSel)&&eq([f.configStart,f.configEnd],cfg));
 const whole=r.facts.filter(f=>ov([f.start,f.end],outer));
 const anchor=r.facts.filter(f=>eq([f.anchorStart,f.anchorEnd],outerSel));
 check(mode+'-nested-inner-exact',()=>matched.length===1);
 check(mode+'-outer-whole-overlap-known-counterexample',()=>whole.length===1);
 check(mode+'-outer-anchor-negative-safe',()=>anchor.length===0);
 detail.push({id:mode+'-nested-outer',sourceSha256:sha(s),outer,outerSel,inner,innerSel,cfg,wholeOverlapNegative:whole.length===0,targetAnchorNegative:anchor.length===0,innerExact:matched.length});
 const prefixes=['','\uFEFF// 🐙 e\u0301\r\n\t','// 😀\n','// 🧪\r\n','// 🪐\r'];
 const tail="const c=require('node:crypto');\n\tc.createHash('sha256');";
 let sig=null;
 for(const [i,p] of prefixes.entries()){
  const x=p+tail, f=scanConfigurationProof(x,'javascript',options).facts;
  const expected=[locate(x,"c.createHash('sha256')"),locate(x,'createHash'),locate(x,"'sha256'")];
  const y=f.filter(k=>[[k.start,k.end],[k.anchorStart,k.anchorEnd],[k.configStart,k.configEnd]].every((q,j)=>eq(q,expected[j])));
  check(mode+'-coordinate-'+i,()=>y.length===1);
  if(y.length===1){
   const a=Array.from(x),span=expected[1],before=a.slice(0,span[0]).join(''),after=a.slice(0,span[1]).join('');
   const byteCount=[Buffer.byteLength(before),Buffer.byteLength(after)],utf16=[before.length,after.length];
   check(mode+'-coordinate-roundtrip-'+i,()=>Buffer.from(x).subarray(...byteCount).toString('utf8')==='createHash'&&x.slice(...utf16)==='createHash');
   const fields=Object.fromEntries(Object.entries(y[0]).filter(([k])=>!['start','end','anchorStart','anchorEnd','configStart','configEnd'].includes(k)));
   if(!sig)sig=JSON.stringify(fields);
   check(mode+'-line-equivalence-'+i,()=>JSON.stringify(fields)===sig);
   detail.push({id:mode+'-coordinates-'+i,sourceSha256:sha(x),selector:{codepoint:span,utf8:byteCount,utf16},resultDigest:digest(f)});
  }
 }
 // Two project inputs are deliberately swapped then restored, demonstrating no state leakage.
 const q="import {h} from './a.js'; h('sha256');";
 const a=new Map([['a.js',"export {createHash as h} from 'node:crypto';"],['b.js',"export const noise=true;"]]);
 const b=new Map([['a.js',"export {h} from './a.js';"],['b.js',"export const noise=true;"]]);
 const p={mode,modulePath:'entry.js'};
 const a1=scanConfigurationProof(q,'javascript',{...p,moduleSources:a});
 const bb=scanConfigurationProof(q,'javascript',{...p,moduleSources:b});
 const a2=scanConfigurationProof(q,'javascript',{...p,moduleSources:new Map([...a].reverse())});
 check(mode+'-input-order-A-B-A',()=>digest(a1.facts)===digest(a2.facts));
 check(mode+'-module-cycle-withheld',()=>bb.facts.length===0);
 check(mode+'-project-isolation',()=>mode==='project'?a1.facts.length===1:a1.facts.length===0);
 detail.push({id:mode+'-A-B-A',sourceSha256:sha(q),first:digest(a1.facts),middle:digest(bb.facts),last:digest(a2.facts),counts:[a1.facts.length,bb.facts.length,a2.facts.length]});
}
const fail=Object.values(tests).filter(x=>x==='fail').length;
const rec={tests,checks:Object.keys(tests).length,pass:Object.keys(tests).length-fail,fail,detail};
if(process.argv[2])writeFileSync(process.argv[2],JSON.stringify(rec,null,2)+'\n');
console.log(JSON.stringify({...rec,detail:undefined})); process.exitCode=fail?1:0;
