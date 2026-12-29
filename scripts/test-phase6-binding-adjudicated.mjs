import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {scanText} from '../src/lib/scanner.ts';
const arg=process.argv.slice(2), opts={};
for(let i=0;i<arg.length;i+=2){assert(['--out','--only'].includes(arg[i])&&arg[i+1]);opts[arg[i]]=arg[i+1]}
const fixture=readFileSync(new URL('../tests/xxl/phase6-binding-adjudicated.json',import.meta.url));
const {cases,seed}=JSON.parse(fixture), fixtureSha256=createHash('sha256').update(fixture).digest('hex');
const only=opts['--only']?new Set(opts['--only'].split(',')):null;
const results=[];
for(const c of cases){
 if(only&&!only.has(c.id))continue;
 for(const [p,s] of Object.entries(c.files))assert.equal(createHash('sha256').update(s).digest('hex'),c.hashes[p]);
 const r=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})),false,c.options);
 const f=r.files.find(x=>x.path===c.path), a=c.expected;
 const anchored=(f.boundSourceSites??[]).filter(s=>s.line===a.line&&s.column===a.column).map(s=>{const x=f.findings[s.ordinal-1];return {family:x.rule.name,origin:x.dataFlow?.resolvedCallee,operation:x.dataFlow?.operation,kdf:x.dataFlow?.kdf?.parameters}});
 const actual=f.status==='parsed'&&!f.flowSummary?.limitReached&&!r.issues.some(x=>x.reason==='project-analysis-error');
 const exact=anchored.filter(x=>x.family===a.family&&x.origin===a.origin);
 const outcome=!actual?'partial':c.positive?(exact.length===1?'pass':'partial'):(anchored.length===0?'pass':'fail');
 results.push({id:c.id,case:c.case,fixtureSha256,seed,positive:c.positive,adjudication:c.reason,expected:a,sourceHashes:c.hashes,ordinary:{status:f.status,issues:r.issues.map(x=>x.reason),anchored,exact:exact.length,outcome}});
}
assert.equal(results.length,only?.size??cases.length);
if(opts['--out'])writeFileSync(opts['--out'],results.map(x=>JSON.stringify(x)).join('\n')+'\n');
const counts={};for(const r of results)counts[r.ordinary.outcome]=(counts[r.ordinary.outcome]||0)+1;
console.log(JSON.stringify({fixtureSha256,runtime:process.version,count:results.length,ordinary:counts,independentFirstLook:false}));
process.exitCode=results.every(r=>r.ordinary.outcome==='pass')?0:2;
