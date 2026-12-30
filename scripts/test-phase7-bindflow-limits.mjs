// Bounded callable-transfer tests: synthetic scanner inputs only. The tests
// distinguish local proof abstention from global analysis exhaustion; either
// must withhold unsafe bound claims and preserve existing project caps.
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const args=Object.fromEntries(process.argv.slice(2).reduce((a,v,i,x)=>i%2?a:[...a,[v,x[i+1]]],[]));
const selected=args['--only']?new Set(args['--only'].split(',')):null;
const I="import {createHash as h} from 'node:crypto'; ";
const rows=[];
function run(id,src,want,expected){
 if(selected&&!selected.has(id))return;
 const file='entry.ts',r=annotateJavaScriptProject([{path:file,source:src,findings:scanText(src,file)}]),f=r.files[0];
 const bound=(f.boundSourceSites??[]).map(a=>f.findings[a.ordinal-1]).filter(x=>x.dataFlow?.resolvedCallee==='node:crypto.createHash'&&x.rule.name==='SHA-512').length;
 const other=(f.boundSourceSites??[]).length-bound;
 const observed={status:f.status,bound,other,limit:!!f.flowSummary?.limitReached};
 const pass=f.status==='parsed'&&!other&&want(observed);
 rows.push({id,state:pass?'pass':'fail',expected,observed});
}
const chain=n=>I+"const b0={run:h};"+Array.from({length:n},(_,i)=>"const b"+(i+1)+"=b"+i+";").join('')+"b"+n+".run('sha512');";
run('alias-depth-eight',chain(8),x=>x.bound===1&&!x.limit,'eight linked aliases remain closed and resolve exactly once');
run('alias-depth-nine',chain(9),x=>x.bound===0,'ninth linked alias exceeds local proof depth; no claim');
const wide=n=>I+"const box={run:h};"+Array.from({length:n},(_,i)=>"const b"+i+"=box;").join('')+"b0.run('sha512');";
run('alias-width-fifteen',wide(15),x=>x.bound===1&&!x.limit,'fifteen aliases plus root fit local alias budget');
run('alias-width-sixteen',wide(16),x=>x.bound===0,'sixteen aliases plus root exceed local proof count');
run('alias-deep-escape',chain(8).replace("b8.run('sha512');","opaque(b8);b0.run('sha512');"),x=>x.bound===0,'deep alias escape invalidates root and all siblings');
const writes=n=>I+"let d;"+'d=h;'.repeat(n)+"d('sha512');";
run('ordered-references-below',writes(110),x=>x.bound===1&&!x.limit,'ordered write/ref list below reviewed work cap resolves exactly once');
run('ordered-references-above',writes(129),x=>x.bound===0,'too many lexical references abstains');
const work=n=>I+"let d;d=h;"+Array.from({length:n},(_,i)=>"const unused"+i+"="+i+";").join('')+"d('sha512');";
run('ordered-work-below',work(90),x=>x.bound===1&&!x.limit,'finite ordered statement transfer below cap remains exact');
run('ordered-work-above',work(140),x=>x.bound===0,'statement-transfer cap abstains with no false positive');
const many=n=>I+Array.from({length:n},(_,i)=>"let d"+i+";d"+i+"=h;d"+i+"('sha512');").join('\n');
run('ordered-audit-budget',many(132),x=>x.bound<=128&&(!x.limit||x.bound===0),'at most 128 local audit claims, or complete semantic discard at global work limit');
const containers=n=>I+Array.from({length:n},(_,i)=>"const b"+i+"={run:h};b"+i+".run('sha512');").join('\n');
run('container-budget',containers(132),x=>x.bound<=128&&(!x.limit||x.bound===0),'bounded container cache or global work exhaustion; no over-budget assertions');
assert.equal(rows.length,selected?.size??11);
if(args['--out'])writeFileSync(args['--out'],rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
console.log(JSON.stringify({count:rows.length,pass:rows.filter(x=>x.state==='pass').length,failed:rows.filter(x=>x.state!=='pass')}));
if(rows.some(r=>r.state!=='pass'))process.exitCode=2;
