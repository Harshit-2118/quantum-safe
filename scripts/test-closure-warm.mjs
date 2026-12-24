// Actual native Node process reuses scanner API; CPython children reset per request.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const [root,python]=process.argv.slice(2);if(!root||!python)throw Error('explicit root and Python');
globalThis.__dirname=join(resolve(root),'src/lib');
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,'src/lib/python-source-context.ts')).href);
const make=(p,s)=>({path:p,source:s,findings:scanText(s,p)});
const hash=o=>createHash('sha256').update(JSON.stringify(o)).digest('hex');
const fixture=algorithm=>Array.from({length:100},(_,i)=>make('f'+i.toString().padStart(3,'0')+'.py',i%5===0?`import hashlib\nhashlib.${algorithm}(data)\n`:'def f(v): return v\n'));
const run=async fs=>{const t=performance.now(),r=await annotatePythonProject(fs,python,false,false,'auto');return {ms:performance.now()-t,hash:hash(r),parsed:r.files.filter(x=>x.status==='parsed').length,findings:r.files.flatMap(f=>f.findings.map(x=>x.rule.name)),statuses:r.files.map(x=>x.status),project:r.summary.status,rss:process.memoryUsage().rss};};
const a=await run(fixture('sha256')),b=await run(fixture('sha256')),c=await run(fixture('sha512'));
const d=await run([make('bad.py','def broken(\n'),make('good.py','import hashlib\nhashlib.sha384(data)\n')]);
const results=[
 {id:'73-04',state:a.parsed===100&&b.parsed===100&&a.hash===b.hash&&a.findings.length===20?'pass':'fail',expected:'same real 100-member context in one Node host process, exact repeat',observed:{parsed:[a.parsed,b.parsed],same:a.hash===b.hash,ms:[a.ms,b.ms],rss:[a.rss,b.rss]}},
 {id:'73-05',state:c.parsed===100&&c.findings.length===20&&c.findings.every(x=>x==='SHA-512')&&c.hash!==b.hash?'pass':'fail',expected:'changed batch cannot inherit stale SHA256 findings',observed:{parsed:c.parsed,sha512:c.findings.filter(x=>x==='SHA-512').length,digestChanged:c.hash!==b.hash}},
 {id:'73-06',state:d.statuses.includes('parse-error')&&d.statuses.includes('parsed')&&d.findings.includes('SHA-384')?'pass':'fail',expected:'malformed row and healthy neighbor in true worker batch remain distinct',observed:{statuses:d.statuses,healthy:d.findings.includes('SHA-384')}}
];
console.log(JSON.stringify({version:1,results,scope:'same native Node host, fresh CPython child per batch; not warm rooted CLI',runs:[a,b,c].map(x=>({ms:x.ms,rss:x.rss,hash:x.hash,parsed:x.parsed}))}));if(results.some(r=>r.state==='fail'))process.exitCode=1;
