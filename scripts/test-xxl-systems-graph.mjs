// Actual Python graph through native trusted parser. Source snippets are inert.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const [root,python]=process.argv.slice(2);
if(!root||!python)throw Error('explicit scanner and Python required');
globalThis.__dirname=join(resolve(root),'src/lib');
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')).href);
const {annotatePythonProject}=await import(pathToFileURL(join(root,'src/lib/python-source-context.ts')).href);
const rows=[];
const stable=x=>Array.isArray(x)?x.map(stable):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])])):x;
const hash=o=>createHash('sha256').update(JSON.stringify(stable(o))).digest('hex');
const make=(p,s)=>({path:p,source:s,findings:scanText(s,p)});
async function run(fs){
 const st=performance.now();const r=await annotatePythonProject(fs,python,false,false,'auto');
 return {n:r.files.length,parsed:r.files.filter(f=>f.status==='parsed').length,issues:r.summary.issues?.map(i=>i.reason)??[],status:r.summary.status,limit:r.summary.limitReached,
  resolved:r.files.reduce((n,f)=>n+f.findings.filter(v=>v.dataFlow).length,0),sha256:hash(r),ms:performance.now()-st,nodeRssBytes:process.memoryUsage().rss};
}
const buildChain=n=>{
 const fs=[make('pkg/__init__.py','')];for(let j=0;j<n;j++)fs.push(make('pkg/m'+j+'.py',j===n-1?'from hashlib import sha256 as digest\n':`from .m${j+1} import digest\n`));fs.push(make('main.py','from pkg.m0 import digest\ndigest(data)\n'));return fs;
};
const deep=buildChain(40),da=await run(deep),db=await run(deep);
rows.push({id:'19-25',state:da.n===42&&db.sha256===da.sha256&&da.ms<20000&&da.limit===true?'pass':'fail',
 expected:'40-link project bounded, explicit limit, deterministic same-input projection',observed:JSON.stringify({files:da.n,limit:da.limit,status:da.status,issues:da.issues,exactRepeat:da.sha256===db.sha256,ms:[Math.round(da.ms),Math.round(db.ms)]}),mode:'native'});
const fan=[make('pkg/__init__.py',''),make('pkg/provider.py','from hashlib import sha512 as digest\n')];
for(let i=0;i<64;i++)fan.push(make(`consumer${i}.py`,'from pkg.provider import digest\ndigest(data)\n'));
const fa=await run(fan),fb=await run(fan);
rows.push({id:'19-26',state:fa.n===66&&fa.parsed===66&&fa.resolved===64&&fa.sha256===fb.sha256?'pass':'fail',
 expected:'64 distinct consumers preserve 64 resolved bound findings, no cross-site collapse',observed:JSON.stringify({files:fa.n,parsed:fa.parsed,resolved:fa.resolved,status:fa.status,repeat:fa.sha256===fb.sha256,ms:[Math.round(fa.ms),Math.round(fb.ms)]}),mode:'native'});
console.log(JSON.stringify({version:1,results:rows,counts:{pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length},measurements:[da,db,fa,fb]}));
process.exitCode=rows.some(x=>x.state==='fail')?1:0;
