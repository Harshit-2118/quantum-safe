// Native CPython only, scanner-owned functions on inert synthetic source strings.
import {createHash} from 'node:crypto';import {fileURLToPath} from 'node:url';import {performance} from 'node:perf_hooks';
globalThis.__dirname=fileURLToPath(new URL('../src/lib/',import.meta.url));
const {scanText}=await import('../src/lib/scanner.ts');
const {annotatePythonProject}=await import('../src/lib/python-source-context.ts');
const python=process.argv[2];if(!python)throw Error('explicit Python interpreter needed');
const fixtures=[
 ['DB-01',{'pkg/__init__.py':'','pkg/digest.py':'import hashlib\ndef digest(data): return hashlib.sha256(data).digest()\n','pkg/use.py':'from .digest import digest\ndigest(b"x")\n'}],
 ['DB-02',{'a.py':'import hashlib\nhashlib.md5(b"x")\n','bad.py':'def broken(\n','b.py':'import hashlib\nhashlib.sha512(b"x")\n'}],
 ['DB-03',{'unicode/Ω.py':'# å astral 🚀\nimport hashlib\n\t# comment\nhashlib.sha256(b"x")\n','repeat/Ω.py':'import hashlib\nlocal = hashlib\nlocal.sha1(b"x")\n'}],
 ['DB-04',{}],['DB-05',{'single.py':'import hashlib\nhashlib.sha256(b"x")\n'}],
 ['DB-06',{'../escape.py':'import hashlib\nhashlib.sha1(b"x")\n','ok.py':'import hashlib\nhashlib.sha256(b"x")\n'}],
 ['DB-07',{'a.py':'import hashlib as h\nh.sha256(data)\n','b.py':'import hashlib as h\nh = local\nh.sha256(data)\n'}],
 ['DB-08',{'local.py':'import hashlib\nhashlib.sha256(data)\n','shadow.py':'def md5(x): return x\nmd5(data)\n'},true],
 ['DB-09',{'a.py':'import hashlib\nhashlib.sha256(data)\n','b.py':'import hashlib\nhashlib.sha512(data)\n'},false,'missing'],
 ['DB-10',{'a.py':'import hashlib\nhashlib.md5(data)\n','b.py':'import hashlib\nhashlib.sha256(data)\n'}],
 ['DB-11',{'z.py':'import hashlib\nhashlib.sha256(data)\n','a.py':'import hashlib\nhashlib.sha1(data)\n'}],
 ['DB-12',{'a.py':'import hmac, hashlib\nhmac.new(k,b"xx",hashlib.sha256)\n','b.py':'import hashlib\nhashlib.new("sha256",b"xx")\n'}],
];
const stable=o=>Array.isArray(o)?o.map(stable):o&&typeof o==='object'?Object.fromEntries(Object.keys(o).sort().map(k=>[k,stable(o[k])])):o;
const hash=o=>createHash('sha256').update(JSON.stringify(stable(o))).digest('hex');
const make=src=>Object.entries(src).map(([path,source])=>({path,source,findings:scanText(source,path)}));
const normalize=r=>({...r,files:[...r.files].sort((a,b)=>a.path.localeCompare(b.path,'en'))});
const results=[];for(const [id,src,limit=false,missing] of fixtures){const files=make(src),exe=missing?'/nonexistent/quantumsafe-python':python;const a=await annotatePythonProject(files,exe,limit,false,'legacy-sequential'),b=await annotatePythonProject(files,exe,limit,false,'auto');const h1=hash(normalize(a)),h2=hash(normalize(b));const c=await annotatePythonProject([...files].reverse(),exe,limit,false,'auto');const h3=hash(normalize(c));results.push({id,state:h1===h2&&h2===h3?'pass':'fail',sequentialSha256:h1,batchSha256:h2,reversedSha256:h3,files:b.files.length,statuses:b.files.map(x=>x.status),projectStatus:b.summary.status});}
// Same process, changed source/config/deletion: no cached cross-project identity.
const a=await annotatePythonProject(make({'a.py':'import hashlib\nhashlib.sha256(data)\n','b.py':'import hashlib\nhashlib.sha512(data)\n'}),python),b=await annotatePythonProject(make({'a.py':'import hashlib\nhashlib.md5(data)\n','b.py':'import hashlib\nhashlib.sha512(data)\n'}),python),c=await annotatePythonProject(make({'a.py':'import hashlib\nhashlib.md5(data)\n'}),python);
results.push({id:'DB-13',state:new Set([a.summary.projectHash,b.summary.projectHash,c.summary.projectHash]).size===3?'pass':'fail',distinctProjectHashes:new Set([a.summary.projectHash,b.summary.projectHash,c.summary.projectHash]).size});
console.log(JSON.stringify({version:1,results,counts:{pass:results.filter(x=>x.state==='pass').length,fail:results.filter(x=>x.state==='fail').length}}));process.exitCode=results.some(x=>x.state==='fail')?1:0;
