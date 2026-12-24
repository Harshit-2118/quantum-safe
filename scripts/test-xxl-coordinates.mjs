// Native source-only coordinates; exact source starts are separate from legacy display.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const [root,python]=process.argv.slice(2);if(!root||!python)throw Error('explicit root and Python required');
globalThis.__dirname=join(resolve(root),'src/lib');
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText,scanTextWithCoverage}=await imp('scanner.ts');
const {annotatePythonProject,annotatePython}=await imp('python-source-context.ts');
const {indexDevelopmentCandidates}=await imp('development-candidate-identity.ts');
const rows=[];
const src=(line)=>'import hashlib\n'+line;
const c=[
 ['16-01',src('hashlib.sha256(data)\n'),[['SHA-256','hashlib.sha256',2,1]]],
 ['16-02',src('label="é"; hashlib.sha256(data)\n'),[['SHA-256','hashlib.sha256',2,12]]],
 ['16-03',src('label="😀"; hashlib.sha256(data)\n'),[['SHA-256','hashlib.sha256',2,13]]],
 ['16-04',src('label="é"; hashlib.sha256(data)\n'),[['SHA-256','hashlib.sha256',2,13]]],
 ['16-05','\ufeffimport hashlib\nhashlib.sha256(data)\n',[['SHA-256','hashlib.sha256',2,1]]],
 ['16-06',src('def run(data):\n\thashlib.sha256(data)\n'),[['SHA-256','hashlib.sha256',3,2]]],
 ['16-07','import hashlib\r\nlabel="😀"; hashlib.sha256(data)\r\n',[['SHA-256','hashlib.sha256',2,13]]],
 ['16-09',src('hashlib.sha256(data)'),[['SHA-256','hashlib.sha256',2,1]]],
 ['16-10',src('hashlib.sha256(hashlib.sha512(data).digest())\n'),[['SHA-256','hashlib.sha256',2,1],['SHA-512','hashlib.sha512',2,16]]],
 ['16-11',src('hashlib.sha256(a); hashlib.sha512(b)\n'),[['SHA-256','hashlib.sha256',2,1],['SHA-512','hashlib.sha512',2,20]]],
 ['16-12',src('@hashlib.sha256(data)\ndef f(): pass\n'),[['SHA-256','hashlib.sha256',2,2]]],
 ['16-13',src('hashlib.sha256(data).digest()\n'),[['SHA-256','hashlib.sha256',2,1]]],
 ['16-14',src('hashlib.sha256(\n data,\n)\n'),[['SHA-256','hashlib.sha256',2,1]]],
 ['16-15','from hashlib import sha256 as h\nh(data)\n',[['SHA-256','hashlib.sha256',2,1]]],
 ['16-16','from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc=AESGCM(key)\nc.encrypt(nonce,data,aad)\n',[['AES-GCM','cryptography.hazmat.primitives.ciphers.aead.AESGCM',2,3],['AES-GCM','cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt',3,1]]],
 ['16-17',src('def wrap(data):\n return hashlib.sha256(data)\nwrap(data)\n'),[['SHA-256','hashlib.sha256',3,9]]],
];
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const add=(id,expected,observed,ok,mode='native')=>rows.push({id,state:ok?'pass':'fail',expected:typeof expected==='string'?expected:JSON.stringify(expected),observed:JSON.stringify(observed),mode});
function projection(file){
 const by=new Map((file.boundSourceSites??[]).map(r=>[r.ordinal,r]));
 return file.findings.flatMap((f,i)=>{
  const a=by.get(i+1);return f.dataFlow&&a?[[f.rule.name,f.dataFlow.resolvedCallee,a.line,a.column]]:[];
 }).sort((a,b)=>a[2]-b[2]||a[3]-b[3]||a[0].localeCompare(b[0]));
}
for(const [id,s,e] of c){
 const path=id+'.py',result=await annotatePython(s,python,scanText(s,path),path),actual=projection(result);
 add(id,e,{status:result.status,anchors:actual},result.status==='parsed'&&equal(actual,e));
}
// Distinct BOM twins: first-line source columns include the one original
// UTF-16 BOM unit; embedded/multiple BOMs and conflicting encoding cookies
// are not accepted as genuine Python source.
const firstLine='\ufeffimport hashlib; hashlib.sha256(data)\n';
const bom=await annotatePython(firstLine,python,scanText(firstLine,'bom-first.py'),'bom-first.py');
const bomExpected=[['SHA-256','hashlib.sha256',1,firstLine.indexOf('hashlib.sha256')+1]];
add('AUX-bom-first',bomExpected,{status:bom.status,anchors:projection(bom)},bom.status==='parsed'&&equal(projection(bom),bomExpected));
for(const [id,s] of [['AUX-bom-interior','import hashlib\n\ufeffhashlib.sha256(data)\n'],['AUX-bom-double','\ufeff\ufeffimport hashlib\nhashlib.sha256(data)\n'],['AUX-bom-cookie','\ufeff# coding: latin-1\nimport hashlib\nhashlib.sha256(data)\n']]){
 const r=await annotatePython(s,python,scanText(s,'bom-negative.py'),'bom-negative.py');
 add(id,'invalid BOM or conflicting cookie rejected without bound source',{status:r.status,anchors:projection(r)},r.status!=='parsed'&&projection(r).length===0);
}
const bfiles=[['provider.py','\ufefffrom hashlib import sha256 as digest\n'],['caller.py','from provider import digest\ndigest(data)\n']].map(([path,source])=>({path,source,findings:scanText(source,path)}));
const bp=await annotatePythonProject(bfiles,python,false,false,'auto');
const br=bp.files.find(f=>f.path==='caller.py'),be=[['SHA-256','hashlib.sha256',2,1]];
add('AUX-bom-project','same BOM provider works in admitted project and keeps caller anchor',{status:br.status,anchors:projection(br)},br.status==='parsed'&&equal(projection(br),be));
const invalid=src('label="\ud800"; hashlib.sha256(data)\n');const iv=await annotatePython(invalid,python,scanText(invalid,'invalid.py'),'invalid.py');
add('16-08','invalid Unicode scalar cannot establish parsed/bound source', {status:iv.status,bound:projection(iv).length},iv.status!=='parsed'&&projection(iv).length===0);
const long='x'.repeat(2001)+'; hashlib.sha256(data)\n';const cov=scanTextWithCoverage(long,'minified.py');
add('16-18','long minified physical line omitted, no misleading complete lexical count',{omitted:cov.omittedLines,findings:cov.findings.length,inspected:cov.inspectedLines},cov.omittedLines===1&&cov.findings.length===0&&cov.inspectedLines===0);
const digest=s=>createHash('sha256').update(s).digest('hex'), blob=s=>createHash('sha1').update('blob '+Buffer.byteLength(s)+'\0').update(s).digest('hex');
const scoped=(repository,path,s,findings=scanText(s,path))=>indexDevelopmentCandidates([{source:{repository,path,sourceSha256:digest(s),legacySourceBlob:blob(s)},findings}]);
const base=src('hashlib.sha256(data)\n'), orig=scoped('synthetic-A','src/a.py',base), allIds=x=>x.candidates.map(c=>c.candidateId);
const noOverlap=(a,b)=>!allIds(a).some(x=>allIds(b).includes(x));
const compare=(id,expected,next,ok=noOverlap(orig,next))=>add(id,expected,{oldCount:orig.candidates.length,newCount:next.candidates.length,overlap:allIds(orig).filter(x=>allIds(next).includes(x)).length},orig.candidates.length>0&&next.candidates.length>0&&ok,'native');
compare('16-19','path rename changes exact-scope candidate identity',scoped('synthetic-A','src/b.py',base));
compare('16-20','line insertion changes exact source and coordinate identity',scoped('synthetic-A','src/a.py','\n'+base));
compare('16-21','comment-only edit changes source-bound review scope',scoped('synthetic-A','src/a.py',base+'# inert comment\n'));
compare('16-22','semantic algorithm change cannot reuse prior candidate identity',scoped('synthetic-A','src/a.py',src('hashlib.sha512(data)\n')));
const sib=scoped('synthetic-A','src/a.py',src('hashlib.sha256(a); hashlib.sha256(b)\n'));add('16-23','distinct sibling lexical hits have distinct IDs',{count:sib.candidates.length,ids:new Set(allIds(sib)).size,columns:sib.candidates.map(x=>x.column)},sib.candidates.length===2&&new Set(allIds(sib)).size===2&&new Set(sib.candidates.map(x=>x.column)).size===2);
const moved=src('def f(data):\n return hashlib.sha256(data)\n');const before=scoped('synthetic-A','src/a.py',moved),after=scoped('synthetic-A','src/a.py',src('value=1\ndef f(data):\n return hashlib.sha256(data)\n'));add('16-24','function relocation changes source-scope identity, no approval transfer',{oldCount:before.candidates.length,newCount:after.candidates.length,overlap:allIds(before).filter(x=>allIds(after).includes(x)).length},before.candidates.length===1&&after.candidates.length===1&&noOverlap(before,after));
compare('16-25','case-distinct repository-relative paths remain separate identities',scoped('synthetic-A','src/A.py',base));
compare('16-26','different caller-verified repository root namespace cannot join identical bytes',scoped('synthetic-B','src/a.py',base));
const re=JSON.parse(JSON.stringify(orig));add('16-27','JSON round trip preserves exact stable candidate IDs and coordinates',{same:equal(orig,re),count:re.candidates.length},equal(orig,re)&&re.candidates.length>0);
console.log(JSON.stringify({version:1,results:rows,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}}));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;
