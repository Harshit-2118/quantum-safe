/** Native static source pipeline, paired controls; inputs remain inert text. */
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
globalThis.__dirname=fileURLToPath(new URL('../src/lib/',import.meta.url));
import {scanText,aggregateResults} from '../src/lib/scanner.ts';
import {annotatePython,annotatePythonProject} from '../src/lib/python-source-context.ts';
import {DETECTION_RULES} from '../src/lib/crypto-rules.ts';
import {auditFieldFinding} from '../src/lib/field-purpose.ts';
const py=process.argv[2]??'python';
const cases=[
 ['P01',{'main.py':'from hashlib import sha384 as f\nimport pytest as p\n@p.mark.parametrize("n",[1,2])\ndef test_items(n):\n f(data)\n'},[['main.py',5,'SHA-384','hashlib.sha384']]],
 ['P02',{'main.py':'from hashlib import sha384 as f\nf=other\nf(data)\n'},[]],
 ['P03',{'pkg/__init__.py':'','pkg/bridge.py':'from hashlib import sha384 as digest\n','pkg/client.py':'from .bridge import digest as f\nf(data)\n'},[['pkg/client.py',2,'SHA-384','hashlib.sha384']]],
 ['P04',{'pkg/__init__.py':'','pkg/bridge.py':'from hashlib import sha384 as digest\ndigest=other\n','pkg/client.py':'from .bridge import digest as f\nf(data)\n'},[]],
 ['P05',{'main.py':'import hashlib as h\nvalue=h.new("sha384",data)\n'},[['main.py',2,'SHA-384','hashlib.new']]],
 ['P06',{'main.py':'import hashlib as h\nvalue=h.new(kind,data)\n'},[]],
 ['P07',{'main.py':'import hmac as m, hashlib as h\nf=m.new(key,data,digestmod=h.sha256)\n'},[['main.py',2,'HMAC-SHA256','hmac.new']]],
 ['P08',{'main.py':'from hmac import new as m\nm(key,digestmod="sha256")\n'},[['main.py',2,'HMAC-SHA256','hmac.new']]],
 ['P09',{'main.py':'import hmac as m, hashlib as h\nm.new(key,data,digestmod=h.sha256,**kwargs)\n'},[]],
 ['P10',{'main.py':'import hmac as m, hashlib as h\nm.new(key,data,h.sha256,digestmod=h.sha256)\n'},[]],
 ['P11',{'main.py':'import hmac as m, hashlib as h\nm.new(key,data,digestmod=other)\n'},[]],
 ['P12',{'main.py':'import hmac as m, hashlib as h\nm=other\nm.new(key,data,digestmod=h.sha256)\n'},[]],
 ['P13',{'main.py':'import hashlib as h, hmac as m\nf=h.sha384\ng=m.new\nname="HMAC-SHA256"\n'},[]],
 ['P14',{'main.py':'import hmac\nfrom hashlib import sha256 as d\nhmac.new(key,data,digestmod=d)\n'},[['main.py',3,'HMAC-SHA256','hmac.new']]],
 ['P15',{'main.py':'import hashlib as h\nh.sha384(data)\n','hashlib.py':'def sha384(data): return data\n'},[]],
 ['P16',{'main.py':'import hmac as m\nm.new(key,data,digestmod="sha256")\n','hmac.py':'def new(*args,**kwargs): pass\n'},[]],
];
const rows=[];
for(const [id,files,expected] of cases){
 const input=Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const output=input.length===1?[{path:input[0].path,...await annotatePython(input[0].source,py,input[0].findings,input[0].path)}]:(await annotatePythonProject(input,py,false,false)).files;
 const observations=output.flatMap(f=>f.findings.filter(v=>v.dataFlow&&['SHA-384','HMAC-SHA256'].includes(v.rule.name)).map(v=>({file:f.path,line:v.line,algorithm:v.rule.name,callee:v.dataFlow.resolvedCallee,assessment:v.assessment,advice:auditFieldFinding(v).reason,credit:auditFieldFinding(v).scoreCredit,conditional:v.dataFlow.conditional})));
 const actual=observations.map(v=>[v.file,v.line,v.algorithm,v.callee]);
 const pass=JSON.stringify(actual.sort())===JSON.stringify(expected.sort())&&observations.every(v=>v.assessment==='inventory-only'&&v.credit===0&&v.advice===(v.algorithm==='HMAC-SHA256'?'authentication-purpose':'digest-purpose'));
 rows.push({id:'FP03-POST-'+id,status:pass?'pass':'fail',actual,expected,observations,parsed:output.every(f=>f.status==='parsed')});
}
const lexicalDigest=createHash('sha256').update(JSON.stringify(DETECTION_RULES)).digest('hex');
rows.push({id:'FP03-POST-CATALOG',status:DETECTION_RULES.every(r=>!['SHA-384','HMAC-SHA256'].includes(r.name))?'pass':'fail',lexicalDigest});
console.log(JSON.stringify({version:1,rows,pass:rows.filter(x=>x.status==='pass').length,fail:rows.filter(x=>x.status==='fail').length},null,2));process.exitCode=rows.some(x=>x.status==='fail')?1:0;
