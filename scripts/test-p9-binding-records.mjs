/* Inert wrapper arguments and direct object binding patterns; source-level native recovery only. */
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
const root=resolve(process.env.QS_PHASE1_SOURCE_ROOT||'.');
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const cases=[];
for(const lang of ['js','ts']){
 const imports="import {createHmac as mac,createHash as hash} from 'node:crypto';\n";
 const sentinel="hash('sha256');";
 const add=(id,body,macs,callerLines=[],conditional=false)=>{
  const file='entry.'+lang,source=imports+body+'\n'+sentinel;
  cases.push({id:id+'-'+lang,files:{[file]:source},macs,callerLines,conditional,anchorFile:file});
 };
 add('literal-property','function run(options){return mac(options.digest,key)}\nrun({digest:"sha512"});', ['HMAC-SHA512'],[3]);
 add('bracket-property','const run=(options)=>mac(options["digest"],key);\nrun({digest:"sha512"});', ['HMAC-SHA512'],[3]);
 add('closed-callable-field','function run(options){return options.seal(options.digest,key)}\nrun({seal:mac,digest:"sha512"});', ['HMAC-SHA512'],[3]);
 add('unknown-inert-key','const input=external;\nfunction run(options){return mac(options.digest,options.key)}\nrun({digest:"sha512",key:input});', ['HMAC-SHA512'],[4]);
 add('direct-destructure','function run({seal,digest}){return seal(digest,key)}\nrun({seal:mac,digest:"sha512"});', ['HMAC-SHA512'],[3]);
 add('renamed-destructure','const run=({digest:algorithm,op:seal})=>seal(algorithm,key);\nrun({digest:"sha512",op:mac});', ['HMAC-SHA512'],[3]);
 add('two-known-callers','function run(options){return mac(options.digest,key)}\nrun({digest:"sha256"});\nrun({digest:"sha512"});', ['HMAC-SHA256','HMAC-SHA512'],[3,4],true);
 add('known-unknown-callers','function run(options){return mac(options.digest,key)}\nrun({digest:"sha512"});\nrun(opaque);', ['HMAC-SHA512'],[3],true);
 add('record-mutated','function run(options){options.digest=foreign;return mac(options.digest,key)}\nrun({digest:"sha512"});', []);
 add('record-escape','function run(options){foreign(options);return mac(options.digest,key)}\nrun({digest:"sha512"});', []);
 add('record-dynamic-key','function run(options){return mac(options[opaque],key)}\nrun({digest:"sha512"});', []);
 add('record-alias-escape','function run(options){const alias=options;foreign(alias);return mac(options.digest,key)}\nrun({digest:"sha512"});', []);
 add('record-captured','function run(options){const later=()=>mac(options.digest,key);return later()}\nrun({digest:"sha512"});', []);
 add('record-getter','function run(options){return mac(options.digest,key)}\nrun({get digest(){return "sha512"}});', []);
 add('record-unknown-spread','function run(options){return mac(options.digest,key)}\nrun({digest:"sha512",...opaque});', []);
 add('record-duplicate','function run(options){return mac(options.digest,key)}\nrun({digest:"sha512",digest:opaque});', []);
 add('record-prototype','function run(options){return mac(options.digest,key)}\nrun({__proto__:{digest:"sha512"}});', []);
 add('record-unknown-key','function run(options){return mac(options.digest,key)}\nrun({[opaque]:"sha512"});', []);
 add('record-side-effect','function run(options){return mac(options.digest,key)}\nrun({digest:"sha512",other:opaque()});', []);
 add('record-variable-escape','function run(options){return mac(options.digest,key)}\nconst o={digest:"sha512"};foreign(o);run(o);', []);
 add('destructure-default','function run({digest="sha512"}){return mac(digest,key)}\nrun({});', []);
 add('destructure-rest','function run({digest,...rest}){return mac(digest,key)}\nrun({digest:"sha512"});', []);
 add('destructure-nested','function run({nested:{digest}}){return mac(digest,key)}\nrun({nested:{digest:"sha512"}});', []);
 add('destructure-missing','function run({seal,digest}){return seal(digest,key)}\nrun({seal:mac});', []);
 add('destructure-rebound','function run({seal,digest}){seal=foreign;return seal(digest,key)}\nrun({seal:mac,digest:"sha512"});', []);
 const e='entry.'+lang,m='service.'+lang;
 cases.push({id:'project-literal-record-'+lang,files:{[e]:"import {run} from './"+m+"';\nrun({digest:'sha512'});", [m]:imports+"export function run(options){return mac(options.digest,key)}\n"+sentinel},macs:['HMAC-SHA512'],callerLines:[2],conditional:false,anchorFile:m});
}
const only=process.argv[2]?new Set(process.argv[2].split(',')):null;
const rows=[];
for(const c of cases){
 if(only&&!only.has(c.id))continue;
 const result=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const findings=result.files.flatMap(f=>f.findings.flatMap((x,i)=>x.dataFlow?[{
  path:f.path,family:x.rule.name,callee:x.dataFlow.resolvedCallee,conditional:x.dataFlow.conditional,
  anchor:f.boundSourceSites?.find(a=>a.ordinal===i+1),callers:f.boundCallerSites?.find(a=>a.ordinal===i+1)?.callers||[]}]:[]));
 const macs=findings.filter(x=>x.callee==='node:crypto.createHmac'),hash=findings.filter(x=>x.callee==='node:crypto.createHash'&&x.family==='SHA-256');
 const families=macs.map(x=>x.family).sort(),callerLines=[...new Set(macs.flatMap(x=>x.callers.map(a=>a.line)))].sort((a,b)=>a-b);
 const actual={families,callerLines,conditional:macs.map(x=>x.conditional),anchors:macs.map(x=>({path:x.path,line:x.anchor?.line})),hash:hash.length};
 const expected={families:c.macs,callerLines:c.callerLines,conditional:c.conditional};
 const ok=JSON.stringify(families)===JSON.stringify(c.macs)&&JSON.stringify(callerLines)===JSON.stringify(c.callerLines)&&
   macs.every(x=>x.conditional===c.conditional&&x.anchor&&x.path===c.anchorFile)&&hash.length===1&&!result.issues.length&&!result.files.some(f=>f.flowSummary?.limitReached);
 rows.push({id:c.id,state:ok?'pass':'fail',expected,actual,issues:result.issues.map(x=>x.reason),fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex')});
}
if(only&&only.size!==rows.length)throw Error('unknown case');
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.every(r=>r.state==='pass')?0:1;
