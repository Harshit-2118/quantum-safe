// Installed qualification must use the actual tsx launcher and commands.
const installed = process.env.QS_PHASE7_INSTALLED === '1';
const launcher = installed ? ['--import','tsx'] : ['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs'];
// Phase7 independent consumer/metadata regression, only generated inert source text.
// Set QS_PHASE7_INSTALLED=1 for installed tsx. Otherwise use the offline adapter.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,existsSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'), python=process.argv[3]||'python3', selection=process.argv[4]||'all';
const chosen=selection==='all'?null:new Set(selection.split(','));
const req=createRequire(root+'/package.json'),Ajv=req('ajv'),ajv=new Ajv({allErrors:true});
ajv.addSchema(JSON.parse(readFileSync(join(root,'schemas/recovery-precision-v2.schema.json'),'utf8')),'recovery-precision-v2');
const schema=n=>ajv.compile(JSON.parse(readFileSync(join(root,'schemas',n+'.schema.json'),'utf8')));
const rootTmp=mkdtempSync(join(tmpdir(),'p7-opaque-root-canary-')),folder=join(rootTmp,'input'),outputs=join(rootTmp,'outputs');
mkdirSync(folder);mkdirSync(outputs);
const name='opaque-file-canary.js', relative='opaque-relative-canary/'+name, abs=join(folder,relative);mkdirSync(join(folder,'opaque-relative-canary'));const marker='opaque-source-canary-744', secret='opaque-secret-canary-569';
const positive="import {createHash as h} from 'node:crypto';\nconst localCanary='"+secret+"';\nh('md5'); // "+marker+"\n";
const foreign=positive.replace('node:crypto','foreign-crypto'), malformed=positive+'const invalid = ;\n';
const reformat=positive.replace('const localCanary','const renamedCanary').replace('h(\'md5\')','h(\'md5\')');
const alt=positive.replace("'md5'","'sha256'"), dynamic=positive.replace("'md5'","choice");
const env={...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root,QS_TEST_PYTHON:python,GOPROXY:'off',GOSUMDB:'off',GOTOOLCHAIN:'local',npm_config_offline:'true',NEXT_TELEMETRY_DISABLED:'1',PYTHONDONTWRITEBYTECODE:'1',TZ:'UTC',LANG:'C.UTF-8'};
const loader=[...launcher];
const records=[], processes=[], cache=new Map();
const sha=s=>createHash('sha256').update(s).digest('hex');
function run(script,args=[],adapt=true){
 const p=spawnSync(process.execPath,[...(adapt?loader:[]),'scripts/'+script,...args],{cwd:root,env,encoding:'utf8',timeout:180000,maxBuffer:16*1024*1024});
 const o=p.stdout||'',e=p.stderr||'';
 processes.push({script,exit:p.status,stdoutSha256:sha(o),stderrSha256:sha(e),stdoutBytes:Buffer.byteLength(o),stderrBytes:Buffer.byteLength(e),timedOut:p.error?.code==='ETIMEDOUT'});
 if(p.error)throw Error('child-unavailable');return {exit:p.status,o,e,json(){return JSON.parse(o)}};
}
function scan(source,flags=[]){
 const k=JSON.stringify([source,flags]);if(cache.has(k))return cache.get(k);
 writeFileSync(abs,source);const r=run('cli.ts',[folder,'--format','json',...flags]);cache.set(k,r);return r;
}
function optional(source,flags=[]){
 const k=JSON.stringify(['source-only',source,flags]);if(cache.has(k))return cache.get(k);
 writeFileSync(abs,source);const r=run('recovery-inventory.mjs',['--root',folder,'--file',relative,...flags],false);cache.set(k,r);return r;
}
const mode=['ordinary-redact','scale-summary','source-redact','config-redact','authority-redact'];
const privacy=(s,m)=>m===0?scan(s,['--redact']):m===1?scan(s,['--scale-project','--scale-summary']):optional(s,m===2?['--redact']:m===3?['--config-proof','--redact']:['--authority','--redact']);
const bounds=x=>x.inventory.flatMap(v=>v.locations||[]).filter(l=>l.dataFlow?.resolvedCallee==='node:crypto.createHash');
const nom=r=>{assert.equal(r.exit,0);assert(!r.e);let x=r.json();assert(schema('inventory-1.13')(x));return x};
const safe=(r,schemaName)=>{assert.equal(r.exit,0);assert(!r.e);const x=r.json();assert(schema(schemaName)(x));return x};
function acceptSafe(r,m){return safe(r,['redacted-1.0','scale-coverage-1.0','recovery-source-v1','configproof-v1','recovery-authority-v3'][m])}
let seq=0;function save(x){const n=join(outputs,'report-'+(++seq)+'.json');writeFileSync(n,typeof x==='string'?x:JSON.stringify(x));return n}
function comparison(s1,s2,flags=[],redact=false){const a=scan(s1,redact?['--redact']:[]),b=scan(s2,redact?['--redact']:[]);assert([0,2].includes(a.exit)&&[0,2].includes(b.exit));return run('compare-reports.ts',[save(a.o),save(b.o),...flags])}
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await imp('scanner.ts'),{annotateJavaScriptProject}=await imp('javascript-project.ts');
const {scanRecoveryJavaScript:recover}=await imp('recovery-javascript.mjs'), {scanConfigurationProof:config}=await imp('configproof-analyzer.mjs');
const {identifyFindings,identifyPrivateFindings}=await imp('cli-evidence.ts');
const direct=(s,path='f.js')=>annotateJavaScriptProject([{path,source:s,findings:scanText(s,path)}]).files[0];
const rawBound=(s,path='f.js')=>direct(s,path).findings.filter(f=>f.dataFlow?.resolvedCallee==='node:crypto.createHash');
const row=(track,subject,facet)=>track+'-'+String(subject*5+facet+1).padStart(2,'0');
function test(track,subject,facet,expected,fn,mode=installed?'installed':'adapter'){
 const id=row(track,subject,facet);if(chosen&&!chosen.has(id))return;
 try{const result=fn();assert(result===true||typeof result==='string'||typeof result==='number');records.push({id,state:'pass',expected,observed:result===true?'assertion satisfied':String(result),mode});}
 catch(e){records.push({id,state:'fail',expected,observed:e?.code==='ERR_ASSERTION'?'assertion mismatch':e?.message==='child-unavailable'?'child unavailable':'invalid or missing result',mode});}
}
function group(t,s,arr){for(let i=0;i<arr.length;i++)test(t,s,i,arr[i][0],arr[i][1],arr[i][2])}
try{
group('34',0,[
 ['canonical ordinary written evidence has bound Node MD5 call',()=>bounds(nom(scan(positive))).length===1],
 ['same bound operation survives opt-in full scale mode',()=>bounds(nom(scan(positive,['--scale-project']))).length===1],
 ['foreign module report has no bound Node digest',()=>bounds(nom(scan(foreign))).length===0],
 ['dynamic selector not promoted to a definite MD5',()=>bounds(nom(scan(dynamic))).every(l=>l.dataFlow.algorithm!=='MD5')],
 ['CRLF source preserves native bound MD5 operation',()=>bounds(nom(scan(positive.replaceAll('\n','\r\n')))).length===1]
]);
group('34',1,[
 ['explicit JSON export writes schema-valid report',()=>{writeFileSync(abs,positive);let p=join(outputs,'explicit.json'),r=run('cli.ts',[folder,'--format','json','--output',p]);assert.equal(r.exit,0);return schema('inventory-1.13')(JSON.parse(readFileSync(p)))===true}],
 ['restricted JSON report validates against restricted schema',()=>!!safe(scan(positive,['--redact']),'redacted-1.0')],
 ['malformed report comparator refuses duplicate fields',()=>{let v=nom(scan(positive));const a=save(v), b=save('{"inventory":[],"inventory":[]}');return run('compare-reports.ts',[a,b]).exit===2}],
 ['no cross-profile comparison presented as comparable',()=>{const a=save(nom(scan(positive))),b=save(safe(scan(positive,['--redact']),'redacted-1.0'));return run('compare-reports.ts',[a,b]).exit===2}],
 ['equivalent repeat identical JSON except actual generation time',()=>{let a=nom(scan(positive));writeFileSync(abs,positive);let b=nom(run('cli.ts',[folder,'--format','json']));delete a.generatedAt;delete b.generatedAt;return JSON.stringify(a)===JSON.stringify(b)}]
]);
group('34',2,[
 ['ordinary occurrence total agrees with inventory counts',()=>{let a=nom(scan(positive));return a.inventory.reduce((n,v)=>n+v.occurrences,0)===a.summary.totalFindings}],
 ['restricted grouped finding count equals total findings',()=>{let r=safe(scan(positive,['--redact']),'redacted-1.0');return r.inventory.reduce((n,v)=>n+v.findings.length,0)===r.summary.totalFindings}],
 ['foreign owner cannot gain source-bound Node call by aggregation',()=>!bounds(nom(scan(foreign,['--scale-project']))).length],
 ['scale summary records syntax failure without complete graph coverage',()=>{let r=scan(malformed,['--scale-project','--scale-summary']);assert([0,2].includes(r.exit));let v=r.json();return v.incomplete===true&&v.totals.graphAnalyzed===0}],
 ['renamed unrelated literal leaves aggregate groups stable',()=>{let a=privacy(positive,0).json(),b=privacy(reformat,0).json();return JSON.stringify(a.inventory)===JSON.stringify(b.inventory)}]
]);
group('34',3,[
 ['ordinary actual policy-diff accepts two valid inventories',()=>safe(comparison(positive,alt,['--policy-diff']),'policy-diff-2.0')!==null],
 ['restricted same-mode policy comparison accepts aggregate reports',()=>{let r=comparison(positive,alt,['--policy-diff'],true);return r.exit===0&&!!r.json()}],
 ['policy comparator refuses malformed second report',()=>{let a=save(nom(scan(positive))),b=save('{}');return run('compare-reports.ts',[a,b,'--policy-diff']).exit===2}],
 ['diff of explicit unclear/dynamic selection does not prove deployment',()=>{let r=comparison(positive,dynamic,['--policy-diff']);return r.exit===0&&!r.o.includes('"runtime-proven"')}],
 ['same report compared to itself has zero observation delta',()=>{let r=comparison(positive,positive);return r.exit===0&&r.json().observationDelta===0}]
]);
group('34',4,[
 ['source-bound finding identity survives repeated direct annotation',()=>{let a=identifyFindings(rawBound(positive),positive),b=identifyFindings(rawBound(positive),positive);return a.length===1&&a[0].id===b[0].id}],
 ['native source review export has one record per actual finding',()=>{writeFileSync(abs,positive);let p=join(outputs,'review.json');let r=nom(run('cli.ts',[folder,'--format','json','--export-reviews',p]));let v=JSON.parse(readFileSync(p));return v.records.length===r.summary.totalFindings}],
 ['malformed review-pair verification refuses missing directory',()=>run('verify-review-pair.ts',[join(outputs,'missing')]).exit!==0],
 ['metadata-only protected finding cannot contain source hash detail',()=>{let a=identifyPrivateFindings(rawBound(positive));return a.length===1&&a[0].evidenceScope==='metadata-only'}],
 ['review identifier changes with source path',()=>{let a=identifyFindings(rawBound(positive,'a.js'),positive),b=identifyFindings(rawBound(positive,'b.js'),positive);return a.length===1&&b.length===1&&a[0].id!==b[0].id}]
]);
group('34',5,[
 ['comparison description text generated from valid actual reports',()=>{let r=comparison(positive,alt,['--text']);return r.exit===0&&r.o.length>20}],
 ['restricted plain comparison retains aggregate scope',()=>{let r=comparison(positive,alt,[],true);return r.exit===0&&r.json().mode==='aggregate'}],
 ['explanation command rejects missing artifact without source leak',()=>{let r=run('explain-review-pair.ts',[join(outputs,'missing')]);return r.exit!==0&&!r.o.includes(rootTmp)&&!r.e.includes(marker)}],
 ['same comparison with dynamic selector never labels runtime proof',()=>{let r=comparison(dynamic,alt);return r.exit===0&&!r.o.includes('"runtime-proven"')}],
 ['comparison text omits arbitrary source marker despite changed source',()=>{let r=comparison(positive,alt,['--text']);return r.exit===0&&!r.o.includes(marker)&&!r.e.includes(marker)}]
]);
group('34',6,[
 ['configuration proof retains exact digest selector geometry',()=>{let r=safe(optional(positive,['--config-proof']),'configproof-v1');let f=r.files[0].facts[0];return f.category==='algorithm-selector'&&positive.slice(f.configStart,f.configEnd)==="'md5'"}],
 ['restricted configuration group retains count of local facts',()=>{let r=safe(optional(positive,['--config-proof']),'configproof-v1'),q=safe(optional(positive,['--config-proof','--redact']),'configproof-v1');return q.groups.reduce((n,f)=>n+f.count,0)===r.files[0].facts.length}],
 ['foreign module does not emit public digest selector proof',()=>{let r=safe(optional(foreign,['--config-proof']),'configproof-v1');return r.files[0].facts.length===0}],
 ['unknown digest selector non-definite or absent',()=>{let r=optional(dynamic,['--config-proof']);assert([0,2].includes(r.exit));let x=r.json();return x.files[0].facts.every(f=>f.completeness!=='explicit')}],
 ['CRLF retains exact selector category without authority promotion',()=>{let source=positive.replaceAll('\n','\r\n'),r=safe(optional(source,['--config-proof']),'configproof-v1');return r.authenticatedAuthority==='not-established'&&r.files[0].facts.some(f=>source.slice(f.configStart,f.configEnd)==="'md5'")}]
]);
group('34',7,[
 ['redaction removes ordinary file paths',()=>{let r=scan(positive,['--redact']);return !!safe(r,'redacted-1.0')&&!r.o.includes(name)}],
 ['source-only redacted aggregate contains no coordinates but native groups',()=>{let r=optional(positive,['--redact']);return !!safe(r,'recovery-source-v1').groups.length&&!r.o.includes('anchorStart')}],
 ['wrong owner redacted groups do not show bound node:crypto',()=>{let r=safe(optional(foreign,['--redact']),'recovery-source-v1');return r.groups.every(x=>x.provider!=='node:crypto')}],
 ['malformed source restricted result not deceptively parsed',()=>{let r=optional(malformed,['--redact']);assert([0,2].includes(r.exit));let x=r.json();return (x.statuses.parsed||0)===0}],
 ['restricted JSON stable after independent child same source',()=>{let r=privacy(positive,0);writeFileSync(abs,positive);let z=run('cli.ts',[folder,'--format','json','--redact']);return r.exit===0&&z.exit===0&&r.o===z.o}]
]);
// Five materially different privacy surfaces for each scoped field. Do not
// claim anonymization for hashes or local authorized source evidence.
const subjects=[
 ['source text',[marker,"import {createHash as h}"]],
 ['absolute path',[rootTmp,abs]],
 ['relative path',['opaque-relative-canary',relative]],
 ['filename',[name,'opaque-file-canary']],
 ['identifier',['qs1-','cfgfile-','cfg1-','sourceSha256']],
 ['secret marker',[secret,'localCanary']],
 ['coordinate leakage',['"anchorStart"','"configStart"','"line":','"column":']],
 ['exception detail',['PRIVATE_EXCEPTION_CANARY','SyntaxError:','at file://']]
];
// Different input canaries and mutations for each row prevent counting a single
// no-leak observation five times. Render profiling metadata is intentionally permitted.
for(let s=0;s<subjects.length;s++)for(let f=0;f<5;f++){
 const [what,canaries]=subjects[s],source=positive.replace(marker,marker+'-'+s+'-'+f)+(s===7?'\nthrow Error("PRIVATE_EXCEPTION_CANARY");':'');
 const schemas=['redacted-1.0','scale-coverage-1.0','recovery-source-v1','configproof-v1','recovery-authority-v3'];
 const populated=x=>Array.isArray(x.inventory)?x.inventory.length>0:Array.isArray(x.groups)?x.groups.length>0:x.reportedFindings>0;
 const absent=r=>canaries.every(c=>!(r.o+r.e).includes(c));
 test('35',s,f,mode[f]+' removes '+what+' with '+['canonical positive','alternate aggregate positive','forbidden field rejected by schema','incomplete malformed source sanitized','unrelated source perturbation'][f],()=>{
  if(f===3){let r=privacy(source+'\nconst invalid = ;',f);assert([0,2].includes(r.exit));const x=r.json();return schema(schemas[f])(x)&&absent(r)&&(x.statuses.parsed||0)===0}
  const r=privacy(source,f),x=acceptSafe(r,f);assert(absent(r)&&populated(x));
  if(f===2){const key=['source','absolutePath','relativePath','filename','findingId','secret','coordinates','exception'][s];let y={...x,[key]:canaries[0]};return !schema(schemas[f])(y)}
  if(f===4){const z=privacy(source.replace(marker,marker+'-changed'),f),y=acceptSafe(z,f);return absent(z)&&populated(y)&&JSON.stringify(x.groups)===JSON.stringify(y.groups)}
  return true;
 })
}
// Direct new regression controls with proper role, anchor, and participation.
const ncrypto="import {createHash as h} from 'node:crypto';\n";
const seamBase=ncrypto+"const key='createHash';\nh('sha512');";
group('36',0,[
 ['Phase6 exact ordinary alias still recovers bound caller',()=>rawBound(seamBase).length===1],
 ['Phase6 computed destructuring literal equivalent bound call',()=>rawBound("import c from 'node:crypto'; const {['createHash']:make}=c;make('sha512');").length===1],
 ['Phase6 false-owner twin not definitely bound',()=>!rawBound(seamBase.replace('node:crypto','foreign')).length],
 ['Phase6 opaque selector with same literal not promoted',()=>!rawBound("import c from 'node:crypto'; const {[flag]:make}=c;make('sha512');").length],
 ['Phase6 renamed alias equivalent caller provenance',()=>rawBound(seamBase.replace('as h','as maker').replace("h('sha512')","maker('sha512')")).length===1]
]);
const wc="import {webcrypto as w} from 'node:crypto';", sibling="w.subtle.generateKey({name:'AES-GCM',length:128},false,['encrypt']);", detach="const imp=w.subtle.importKey;imp('raw',k,'AES-GCM',true,['encrypt']);";
group('36',1,[
 ['ConfigProof reason compatibility maps unbound method and preserves sibling',()=>{let q=config(wc+detach+sibling,'javascript');return q.reasons.includes('unbound-method')&&q.facts.length>0}],
 ['same reason closes actual optional project CLI schema',()=>{let r=optional(wc+detach+sibling,['--config-proof','--mode','project']);assert([0,2].includes(r.exit));let q=r.json();return schema('configproof-v1')(q)&&q.files[0].facts.length>0}],
 ['wrong provider never contributes definite public config',()=>config(wc.replace('node:crypto','foreign')+detach+sibling,'javascript').facts.length===0],
 ['raw native reason kept distinct from configuration vocabulary',()=>recover(wc+detach,'javascript').reasons.includes('unbound-webcrypto-method')],
 ['sibling fact count unchanged after independent whitespace',()=>config(wc+detach+sibling,'javascript').facts.length===config(wc+'\n'+detach+'\n'+sibling,'javascript').facts.length]
]);
const pycode="import hashlib as h\nclass Derive:\n    cost = 2**14\n    block = 8\n    jobs = 2\n    limit = 0\n    def derive(self, password, salt, n=None, r=None):\n        n = n or self.cost\n        r = r or self.block\n        return h.scrypt(password, salt=salt, n=n, r=r, p=self.jobs, maxmem=self.limit)\n";
const pyfile=join(folder,'inert.py');
function scrypt(s,mode='isolated'){writeFileSync(pyfile,s);let p=run('recovery-inventory.mjs',['--root',folder,'--file','inert.py','--python',python,'--mode',mode],false);assert([0,2].includes(p.exit));let r=p.json();return r.files[0].facts.filter(f=>f.operation==='configuration'&&f.family==='scrypt')}
group('36',2,[
 ['four source-only scrypt default facts',()=>scrypt(pycode).length===4],
 ['project-mode same four default facts',()=>scrypt(pycode,'project').length===4],
 ['foreign Python module yields no scrypt facts',()=>scrypt(pycode.replace('import hashlib','import foreign')).length===0],
 ['scrypt unknown duplicate class field withheld',()=>scrypt(pycode.replace('jobs = 2','jobs = 2\n    jobs = 5')).length===3],
 ['Unicode CRLF Python default geometry retains four source-only facts',()=>(()=>{let r=scrypt('# 🐍\r\n'+pycode.replaceAll('\n','\r\n'));return r.length===4&&r.every(f=>f.evidenceTier==='source-only')})()]
]);
// Don't allow the Python file to contaminate subsequent ordinary scans.
rmSync(pyfile,{force:true});cache.clear();
group('36',3,[
 ['source-bound identity contains one exact source location',()=>identifyFindings(rawBound(positive),positive).length===1],
 ['same source private representation is metadata-only',()=>identifyPrivateFindings(rawBound(positive)).every(x=>x.evidenceScope==='metadata-only')&&rawBound(positive).length===1],
 ['foreign twin has no definite source attribution',()=>rawBound(foreign).length===0],
 ['malformed source not reported as parsed bound operation',()=>direct(malformed).status!=='parsed'&&rawBound(malformed).length===0],
 ['changing non-call source changes evidence hash not site ID',()=>{let a=identifyFindings(rawBound(positive),positive)[0],b=identifyFindings(rawBound(positive.replace(secret,secret+'2')),positive.replace(secret,secret+'2'))[0];return a.id===b.id&&a.evidenceHash!==b.evidenceHash}]
]);
group('36',4,[
 ['unshadowed crypto alias has bound owner',()=>rawBound(ncrypto+"h('sha512');").length===1],
 ['inner shadow still allows independent outer call',()=>rawBound(ncrypto+"function f(h){h('sha512');} h('sha512');").length===1],
 ['parameter shadow alone cannot be Node caller',()=>rawBound(ncrypto+"function f(h){h('sha512');}").length===0],
 ['reassigned alias does not yield definite original provider',()=>rawBound("import c from 'node:crypto';let m=c.createHash;m=unknown;m('sha512');").length===0],
 ['alpha-renamed alias stays bound without inherited shadow',()=>rawBound("import {createHash as other} from 'node:crypto';other('sha512');").length===1]
]);
group('36',5,[
 ['plain well-formed JS positive parser control',()=>direct(ncrypto+"h('sha512');").status==='parsed'],
 ['TS interface accepted in .ts file with valid bound call',()=>direct(ncrypto+"interface Shape {x:number}; h('sha512');",'f.ts').status==='parsed'],
 ['TS-only syntax in .js rejected with no bound operation',()=>direct(ncrypto+"interface Shape {x:number}; h('sha512');").status!=='parsed'&&rawBound(ncrypto+"interface Shape {x:number}; h('sha512');").length===0],
 ['malformed selector is not considered a safe negative parse',()=>direct(ncrypto+"h(;").status!=='parsed'],
 ['CRLF cannot bypass typed-JS rejection',()=>direct((ncrypto+"interface Shape {x:number}; h('sha512');").replaceAll('\n','\r\n')).status!=='parsed']
]);
group('36',6,[
 ['redacted CLI retains positive observation without source literal',()=>{let r=privacy(positive,0);return !!safe(r,'redacted-1.0').inventory.length&&!r.o.includes(secret)}],
 ['source-only redact removes file digest without losing positive group',()=>{let r=privacy(positive,2);return !!safe(r,'recovery-source-v1').groups.length&&!r.o.includes('sourceSha256')}],
 ['redacted foreign source group contains no node:crypto',()=>safe(privacy(foreign,2),'recovery-source-v1').groups.every(x=>x.provider!=='node:crypto')],
 ['restricted malformed source records explicit non-parsed status',()=>{let r=privacy(malformed,2);assert([0,2].includes(r.exit));return (r.json().statuses.parsed||0)===0}],
 ['restricted config proof insensitive to unrelated secret content',()=>privacy(positive,3).o===privacy(positive.replace(secret,secret+'different'),3).o]
]);
group('36',7,[
 ['bounded ordinary analysis has flow summary and no limit on normal file',()=>{let v=direct(positive);return !!v.flowSummary&&!v.flowSummary.limitReached}],
 ['actual scale summary tracks bounded single-file retention',()=>{let r=safe(privacy(positive,1),'scale-coverage-1.0');return r.resources.retainedFiles===1&&r.resources.workFiles===1}],
 ['oversized input rejected by explicit file ceiling before graph attribution',()=>{writeFileSync(abs,'//'+ 'x'.repeat(1024*1024+5));let r=run('cli.ts',[folder,'--format','json','--scale-project','--scale-summary','--max-file-mb','1']);assert([0,2].includes(r.exit));let v=r.json();return v.totals.graphAnalyzed===0}],
 ['malformed source completeness not equated to graph success',()=>{let r=privacy(malformed,1);assert([0,2].includes(r.exit));return r.json().incomplete&&r.json().totals.graphAnalyzed===0}],
 ['valid fresh request after prior refused request restores graph analysis',()=>{writeFileSync(abs,positive);let r=run('cli.ts',[folder,'--format','json','--scale-project','--scale-summary']);return safe(r,'scale-coverage-1.0').totals.graphAnalyzed===1}]
]);
}finally{
 rmSync(rootTmp,{recursive:true,force:true});
}
if(chosen)assert.equal(records.length,chosen.size);
console.log(JSON.stringify({records,processes,counts:Object.fromEntries(['pass','fail'].map(k=>[k,records.filter(r=>r.state===k).length]))}));
process.exitCode=records.some(x=>x.state==='fail')?1:0;
