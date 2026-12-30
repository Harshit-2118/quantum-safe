// Local policy source syntax only. No code execution, no runtime/authority claim.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawnSync} from 'node:child_process';
const [rootArg='.',...selectedArgs]=process.argv.slice(2),root=resolve(rootArg),sel=new Set(selectedArgs);
const {scanConfigurationProof:scan}=await import(pathToFileURL(root+'/src/lib/configproof-analyzer.mjs'));
const map="const permitted={rsa:['RS256','PS256'],ec:['ES256']};";
const select="const chosen=permitted[key.asymmetricKeyType];";
const check="if(!chosen.includes(alg)){throw Error('rejected')}";
const missing="if(!chosen){throw Error('missing')}";
const diagnostic="if(!chosen.includes(alg)){throw Error(`invalid ${chosen.join(', ')}`)}";
const curve="const allowed={ES256:'prime256v1',ES384:'secp384r1'};";
const cselect="const chosen=allowed[alg];const observed=key.asymmetricKeyDetails.namedCurve;";
const cguard="if(observed!==chosen){throw Error('curve mismatch')}";
const cdiag="if(observed!==chosen){throw Error(`expected ${chosen}`)}";
const wrap=(a,b,c)=>a+'\nfunction verify(alg,key){'+b+c+'}\n';
const examples=[
 ['baseline-direct',wrap(map,select,check),2,'jwt-algorithm-allowlist'],
 ['commonjs-terminal-guard',map+'module.exports=function(alg,key){'+select+missing+diagnostic+'}',2,'jwt-algorithm-allowlist'],
 ['commonjs-shadowed-module',map+'const module=foreign;module.exports=function(alg,key){'+select+missing+diagnostic+'}',0,'jwt-algorithm-allowlist'],
 ['renamed-map-export',map+'export {permitted as exposed}; function verify(alg,key){'+select+diagnostic+'}',0,'jwt-algorithm-allowlist'],
 ['default-map-export',map+'export default permitted; function verify(alg,key){'+select+diagnostic+'}',0,'jwt-algorithm-allowlist'],
 ['distinct-diagnostic-selection',wrap(map,select+'const other=permitted[another.asymmetricKeyType];','if(!chosen.includes(alg)){throw Error(`invalid ${other.join(", ")}`)}'),0,'jwt-algorithm-allowlist'],
 ['global-error-write',wrap('Error=foreign;'+map,select,diagnostic),0,'jwt-algorithm-allowlist'],
 ['global-join-write',wrap('Array.prototype.join=foreign;'+map,select,diagnostic),0,'jwt-algorithm-allowlist'],
 ['presence-before-membership',wrap(map,select,missing+check),2,'jwt-algorithm-allowlist'],
 ['diagnostic-terminal-join',wrap(map,select,missing+diagnostic),2,'jwt-algorithm-allowlist'],
 ['diagnostic-join-without-presence',wrap(map,select,diagnostic),2,'jwt-algorithm-allowlist'],
 ['curve-baseline',wrap(curve,cselect,cguard),2,'curve'],
 ['curve-terminal-template',wrap(curve,cselect,cdiag),2,'curve'],
 ['curve-before-guard-escape',wrap(curve,cselect,'unknown(chosen);'+cdiag),0,'curve'],
 ['allowlist-before-guard-escape',wrap(map,select,'opaque(chosen);'+diagnostic),0,'jwt-algorithm-allowlist'],
 ['allowlist-write',wrap(map,select,'chosen[0]="RS512";'+diagnostic),0,'jwt-algorithm-allowlist'],
 ['map-shape-unproved',wrap("const permitted={rsa:['foreign']};",select,diagnostic),0,'jwt-algorithm-allowlist'],
 ['nonterminal-join',wrap(map,select,'if(!chosen.includes(alg)){log(chosen.join(", "));}'),0,'jwt-algorithm-allowlist'],
 ['nonterminal-template',wrap(curve,cselect,'if(observed!==chosen){log(`expected ${chosen}`);}'),0,'curve'],
 ['unrelated-guard',wrap(map,select,'if(flag){throw Error(`invalid ${chosen.join(", ")}`)}'+check),0,'jwt-algorithm-allowlist'],
 ['outside-guard-join',wrap(map,select,'log(chosen.join(", "));'+check),0,'jwt-algorithm-allowlist'],
 ['unrelated-curve-guard',wrap(curve,cselect,'if(flag){throw Error(`expected ${chosen}`)}'+cguard),0,'curve'],
 ['foreign-key-selector',wrap(map,'const chosen=permitted[key.name];',diagnostic),0,'jwt-algorithm-allowlist'],
 ['opaque-curve-selector',wrap(curve,'const chosen=allowed[alg];const observed=key.namedCurve;',cdiag),0,'curve'],
 ['map-export-escape',wrap(map+'export {permitted};',select,diagnostic),0,'jwt-algorithm-allowlist'],
 ['alias-mutation',wrap(map,select+'const alias=chosen;alias.push("RS512");',diagnostic),0,'jwt-algorithm-allowlist'],
 ['presence-not-validation',wrap(map,select,missing),0,'jwt-algorithm-allowlist'],
 ['curve-template-opaque-call',wrap(curve,cselect,'if(observed!==chosen){throw Error(`expected ${opaque(chosen)}`)}'),0,'curve']
];
const rows=[],sha=s=>createHash('sha256').update(s).digest('hex');
function result(source,lang,category){
 const r=scan(source,lang);const facts=r.facts.filter(f=>f.category===category&&f.basis==='local-source-validation');
 return {count:facts.length,kinds:facts.map(f=>f.operationKind).sort(),status:r.status,reasons:r.reasons,allLocal:facts.every(f=>f.operation==='configuration'&&f.completeness==='explicit')};
}
for(const [id,s,n,k] of examples)for(const lang of ['javascript','typescript']){
 const name=id+'-'+lang;if(sel.size&&!sel.has(name))continue;
 const v=result(s,lang,k);const pass=v.count===n&&v.allLocal&&(n!==2||JSON.stringify(v.kinds)===JSON.stringify(['policy-declaration','policy-membership-check']));
 rows.push({id:name,state:pass?'pass':'fail',sourceSha256:sha(s),observed:v,expected:n});
}
// Actual supplied static CLI producer and restricted output, inert token only.
for(const [id,source,k] of [['cli-allowlist',wrap(map,select,missing+diagnostic),'jwt-algorithm-allowlist'],['cli-curve',wrap(curve,cselect,cdiag),'curve']]){
 if(sel.size&&!sel.has(id))continue;
 const d=mkdtempSync(join(tmpdir(),'phase8-policy-'));try{
  writeFileSync(join(d,'source.js'),source+'\n// INERT_PRIVATE_POLICY_CANARY\n');
  const args=['scripts/recovery-inventory.mjs','--root',d,'--file','source.js','--mode','isolated','--config-proof'];
  const a=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024}),b=spawnSync(process.execPath,[...args,'--redact'],{cwd:root,encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
  let full,red;try{full=JSON.parse(a.stdout);red=JSON.parse(b.stdout);}catch{}
  const facts=full?.files?.flatMap(f=>f.facts.filter(x=>x.category===k&&x.basis==='local-source-validation'))??[];
  const count=red?.groups?.filter(x=>x.category===k&&x.basis==='local-source-validation').reduce((x,y)=>x+y.count,0)??0;
  const pass=[0,2].includes(a.status)&&[0,2].includes(b.status)&&!a.stderr&&!b.stderr&&facts.length===2&&count===2&&!b.stdout.includes('INERT_PRIVATE_POLICY_CANARY')&&!b.stdout.includes('source.js')&&!b.stdout.includes('configStart')&&red.authenticatedAuthority==='not-established'&&red.runtime==='not-established';
  rows.push({id,state:pass?'pass':'fail',expected:2,observed:{full:facts.length,restricted:count,exits:[a.status,b.status]}});
 }finally{rmSync(d,{recursive:true,force:true});}
}
if(!rows.length||sel.size&&sel.size!==rows.length)throw Error('unknown tests');
console.log(JSON.stringify({suite:'phase8-policy-diagnostics',tests:rows,pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}));
process.exitCode=rows.some(x=>x.state!=='pass')?1:0;
