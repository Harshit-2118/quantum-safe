// Selected real-source control lanes, verified from supplied source and labels.
// The independent AST here supplies test coordinates only; production receives
// no labels. All target bytes are inert. Output has case IDs and counts only.
import {createHash} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {isAbsolute,resolve,relative,join,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootArg,referenceArg,outerArg,python,...selection]=process.argv.slice(2);
const [root,reference,outer]=[rootArg,referenceArg,outerArg].map(x=>resolve(x));
if(!isAbsolute(python))throw Error('absolute Python path required');
const wanted=new Set(selection);
const sha=b=>createHash('sha256').update(b).digest('hex');
const read=(base,name,digest)=>{if(name.split('/').some(x=>!x||x==='.'||x==='..')||isAbsolute(name)||name.includes('\\'))throw Error('unsafe path');const p=join(base,name);if(realpathSync(p)!==p||!p.startsWith(base+sep))throw Error('unsafe path');const b=readFileSync(p);if(digest&&sha(b)!==digest)throw Error('stale input');return b;};
const b=JSON.parse(read(outer,'base.json')).files;
const expand=JSON.parse(read(reference,'expansion.json','871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f'));
const labels=read(reference,'history/detail-v3-labels.jsonl','b11493dea9f1670d093e762498b038de33bd8d51f82e795df6b71c27d5fbcc8b').toString('utf8').trimEnd().split('\n').map(JSON.parse);
const {collectRecoveryFacts,restrictRecoveryReport}=await import(pathToFileURL(join(root,'src/lib/recovery-inventory.mjs')).href);
const ts=(await import(pathToFileURL(join(root,'node_modules/typescript/lib/typescript.js')).href)).default;
const loadV3=id=>{const z=expand.find(x=>x.id===id);if(!z||!z.path.startsWith('expansion/'))throw Error('missing source');return {path:z.path.split('/').at(-1),source:read(reference,z.path,z.sha256).toString('utf8')};};
const loadV2=(folder,id)=>{const p=`tests/${folder}/manifest.json`,manifest=JSON.parse(read(root,p,b[p]));const row=manifest.cases.find(x=>x.id===id);if(!row)throw Error('missing case');const path=`tests/${folder}/${row.file}`;return {path:row.file.split('/').at(-1),source:read(root,path,b[path]).toString('utf8'),manifest:row};};
const op=(source,select)=>{
 const sf=ts.createSourceFile('selected.js',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS),out=[];
 if(sf.parseDiagnostics.length)throw Error('source parse failed');
 const cp=n=>Array.from(source.slice(0,n)).length;
 const visit=n=>{if(ts.isCallExpression(n)){
  const callee=n.expression,selector=ts.isPropertyAccessExpression(callee)?callee.name:callee;
  const loc=sf.getLineAndCharacterOfPosition(n.getStart(sf));
  const e=select(n,selector,loc.line+1);
  if(e)out.push({...e,start:cp(n.getStart(sf)),end:cp(n.getEnd()),anchorStart:cp(selector.getStart(sf)),anchorEnd:cp(selector.getEnd())});
 }ts.forEachChild(n,visit);};visit(sf);return out;
};
const native=(x,operation,family,provider)=>({operation,family,provider,evidenceTier:'source-only',start:x.start,end:x.end,anchorStart:x.anchorStart,anchorEnd:x.anchorEnd});
const expect=(x,operation,family,provider)=>({operation,family,provider});
const fromLabels=(id,select,transform=x=>x)=>labels.filter(x=>x.file===id&&select(x)).map(x=>{const y=transform(x);return native(x,y.operation,y.family,y.provider);});
const cohort=[];
const cookie=loadV2('real-sources','cookie-signature');
cohort.push({name:'cookie-signature',...cookie,expect:op(cookie.source,(n,s)=>s.getText()==='createHmac'&&ts.isStringLiteral(n.arguments[0])&&n.arguments[0].text==='sha256'?expect(n,'mac','HMAC-SHA256','node:crypto'):null)});
const oauth=loadV2('real-sources','oauth-sign');
cohort.push({name:'oauth-sign',...oauth,expect:op(oauth.source,(n,s)=>s.getText()==='createHmac'&&ts.isIdentifier(n.arguments[0])?expect(n,'mac','HMAC','node:crypto'):null)});
const sign=loadV3('R11');
cohort.push({name:'jose-signing',...sign,expect:fromLabels('R11',x=>x.inclusion==='eligible'&&x.operation==='mac'),note:'source-only observation; bound-static reference tier not credited'});
const verify=loadV3('R12');
cohort.push({name:'jose-verification',...verify,expect:fromLabels('R12',x=>x.inclusion==='eligible'&&x.operation==='constant-time-compare',x=>({...x,operation:'comparison',family:'constant-time comparison'})),note:'raw family/operation spelling; bound-static reference tier not credited'});
const digest=loadV3('R09');
cohort.push({name:'jose-digest',...digest,expect:fromLabels('R09',x=>x.inclusion==='unknown'&&x.operation==='digest',x=>({...x,family:'Digest API'})),note:'generic digest API, not selected algorithm or strict match'});
const keygen=loadV2('api-sources','jose-keygen');
const selectedLines=new Set(keygen.manifest.operations.filter(x=>x.operation==='key-generation').map(x=>x.line));
const nodeFamilies={rsa:'RSA',ec:'EC',ed25519:'Ed25519',ed448:'Ed448',x25519:'X25519',x448:'X448'};
cohort.push({name:'jose-keygen',...keygen,expect:op(keygen.source,(n,s,line)=>selectedLines.has(line)&&s.getText()==='generate'&&ts.isStringLiteral(n.arguments[0])&&nodeFamilies[n.arguments[0].text]?expect(n,'key-generation',nodeFamilies[n.arguments[0].text],'node:crypto'):null),note:'selected old API source labels only—not new V3 denominator'});
const djangoSign=loadV3('R03');
cohort.push({name:'django-signing',...djangoSign,expect:fromLabels('R03',x=>x.inclusion==='eligible'&&['verification','signing'].includes(x.operation))});
const hashers=loadV3('R01');
cohort.push({name:'django-hashers',...hashers,expect:fromLabels('R01',x=>x.inclusion==='eligible'&&x.family==='scrypt'&&x.provider==='hashlib')});
const expectedCount=[1,1,3,1,3,6,2,1];
const sameGeometry=(a,b)=>a.start===b.start&&a.end===b.end;
const matches=(f,e)=>sameGeometry(f,e)&&f.provider===e.provider&&f.family===e.family&&f.operation===e.operation&&f.evidenceTier==='source-only';
const evidence=(f,c)=>{const covered=['parsed','partial'].includes(f.status);const exact=c.expect.filter(e=>f.facts.filter(x=>matches(x,e)).length===1);return {covered,exact:exact.length,expected:c.expect.length};};
const state=(f,c)=>evidence(f,c).covered&&evidence(f,c).exact===c.expect.length&&c.expect.length>0;
const get=(c,sibling=false,reverse=false)=>{
 const p={id:'selected',path:c.path,source:c.source,group:'scope'};
 const q={id:'sibling',path:c.path.endsWith('.py')?'inert.py':'inert.js',source:c.path.endsWith('.py')?'value = 1\n':'export const value = 1;\n',group:'scope'};
 return collectRecoveryFacts(sibling?(reverse?[q,p]:[p,q]):[p],{mode:sibling?'project':'isolated',python});
};
const chosen=r=>r.files.find(f=>f.id==='selected');
const sibling=r=>r.files.find(f=>f.id==='sibling');
const restrictedSafe=(r,c)=>{const q=restrictRecoveryReport(r);const expected=['version','mode','scope','files','statuses','groups'];return Object.keys(q).length===expected.length&&expected.every(k=>Object.hasOwn(q,k))&&q.scope==='restricted-source-only'&&q.groups.every(g=>Object.keys(g).every(k=>['language','provider','family','operation','role','origin','count'].includes(k)))&&!JSON.stringify(q).includes(c.path);};
const signature=f=>f.facts.map(x=>[x.start,x.end,x.anchorStart,x.anchorEnd,x.provider,x.family,x.operation,x.role,x.origin,x.evidenceTier,x.uncertainty]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b),'en'));
const result=[];
for(let i=0;i<cohort.length;i++){
 const c=cohort[i];let iso,pro,rev;const countCorrect=c.expect.length===expectedCount[i];
 const getIso=async()=>iso??=await get(c),getPro=async()=>pro??=await get(c,true),getRev=async()=>rev??=await get(c,true,true);
 const cases=[
  ['Exact native source-only operations at admitted invocation geometry',async()=>{const f=chosen(await getIso());return state(f,c)&&countCorrect;}],
  ['Project transfer retains all selected native exact sites; unrelated sibling has no facts',async()=>{const r=await getPro();return state(chosen(r),c)&&countCorrect&&sibling(r).facts.length===0;}],
  ['Deliberately wrong-owner reference is rejected at exact geometry and true reference remains',async()=>{const f=chosen(await getIso());return countCorrect&&state(f,c)&&c.expect.every(e=>!f.facts.some(x=>matches(x,{...e,provider:'foreign-test-provider'})));}],
  ['Unavailable runtime/deployment proof remains explicitly source-only and unverified rather than promoted',async()=>{const r=await getIso();const f=chosen(r);return countCorrect&&state(f,c)&&r.scope==='local-source-only'&&f.facts.filter(x=>c.expect.some(e=>matches(x,e))).every(x=>x.evidenceTier==='source-only'&&['provider-runtime-unverified','runtime-unverified'].includes(x.uncertainty));}],
  ['Reversed independent sibling order preserves exact selected native evidence and semantic facts',async()=>{const a=await getPro(),q=await getRev(),x=chosen(a),y=chosen(q);return countCorrect&&state(x,c)&&state(y,c)&&JSON.stringify(signature(x))===JSON.stringify(signature(y))&&sibling(a).facts.length===0&&sibling(q).facts.length===0&&restrictedSafe(a,c)&&restrictedSafe(q,c);}],
 ];
 for(let j=0;j<cases.length;j++){
  const id='32-'+String(i*5+j+1).padStart(2,'0');if(wanted.size&&!wanted.has(id))continue;
  let pass=false,reason=null;try{pass=Boolean(await cases[j][1]());if(!pass)reason='assertion-false';}catch{reason='exception';}
  const observation=iso?evidence(chosen(iso),c):pro?evidence(chosen(pro),c):null;
  result.push({id,expected:cases[j][0],state:pass?'pass':'fail',reason,observation,referenceCount:expectedCount[i],...(c.note?{limitation:c.note}:{})});
 }
}
if(!result.length||wanted.size&&wanted.size!==result.length)throw Error('unknown or empty case selection');
console.log(JSON.stringify({suite:'test-phase7-real-transfer',pass:result.filter(x=>x.state==='pass').length,fail:result.filter(x=>x.state==='fail').length,tests:result}));
if(result.some(x=>x.state!=='pass'))process.exitCode=1;
