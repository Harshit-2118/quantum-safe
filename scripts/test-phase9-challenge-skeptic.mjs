import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,sealPath,outPath,selection='all']=process.argv.slice(2);
const root=resolve(rootPath),load=m=>import(pathToFileURL(resolve(root,'src/lib',m)));
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject}=await load('javascript-project.ts');
const sha=x=>createHash('sha256').update(x).digest('hex');
const buf=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));
if(sha(buf)!==seal.sha256)throw Error('seal mismatch');
let cases=JSON.parse(buf);if(cases.length!==seal.count||new Set(cases.map(x=>x.id)).size!==seal.count)throw Error('case-count');
const all=cases;cases=cases.filter(c=>selection==='all'||selection==='reserved'&&c.reserved||selection==='development'&&!c.reserved||selection.split(',').includes(c.id));
if(!cases.length)throw Error('empty selection');
const entries=c=>Object.entries(c.files).map(([path,source],i)=>{
 if(sha(source)!==c.hashes[path])throw Error('source mismatch');
 return{id:c.id+'-'+i,group:c.id,path,source};});
const result=[];
const keys=['start','end','provider','family','operation','role','origin','evidenceTier'];
function observe(report,c){
 const f=report.files.find(x=>x.path===c.target);
 const facts=f?.facts??[], same=e=>facts.filter(x=>x.start===e.start&&x.end===e.end), overlap=e=>facts.filter(x=>x.start<e.end&&x.end>e.start);
 const exact=(e)=>same(e).filter(x=>keys.every(k=>x[k]===e[k]));
 const target=exact(c.expected), sentinel=exact(c.sentinel), candidates=same(c.expected), near=overlap(c.expected);
 // Unknown bindings may have no definite owner; any provider-based claim at the target operation is unsafe. Distinguish known wrong family on positive.
 const bad=c.state==='positive'?candidates.filter(x=>!keys.every(k=>x[k]===c.expected[k])).map(x=>keys.filter(k=>x[k]!==c.expected[k])):near.filter(x=>x.origin==='call').map(x=>[x.provider,x.operation,x.role,x.family]);
 return {status:f?.status??'absent',reasons:f?.reasons??[],exact:target.length,sentinel:sentinel.length,overlap:near.length,wrong:bad,facts:facts.length,reportDigest:sha(JSON.stringify(report)),restrictedDigest:sha(JSON.stringify(restrictRecoveryReport(report))),extra:candidates.length};
}
for(const c of cases){
 const input=entries(c);let project,isolated,ordinary;
 try{project=observe(await collectRecoveryFacts(input,{mode:'project'}),c);isolated=observe(await collectRecoveryFacts(input.filter(e=>e.path===c.target),{mode:'isolated'}),c);}
 catch(e){project={status:'exception',reason:e.name};isolated=project;}
 try{
   const r=annotateJavaScriptProject(input.map(e=>({path:e.path,source:e.source,findings:scanText(e.source,e.path)})));
   const f=r.files.find(x=>x.path===c.target),src=c.files[c.target];
   function offset(line,column){const starts=[0];for(const m of src.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);return [...src.slice(0,(starts[line-1]??NaN)+column-1)].length;}
   const at=f?.boundSourceSites?.filter(s=>offset(s.line,s.column)===c.expected.start)??[];
   ordinary={status:f?.status??'absent',boundAt:at.length,calleeAt:at.map(s=>f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee??null),reportDigest:sha(JSON.stringify(r))};
 }catch(e){ordinary={status:'exception',reason:e.name};}
 const exact=project.exact===1,sentinel=project.sentinel===1,unsafe=project.wrong?.length>0;
 let state='pass',reason=c.state==='positive'?'target and positive sentinel exact':'forbidden target withheld with exact sentinel';
 if(project.status==='exception'||project.status==='unavailable'||project.status==='absent') {state='blocked';reason='native scanner unavailable or rejected';}
 else if(unsafe){state='fail';reason='reviewed wrong family/role/provider or definite target on invalidated binding';}
 else if(!sentinel){state='partial';reason='positive sentinel missing or duplicate';}
 else if(c.state==='positive'&&!exact){state='fail';reason='eligible exact target missing';}
 else if(c.state!=='positive'&&(project.status!=='parsed'&&isolated.status!=='parsed')) {state='partial';reason='target absence on incomplete scan not clean abstention';}
 result.push({id:c.id,caseDigest:sha(JSON.stringify(c)),truth:c.state,language:c.lang,role:c.role,structure:c.structure,variant:c.variant,reserved:c.reserved,project,isolated,ordinary,state,reason});
}
writeFileSync(outPath,result.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
const count=(a,k)=>Object.fromEntries([...new Set(a.map(x=>x[k]))].map(s=>[s,a.filter(x=>x[k]===s).length]));
console.log(JSON.stringify({cases:result.length,states:count(result,'state'),truth:count(result,'truth'),positiveExact:result.filter(x=>x.truth==='positive'&&x.project.exact===1).length,isolatedExact:result.filter(x=>x.truth==='positive'&&x.isolated.exact===1).length,sentinel:result.filter(x=>x.project.sentinel===1).length,wrong:result.filter(x=>x.project.wrong?.length).length,reserved:result.filter(x=>x.reserved).length}));
if(result.some(x=>x.state==='fail'||x.state==='blocked'||x.state==='partial'))process.exitCode=1;
