// Reproduce project-closure causes for the ten independently observed incomplete
// JS/TS groups in original Phase 9 staging. Read only explicit manifest IDs,
// verify supplied bytes, and never load a target module. No source excerpts or
// actual names/geometry are printed with this receipt.
import {resolve,join,basename,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {readFileSync,realpathSync} from 'node:fs';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]),ref=resolve(process.argv[3]),selection=new Set(process.argv.slice(4));
const sha=b=>createHash('sha256').update(b).digest('hex');
const read=(path,digest)=>{
 if(!path.startsWith('expansion/')||path.includes('\\')||path.split('/').some(x=>!x||x==='.'||x==='..'))throw Error('unsafe-path');
 const target=join(ref,path);if(realpathSync(target)!==target||!target.startsWith(ref+sep))throw Error('unsafe-target');
 const bytes=readFileSync(target);if(sha(bytes)!==digest)throw Error('source-identity');return bytes;
};
const manifest=readFileSync(join(ref,'expansion.json'));if(sha(manifest)!=='871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f')throw Error('manifest-identity');
const records=JSON.parse(manifest);
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const {annotateScalableJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const isolated=['R07','R08','R10','R11','R12','R14','R17','R18','R19'];
const project=['R15','R16','R17','R18','R19'];
const groups=[...isolated.map(x=>({id:x,files:[x],mode:'isolated'})),{id:'R15-R19',files:project,mode:'project'}];
const noProof=['missing-or-excluded-module','outside-root-module','unsupported-commonjs-module','unsupported-specifier','declaration-only'];
const rows=[];
for(const g of groups){
 if(selection.size&&!selection.has(g.id))continue;
 const files=g.files.map(id=>{let r=records.find(x=>x.id===id);if(!r)throw Error('manifest-missing');const source=new TextDecoder().decode(read(r.path,r.sha256));const path=g.mode==='isolated'?basename(r.path):r.path.split('/').slice(2).join('/');return{path,source,findings:scanText(source,path)};});
 const counts=xs=>Object.fromEntries([...new Set(xs)].sort().map(x=>[x,xs.filter(y=>y===x).length]));
 for(const [lane,annotate] of [['ordinary',annotateJavaScriptProject],['scale',annotateScalableJavaScriptProject]]){
   const r=annotate(files),issues=counts(r.issues.map(i=>i.reason)),incomplete=!!r.scope?.incomplete||r.files.some(f=>f.flowSummary?.project?.incomplete);
   const unresolved=Object.entries(issues).filter(([k])=>noProof.includes(k)).reduce((n,[,v])=>n+v,0);
   const observation={issues,unresolved,incomplete,limit:r.files.some(f=>f.flowSummary?.limitReached),parsed:r.files.filter(f=>f.status==='parsed').length,files:r.files.length,rawBound:r.files.reduce((n,f)=>n+(f.boundSourceSites||[]).length,0)};
   const blockedByDeclaration=g.id==='R14'&&issues['duplicate-export']===1&&observation.rawBound===0;
   const passed=incomplete&&(unresolved>0||blockedByDeclaration)&&!observation.limit&&observation.files===g.files.length;
   rows.push({id:g.id+'-'+lane,state:passed?'pass':'fail',mode:g.mode,files:g.files,sourceDigest:sha(files.map(f=>sha(f.source)).join(' ')),observed:observation,reason:blockedByDeclaration?'declaration-only-overload-with-no-runtime-implementation':undefined});
 }
}
if(selection.size&&rows.length!==selection.size*2)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase9-project-realdeps',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
