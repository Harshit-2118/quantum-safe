import {readFileSync,writeFileSync} from 'node:fs';import {createHash} from 'node:crypto';import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,sealPath,outPath]=process.argv.slice(2);
const root=resolve(rootPath),load=m=>import(pathToFileURL(resolve(root,'src/lib',m))),hash=b=>createHash('sha256').update(b).digest('hex');
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject}=await load('javascript-project.ts');
const bytes=readFileSync(fixturePath),seal=JSON.parse(readFileSync(sealPath));if(hash(bytes)!==seal.sha256)throw Error('seal');
const cases=JSON.parse(bytes), rows=[];
for(const c of cases){
 const input=Object.entries(c.files).map(([path,source])=>{if(hash(source)!==c.hashes[path])throw Error('source');return{path,source,findings:scanText(source,path)}});
 const r=annotateJavaScriptProject(input), f=r.files.find(x=>x.path===c.target),src=c.files[c.target];const starts=[0];for(const m of src.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);
 const offset=(line,column)=>[...src.slice(0,starts[line-1]+column-1)].length;
 const matches=f.boundSourceSites?.filter(s=>offset(s.line,s.column)===c.expected.start)??[];
 const calls=matches.flatMap(x=>f.boundCallerSites?.find(s=>s.ordinal===x.ordinal)?.callers??[]);
 const badTarget=c.state!=='positive'&&matches.some(s=>f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee?.startsWith('webcrypto.'));
 // Unknown external registration is not a proven invocation. A caller coordinate would require separate source review.
 const uncertainLink=c.structure==='framework-registration'&&calls.length>0;
 rows.push({id:c.id,state:c.state,structure:c.structure,bound:matches.length,calls:calls.length,badTarget,uncertainLink});
}
writeFileSync(outPath,rows.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
const bad=rows.filter(x=>x.badTarget||x.uncertainLink);
console.log(JSON.stringify({cases:rows.length,bound:rows.filter(x=>x.bound).length,callerLinks:rows.reduce((n,x)=>n+x.calls,0),bad}));
process.exitCode=bad.length?1:0;
