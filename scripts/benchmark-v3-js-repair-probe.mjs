import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';import {join} from 'node:path';import {pathToFileURL} from 'node:url';
const [root,fixture]=process.argv.slice(2);
const files=JSON.parse(readFileSync(join(fixture,'expansion.json'),'utf8')).filter(f=>['R11','R12'].includes(f.id));
if(files.length!==2)throw Error('repair cohort mismatch');
const g=s=>import(pathToFileURL(join(root,'src/lib',s)).href);
const {scanText}=await g('scanner.ts');const {annotateSource}=await g('source-context.ts');
for(const f of files){
 const b=readFileSync(join(fixture,f.path));if(createHash('sha256').update(b).digest('hex')!==f.sha256)throw Error('stale fixture');
 const source=b.toString('utf8'),name=f.path.split('/').slice(2).join('/');
 const result=annotateSource(source,name,scanText(source,name));
 console.log(JSON.stringify({id:f.id,status:result.status,rows:result.findings.flatMap((a,i)=>a.dataFlow?[{family:a.rule.name,operation:a.dataFlow.operation,callee:a.dataFlow.resolvedCallee,algorithmStatus:a.dataFlow.algorithmStatus,assessment:a.assessment,anchor:result.boundSourceSites?.find(s=>s.ordinal===i+1)??null}]:[])}));
}
