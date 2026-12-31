// Inert source-only overload closure oracle. A positive requires the actual
// operation anchor in the implementation AND the exact consumer call.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const importH="import {createHash as h} from 'node:crypto';\n";
const signatures="export function make(a:'sha512'):unknown;\nexport function make(a:'sha256'):unknown;\n";
const body="export function make(a:string){return /*site*/h(a);}\n";
const source=importH+signatures+body,entry="import {make} from './helper.mjs';\n/*caller*/make('sha512');";
const sentinel="import {createHash as h} from 'node:crypto';/*sentinel*/h('sha256');";
function coordinate(s,marker){const i=s.indexOf(marker);if(i<0)return null;const lines=s.slice(0,i+marker.length).split('\n');return{line:lines.length,column:lines.at(-1).length+1};}
const fs=(consumer,provider,p='helper.mts',e='entry.mts')=>({[e]:consumer,[p]:provider,['sentinel.mjs']:sentinel});
const cases=[
 ['named-ts-overload',fs(entry,source),true],
 ['mixed-js-ts-overload',fs(entry,source,'helper.mts','entry.mjs'),true],
 ['named-then-barrel-rename',{'entry.mts':"import {go as make} from './barrel.mjs';\n/*caller*/make('sha512');",'barrel.mts':"export {make as go} from './helper.mjs';",'helper.mts':source,'sentinel.mjs':sentinel},true],
 ['namespace-consumer',fs("import * as n from './helper.mjs';\n/*caller*/n.make('sha512');",source),true],
 ['default-overload',fs("import make from './helper.mjs';\n/*caller*/make('sha512');",source.replaceAll('export function','export default function')),true],
 ['only-one-signature',fs(entry,importH+"export function make(a:'sha512'):unknown;\n"+body),true],
 ['runtime-write',fs(entry,source+"make=foreign;"),false],
 ['runtime-write-in-closure',fs(entry,source+"export function poison(){make=foreign;}"),false],
 ['cyclic-provider',fs(entry,source+"import './entry.mjs';"),false],
 ['type-asserted-provider-write',fs(entry,source+"(make as unknown)=foreign;"),false],
 ['foreign-shadow-provider',fs(entry,source.replace("'node:crypto'","'foreign-owner'")),false],
 ['multiple-bodies',fs(entry,source+"export function make(a:string){return a;}"),false],
 ['signature-after-implementation',fs(entry,importH+body+signatures),false],
 ['noncontiguous-overload',fs(entry,importH+signatures+"export const neighbor=42;\n"+body),false],
 ['ambient-signature',fs(entry,source.replace("export function make(a:'sha512')","export declare function make(a:'sha512')")),false],
 ['foreign-namespace-merge',fs(entry,source+"export namespace make {export const flag=1;}"),false],
 ['declaration-only',fs(entry,importH+signatures),false],
 ['type-only-consumer',fs(entry.replace('import {make}','import type {make}'),source),false],
 ['js-reject-ts-overloads',fs(entry,source,'helper.mjs','entry.mjs'),false],
 ['js-single-body',fs(entry,importH+"export function make(a){return /*site*/h(a);}",'helper.mjs','entry.mjs'),true],
 ['ts-single-body',fs(entry,importH+body),true]
];
const rows=[];
for(const [id,files,positive] of cases){
 if(selection.size&&!selection.has(id))continue;
 try{
 const r=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const consumer=Object.keys(files).find(p=>p.startsWith('entry.')),provider=Object.keys(files).find(p=>p.startsWith('helper.'));
 const f=r.files.find(x=>x.path===provider),g=r.files.find(x=>x.path==='sentinel.mjs'),site=coordinate(files[provider],'/*site*/'),call=coordinate(files[consumer],'/*caller*/');
 const matches=(f.boundSourceSites||[]).filter(a=>site&&a.line===site.line&&a.column===site.column).map(a=>{
   const fact=f.findings[a.ordinal-1],caller=f.boundCallerSites?.find(c=>c.ordinal===a.ordinal);
   return{family:fact.rule.name,callee:fact.dataFlow?.resolvedCallee,callerExact:Boolean(caller?.callers?.some(c=>c.path===consumer&&c.line===call.line&&c.column===call.column)),conditional:!!fact.dataFlow?.conditional};
 });
 const sentinelCount=(g.boundSourceSites||[]).filter(a=>g.findings[a.ordinal-1].dataFlow?.resolvedCallee==='node:crypto.createHash').length;
 const exact=matches.length===1&&matches[0].family==='SHA-512'&&matches[0].callee==='node:crypto.createHash'&&matches[0].callerExact&&!matches[0].conditional;
 const obs={matches,sentinelCount,issues:[...new Set(r.issues.map(i=>i.reason))].sort(),incomplete:Boolean(f.flowSummary?.project?.incomplete),status:f.status,limit:Boolean(f.flowSummary?.limitReached)};
 const pass=(positive?exact&&f.status==='parsed'&&!obs.incomplete:matches.length===0)&&sentinelCount===1&&!obs.limit;
 rows.push({id,state:pass?'pass':'fail',fixtureSha256:sha(files),expected:{positive,callerExact:positive,sentinel:1},observed:obs});
 }catch(e){rows.push({id,state:'fail',fixtureSha256:sha(files),observed:{error:e.name}});}
}
if(selection.size&&rows.length!==selection.size)throw Error('unknown-case');
console.log(JSON.stringify({suite:'phase9-project-overloads',count:rows.length,passed:rows.filter(r=>r.state==='pass').length,tests:rows}));
process.exitCode=rows.some(r=>r.state!=='pass')?1:0;
