/** Independent source-first static integration controls. Never execute fixture code. */
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateJavaScriptProject:annotate}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {scanRecoveryJavaScript:recover}=await import(pathToFileURL(root+'/src/lib/recovery-javascript.mjs'));
const rows=[];
const sha=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const sentinel="import {createHash as sentinel} from 'node:crypto';sentinel('sha512');";
const callable="import {createHash} from './bridge.js';createHash('sha256');";
const builtin="export * from 'node:crypto';";
function native(id,files,wants,language='ts'){
  const inputs={['sentinel.'+language]:sentinel,...files};
  const r=annotate(Object.entries(inputs).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const observed=r.files.flatMap(f=>f.findings.filter(x=>x.dataFlow?.resolvedCallee==='node:crypto.createHash').map(x=>({path:f.path,algorithm:x.dataFlow.algorithm,conditional:!!x.dataFlow.conditional})));
  const gets=observed.filter(x=>x.path==='main.'+language);
  const control=observed.some(x=>x.path==='sentinel.'+language && !x.conditional);
  rows.push({id,sourceDigest:sha(inputs),expected:wants,observed:gets,control,state:control&&gets.length===wants?'pass':'fail'});
}
native('explicit-destructured-local-shadow',{'bridge.ts':builtin+"export const {createHash}={createHash:(v:string)=>v};",'main.ts':callable},0);
native('explicit-class-shadow',{'bridge.ts':builtin+"export class createHash {constructor(v:string){}};",'main.ts':callable},0);
native('explicit-enum-shadow',{'bridge.ts':builtin+"export enum createHash {X};",'main.ts':callable},0);
native('explicit-renamed-local-shadow',{'bridge.ts':"export * from 'node:crypto';const f=(v:string)=>v;export {f as createHash};",'main.ts':callable},0);
native('builtin-star-with-unknown-star-sibling',{'bridge.ts':builtin+"export * from './absent.js';",'main.ts':callable},0);
native('builtin-star-decodable',{'bridge.ts':builtin,'main.ts':callable},1);
native('explicit-rename-builtin',{'bridge.ts':"export {createHash} from 'node:crypto';",'main.ts':callable},1);
native('namespace-builtin',{'bridge.ts':"export * as provider from 'node:crypto';",'main.ts':"import {provider} from './bridge.js';provider.createHash('sha256');"},1);
native('namespace-unknown-escape',{'bridge.ts':"export * as provider from 'node:crypto';",'main.ts':"import {provider} from './bridge.js';opaque(provider);provider.createHash('sha256');"},0);
native('sibling-namespace-escape',{'bridge.ts':"export * as provider from 'node:crypto';",'main.ts':"import {provider} from './bridge.js';provider.createHash('sha256');",'sibling.ts':"import {provider} from './bridge.js';opaque(provider);"},0);
native('ambiguous-emit-counterpart',{'bridge.ts':builtin,'bridge.js':'export const createHash=(v)=>v;', 'main.ts':callable},0);
native('invalid-emit-sibling',{'bridge.ts':builtin,'bridge.js':'export const ;', 'main.ts':callable},0);
native('js-builtin-star',{'bridge.js':builtin,'main.js':callable},1,'js');
native('js-local-star-decoy',{'bridge.js':builtin+"const g=(v)=>v;export {g as createHash};",'main.js':callable},0,'js');
const W="import {webcrypto as w} from 'node:crypto';const s=w.subtle;";
function optional(id,src,expected){const facts=recover(src,'typescript').facts;const claims=facts.filter(x=>x.role==='mac-signing').map(x=>x.family);const control=facts.some(x=>x.role==='mac-verification'&&x.family==='HMAC');rows.push({id,sourceDigest:sha(src),expected,observed:claims,control,state:control&&JSON.stringify(claims)===JSON.stringify(expected)?'pass':'fail'});}
const check="s.verify('HMAC',unknownKey,sig,data);";
optional('unknown-hmac-dictionary-hash',W+"s.sign({name:'HMAC',hash:'SHA-384'},unknownKey,data);"+check,['HMAC']);
optional('one-branch-unknown-key',W+"const k=flag?await s.generateKey({name:'HMAC',hash:'SHA-256'},false,['sign']):unknownKey;s.sign('HMAC',k,data);"+check,['HMAC']);
optional('reassigned-key',W+"let k=await s.generateKey({name:'HMAC',hash:'SHA-512'},false,['sign']);k=unknownKey;s.sign('HMAC',k,data);"+check,['HMAC']);
optional('descriptor-getter',W+"const desc={name:'HMAC',get hash(){return 'SHA-256'}};const k=await s.generateKey(desc,false,['sign']);s.sign('HMAC',k,data);"+check,['HMAC']);
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;
