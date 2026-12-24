/** Scanner-owned viewer module through an inert DOM/clipboard/download adapter.
 * Does not assert actual browser permission, layout or OS clipboard behavior.
 */
import {readFileSync} from 'node:fs';import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
const root=resolve(process.argv[2]),req=createRequire(pathToFileURL(join(root,'package.json')));
const reader=await import(pathToFileURL(join(root,'src/lib/advanced-inventory.ts')));
const {startAdvancedViewer}=await import(pathToFileURL(join(root,'scripts/xxl/advanced-viewer-client.mjs')));
const schema=JSON.parse(readFileSync(join(root,'schemas/advanced-inventory-v1.schema.json'))),cbomSchema=JSON.parse(readFileSync(join(root,'schemas/advanced-cbom-v1.schema.json')));
const actual=new (req('ajv'))().compile(cbomSchema);const raw=JSON.parse(readFileSync(0,'utf8')),CANARY='<b>QS_INERT_PRIVATE_MARKER</b>';
class Element{
 constructor(){this.listeners={};this.children=[];this.textContent='';this.files=[];this.value='all';this.hidden=false;}
 addEventListener(id,fn){this.listeners[id]=fn;}replaceChildren(){this.children=[];}appendChild(v){this.children.push(v);}
 click(){downloads.push(this.download);}set innerHTML(_){throw Error('untrusted HTML sink');}
}
const names=['file','status','report','summary','rows','filter','clear','zoom-out','zoom-in','download','copy-summary'];let downloads=[],clipboard=[],urls=[],revoked=[];
const els=new Map(names.map(k=>[k,new Element()])),doc={getElementById:id=>els.get(id),createElement:()=>new Element(),documentElement:{style:{setProperty(){}}}},win={URL:{createObjectURL:b=>{urls.push(b);return 'blob:fixture';},revokeObjectURL:u=>revoked.push(u)},navigator:{clipboard:{writeText:async s=>clipboard.push(s)}}};
startAdvancedViewer(doc,win,reader,schema,cbomSchema);
const rows=[];const test=(id,want,got)=>rows.push({id,expected:want,observed:got,state:want===got?'pass':'fail'});const file=els.get('file');
function load(v,name='fixture.json'){const value=JSON.stringify(v);file.files=[{name,size:value.length,text:async()=>value}];return file.listeners.change();}
const ready=()=>!els.get('report').hidden;const table=()=>els.get('rows').children;const allText=()=>[els.get('summary').textContent,els.get('status').textContent,...table().flatMap(r=>r.children.map(t=>t.textContent))].join(' ');
const bad=structuredClone(raw);bad.inventory.components[0].family=CANARY;
await load(raw);test('69-16',true,ready()&&table().length>0&&allText().includes('Human review pending.')&&!allText().includes(CANARY));
await load(bad);test('69-17',true,!ready()&&table().length===0&&els.get('status').textContent.startsWith('Invalid')&&!allText().includes(CANARY));
await load(raw);let resolvePending;file.files=[{name:CANARY,size:20,text:()=>new Promise(r=>{resolvePending=r;})}];const pending=file.listeners.change();test('69-18',true,!ready()&&table().length===0&&els.get('summary').textContent===''&&els.get('status').textContent==='Loading inventory…');els.get('clear').listeners.click();resolvePending(JSON.stringify(raw));await pending;
await load(raw,CANARY+'.json');els.get('download').listeners.click();let output=urls.length?await urls.at(-1).text():'';
test('69-19',true,downloads.at(-1)==='quantumsafe-restricted-cbom.json'&&actual(JSON.parse(output))&&!output.includes(CANARY));
const badName=structuredClone(raw);badName.inventory.downloadName=CANARY;let prev=downloads.length;await load(badName);els.get('download').listeners.click();test('69-20',true,downloads.length===prev&&!ready());
await load(raw);els.get('clear').listeners.click();els.get('download').listeners.click();test('69-21',true,downloads.length===prev&&!ready()&&table().length===0);
await load(raw);const copy=els.get('copy-summary').listeners.click;
if(copy)await copy();test('69-22',true,clipboard.length===1&&clipboard[0].includes('Human review pending')&&!clipboard[0].includes(CANARY)&&!clipboard[0].includes('sourceIdentity')&&!clipboard[0].includes('c000'));
const badSource=structuredClone(raw);badSource.inventory.source=CANARY;await load(badSource);if(copy)await copy();test('69-23',true,typeof copy==='function'&&clipboard.length===1&&!ready());
await load(raw);win.navigator.clipboard.writeText=async()=>{throw Error(CANARY)};if(copy)await copy();test('69-24',true,els.get('status').textContent==='Clipboard unavailable. No summary copied.'&&clipboard.length===1&&!allText().includes(CANARY));
console.log(JSON.stringify({mode:'actual viewer code, DOM/clipboard/download doubles, actual Ajv; native browser unavailable',rows,counts:{pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
