/** Actual trusted viewer build and pure DOM adapter controls; not browser proof. */
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawnSync} from 'node:child_process';import {fileURLToPath} from 'node:url';import {createRequire} from 'node:module';import * as reader from '../../src/lib/advanced-inventory.ts';import {shape,strictViewerJson,restrictedCbom,startAdvancedViewer} from './advanced-viewer-client.mjs';
const root=fileURLToPath(new URL('../../',import.meta.url));const schema=JSON.parse(readFileSync(join(root,'schemas/advanced-inventory-v1.schema.json'))),cbomSchema=JSON.parse(readFileSync(join(root,'schemas/advanced-cbom-v1.schema.json')));const require=createRequire(import.meta.url);const Ajv=require('ajv');const actual=new Ajv().compile(cbomSchema);
const raw=JSON.parse(readFileSync(0,'utf8'));let rows=[];const test=(id,ok)=>rows.push({id,state:ok?'pass':'fail'});
let rejects=false;try{strictViewerJson('{"version":1,"version":2}');}catch{rejects=true;}
test('viewer-duplicate-json',rejects);
const restricted=restrictedCbom(raw.inventory,reader,schema,cbomSchema);
test('viewer-restricted-shape',actual(restricted)&&shape(restricted,cbomSchema)&&restricted.inventory.components.every(x=>!('position'in x)||x.position===null));
const d=mkdtempSync(join(tmpdir(),'qs-xxl-viewer-'));try{
 const target=join(d,'viewer.html'),p=spawnSync(process.execPath,[join(root,'scripts/build-advanced-inventory-viewer.mjs'),target],{cwd:root,encoding:'utf8'});const text=p.status===0?readFileSync(target,'utf8'):'';
 test('41-21',p.status===0&&text.includes('QuantumSafe advanced inventory')&&text.includes("connect-src 'none'")&&!text.includes('<script src='));
 test('41-22',text.includes('for="file"')&&text.includes('type="button"')&&text.includes('focus-visible')&&text.includes('aria-live="polite"'));
 test('41-23',text.includes('@media(max-width:400px)')&&text.includes('overflow-x:auto')&&text.includes('width=device-width'));
 const js=text.match(/<script>([\s\S]*)<\/script>/)?.[1];test('viewer-script-syntax',typeof js==='string'&&typeof new Function(js)==='function'); // parse trusted generated JS only, no target code.
}finally{rmSync(d,{recursive:true,force:true});}
class Element{
 constructor(){this.listeners={};this.children=[];this.value='all';this.hidden=false;this.textContent='';this.files=[];}
 addEventListener(id,fn){this.listeners[id]=fn;}
 replaceChildren(){this.children=[];}
 appendChild(v){this.children.push(v);}
 click(){this.clicked=true;}
}
const els=new Map(['file','status','report','summary','rows','filter','clear','zoom-out','zoom-in','download'].map(k=>[k,new Element()]));let scale='';let downloaded=null;
const doc={getElementById:id=>els.get(id),createElement:()=>new Element(),documentElement:{style:{setProperty:(_,v)=>scale=v}}};const win={URL:{createObjectURL:b=>{downloaded=b;return 'blob:fixture';},revokeObjectURL:()=>{}}};
startAdvancedViewer(doc,win,reader,schema,cbomSchema);const f=els.get('file');f.files=[{size:JSON.stringify(raw).length,text:async()=>JSON.stringify(raw)}];await f.listeners.change();test('viewer-import',!els.get('report').hidden&&els.get('rows').children.length>0);
for(let i=0;i<12;i++)els.get('zoom-in').listeners.click();test('41-24',scale==='2');
els.get('download').listeners.click();const bytes=downloaded?await downloaded.text():'';test('viewer-download',bytes&&actual(JSON.parse(bytes))&&JSON.parse(bytes).inventory.disclosure==='restricted');
els.get('clear').listeners.click();test('viewer-clear',els.get('report').hidden&&els.get('rows').children.length===0);
console.log(JSON.stringify({version:1,mode:'native build, actual Ajv, DOM test double; no browser viewport or keyboard claim',counts:{pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length},rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
