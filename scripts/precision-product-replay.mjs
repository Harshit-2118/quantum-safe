// Replay actual product facts on the supplied allowlist only; no labels,
// historical prediction files or fixture execution. Output sanitized IDs,
// coordinates and closed native metadata, never source or local paths.
import {readFileSync,lstatSync,realpathSync,writeFileSync,existsSync} from 'node:fs';
import {join,resolve,sep,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {parseArgs} from 'node:util';
const sha=(b,a='sha256')=>createHash(a).update(b).digest('hex');
const decode=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const {values:v}=parseArgs({options:Object.fromEntries(['tree','input','python','mode','output'].map(k=>[k,{type:'string'}]))});
for(const k of ['tree','input','python','mode','output'])if(!v[k])throw Error('missing-option');
if(!['isolated','project'].includes(v.mode)||!isAbsolute(v.python))throw Error('invalid-mode');
const root=realpathSync(resolve(v.input)),tree=realpathSync(resolve(v.tree));
if(root===tree||root.startsWith(tree+sep))throw Error('fixture-inside-checkout');
const manifest=JSON.parse(readFileSync(join(root,'expansion.json'),'utf8')),split=JSON.parse(readFileSync(join(root,'split.json'),'utf8'));
if(manifest.length!==split.length||manifest.length>128)throw Error('invalid-manifest');
const by=new Map(split.map(x=>[x.id,x])),seen=new Set(),paths=new Set(),entries=[];
for(const f of manifest){
 const s=by.get(f.id);if(seen.has(f.id)||paths.has(f.path.toLowerCase())||!s||s.sha256!==f.sha256||s.repo!==f.repo)throw Error('manifest-identity');
 seen.add(f.id);paths.add(f.path.toLowerCase());
 const path=f.path.split('/');if(path[0]!=='expansion'||path.length<3||path.some(p=>!p||p==='.'||p==='..'||! /^[A-Za-z0-9_.@+-]+$/.test(p)))throw Error('unsafe-path');
 let file=root;for(const p of path){file=join(file,p);if(lstatSync(file).isSymbolicLink())throw Error('link');}
 if(!lstatSync(file).isFile()||realpathSync(file)!==file||!file.startsWith(root+sep))throw Error('not-regular');
 const b=readFileSync(file);if(sha(b)!==f.sha256||sha(Buffer.concat([Buffer.from('blob '+b.length+'\0'),b]),'sha1')!==f.blob)throw Error('byte-identity');
 const source=decode.decode(b);if(!Buffer.from(source).equals(b))throw Error('invalid-utf8');
 entries.push({id:f.id,path:path.slice(2).join('/'),group:path[1],source});
}
const uri=p=>pathToFileURL(join(tree,p)).href;
const {collectRecoveryFacts}=await import(uri('src/lib/recovery-inventory.mjs'));
const view=existsSync(join(tree,'src/lib/recovery-precision.mjs'));
const options={python:v.python,mode:v.mode};
const report=view?await (await import(uri('src/lib/recovery-precision.mjs'))).collectPrecisionFacts(entries,options):await collectRecoveryFacts(entries,options);
const rows=report.files.map(f=>({file:f.id,mode:v.mode,sha256:f.sha256,language:f.language,status:f.status,reasons:f.reasons,facts:f.facts}));
writeFileSync(v.output,rows.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
console.log(JSON.stringify({files:rows.length,facts:rows.reduce((n,x)=>n+x.facts.length,0),precisionView:view}));
