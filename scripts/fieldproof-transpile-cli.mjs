/** Offline test-only CLI transpilation using the supplied real compiler.
 * Transpile only scanner-owned static dependency closure. Never compile/import
 * target projects, install packages, execute build plugins or claim installed tsx.
 */
import fs from 'node:fs';import path from 'node:path';import os from 'node:os';import {fileURLToPath} from 'node:url';import {createRequire} from 'node:module';import {spawnSync} from 'node:child_process';
const ROOT=fileURLToPath(new URL('../',import.meta.url));const req=createRequire(import.meta.url);const ts=req('typescript');const ENTRY='scripts/cli.ts';const LIMITS={modules:128,bytes:4*1024*1024};
const SAFE_EXT=new Set(['.ts','.json','.js','.mjs']);const EXTERNAL=new Set(['ajv','typescript','node:child_process','node:crypto','node:fs','node:fs/promises','node:net','node:os','node:path','node:util']);
const PACKAGES=['ajv','typescript','fast-deep-equal','fast-json-stable-stringify','json-schema-traverse','punycode','uri-js'];
const allowed=n=>n===ENTRY||n==='package.json'||n.startsWith('src/lib/')||n.startsWith('schemas/');
function safeFile(n){if(!allowed(n)||n.split('/').some(p=>!p||p==='.'||p==='..'||/holdout|frozen|evaluation/i.test(p)))throw Error('unapproved scanner dependency');const f=path.join(ROOT,n);if(!fs.lstatSync(f).isFile()||fs.realpathSync(f)!==f)throw Error('nonregular scanner source');return f;}
function resolveImport(from,s){if(!s.startsWith('.')){if(!EXTERNAL.has(s))throw Error('unapproved package dependency');return null;}if(s.includes('\\')||s.includes('\0'))throw Error('invalid scanner module');const base=path.resolve(ROOT,path.dirname(from),s);const found=[base,base+'.ts',base+'.js',base+'.json',path.join(base,'index.ts')].find(x=>fs.existsSync(x)&&fs.lstatSync(x).isFile());if(!found)throw Error('missing trusted relative module');const n=path.relative(ROOT,found).replaceAll(path.sep,'/');safeFile(n);if(!SAFE_EXT.has(path.extname(n)))throw Error('unsupported source type');return n;}
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'qs-fieldproof-transpile-'));let exit=2;
try{
 const seen=new Map(),queue=[ENTRY];let size=0;
 while(queue.length){const n=queue.shift();if(seen.has(n))continue;const f=safeFile(n),src=fs.readFileSync(f,'utf8');size+=Buffer.byteLength(src);if(seen.size>=LIMITS.modules||size>LIMITS.bytes)throw Error('scanner transpilation budget');seen.set(n,src);if(n.endsWith('.json'))continue;for(const v of ts.preProcessFile(src,true,true).importedFiles){const dependency=resolveImport(n,v.fileName);if(dependency)queue.push(dependency);}}
 for(const [n,src] of seen){const rel=n.endsWith('.ts')?n.slice(0,-3)+'.js':n;const out=path.join(tmp,rel);fs.mkdirSync(path.dirname(out),{recursive:true});if(n.endsWith('.ts')){const converted=ts.transpileModule(src,{fileName:n,compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true,removeComments:false},reportDiagnostics:true});if(converted.diagnostics?.some(d=>d.category===ts.DiagnosticCategory.Error))throw Error('scanner transpile diagnostics');fs.writeFileSync(out,converted.outputText);}else fs.writeFileSync(out,src);}
 // Scanner-owned worker programs, never target Python modules.
 for(const n of ['src/lib/python-flow.py','src/lib/python-tls-flow.py']){const f=safeFile(n);fs.copyFileSync(f,path.join(tmp,n));}
 // If a package metadata file was not statically imported, preserve reviewed metadata.
 if(!fs.existsSync(path.join(tmp,'package.json')))fs.copyFileSync(safeFile('package.json'),path.join(tmp,'package.json'));
 // Copy only the supplied closed dependency kit, not the user's project tree.
 for(const name of PACKAGES){const from=path.join(ROOT,'node_modules',name),to=path.join(tmp,'node_modules',name);if(fs.realpathSync(from)!==from)throw Error('dependency symlink');const walk=(a,b)=>{const st=fs.lstatSync(a);if(st.isSymbolicLink())throw Error('dependency symlink');if(st.isDirectory()){fs.mkdirSync(b,{recursive:true});for(const n of fs.readdirSync(a))walk(path.join(a,n),path.join(b,n));}else if(st.isFile())fs.copyFileSync(a,b);else throw Error('nonregular dependency');};walk(from,to);}
 const p=spawnSync(process.execPath,[path.join(tmp,'scripts','cli.js'),...process.argv.slice(2)],{cwd:process.cwd(),encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024,windowsHide:true});if(p.stdout)process.stdout.write(p.stdout);if(p.stderr)process.stderr.write(p.stderr);exit=Number.isInteger(p.status)?p.status:2;
}catch(e){process.stderr.write('Trusted scanner transpilation rejected: '+(e instanceof Error?e.message:'unknown')+'\n');}finally{fs.rmSync(tmp,{recursive:true,force:true});}process.exitCode=exit;
