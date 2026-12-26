// Trusted scanner toolchain only. Parse inert source; never evaluate input.
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {readdirSync,readFileSync,lstatSync} from 'node:fs';
import {join,dirname,resolve} from 'node:path';
const req=createRequire(process.argv[2]?join(resolve(process.argv[2]),'package.json'):import.meta.url);
const sha=v=>createHash('sha256').update(v).digest('hex');
const modules=['typescript','ajv','fast-deep-equal','fast-json-stable-stringify','json-schema-traverse','uri-js','punycode'];
const hashes={};
for(const name of modules){
 const p=req.resolve(name+'/package.json'), root=dirname(p), entries=[];
 function walk(d,prefix=''){
  for(const n of readdirSync(d).sort()){
   const f=join(d,n), k=prefix+n, st=lstatSync(f);
   if(st.isSymbolicLink())throw Error('linked dependency');
   if(st.isDirectory())walk(f,k+'/');else if(st.isFile())entries.push([k,sha(readFileSync(f))]);else throw Error('irregular dependency');
  }
 }
 walk(root);
 hashes[name]={version:JSON.parse(readFileSync(p)).version,files:entries.length,sha256:sha(JSON.stringify(entries))};
}
const ts=req('typescript'), Ajv=req('ajv'), v=new Ajv({allErrors:true}).compile({type:'object',required:['value'],properties:{value:{type:'integer'}},additionalProperties:false});
const ast=s=>ts.createSourceFile('inert.ts',s,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
const checks={
 'typescript-accept':ast('const x: number = 2;').parseDiagnostics.length===0,
 'typescript-reject':ast('const x: = ;').parseDiagnostics.length>0,
 'typescript-declaration':ast('declare const x: number;').statements[0].modifiers.some(m=>m.kind===ts.SyntaxKind.DeclareKeyword),
 'ajv-accept':v({value:1})===true,
 'ajv-reject-type':v({value:'1'})===false,
 'ajv-reject-extra':v({value:1,extra:true})===false
};
console.log(JSON.stringify({version:1,node:process.version,platform:process.platform,arch:process.arch,dependencies:hashes,tests:Object.fromEntries(Object.entries(checks).map(([k,v])=>[k,v?'pass':'fail'])),installedStack:false,flags:['no target execution','Node CJS actual kit packages']}));
if(Object.values(checks).some(x=>!x))process.exitCode=1;
