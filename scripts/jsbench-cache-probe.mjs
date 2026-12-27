// Inert synthetic parser probe; only TypeScript AST construction, no target imports.
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url); const ts=require('typescript');
let chunks=[]; for await (const c of process.stdin) chunks.push(c);
const data=Buffer.concat(chunks); if(data.length>65536)throw Error('probe input budget');
const source=new TextDecoder('utf-8',{fatal:true}).decode(data);const f=ts.createSourceFile('probe.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
let n=0,c=0;function walk(x){n++;if(ts.isCallExpression(x))c++;ts.forEachChild(x,walk)} walk(f);
console.log(JSON.stringify({version:1,nodes:n,calls:c,diagnostics:f.parseDiagnostics.length,typescript:ts.version}));
