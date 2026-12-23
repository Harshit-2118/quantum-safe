import {fileURLToPath} from 'node:url';globalThis.__dirname=fileURLToPath(new URL('../src/lib/',import.meta.url));
const {annotatePythonProject}=await import('../src/lib/python-source-context.ts');
const python=process.argv[2];
const cases=[['source-size-cap',[{path:'large.py',source:'#'+'a'.repeat(1048576)+'\n',findings:[]},{path:'small.py',source:'pass\n',findings:[]}]],['source-size-exact',[{path:'large.py',source:'#'+'a'.repeat(1048574)+'\n',findings:[]},{path:'small.py',source:'pass\n',findings:[]}]]];
const rows=[];for(const [id,files] of cases){const a=await annotatePythonProject(files,python,false,false,'legacy-sequential'),b=await annotatePythonProject(files,python,false,false,'auto');rows.push({id,legacy:a.files.map(v=>v.status),batch:b.files.map(v=>v.status),legacyProject:a.summary.status,batchProject:b.summary.status,pass:JSON.stringify(a)===JSON.stringify(b)});}console.log(JSON.stringify({version:1,lane:'native Python via Node type stripping; no target execution',rows}));
