// Run the ordinary source-inventory entry point repeatedly in one process;
// fixtures are inert text, no target code is imported or run.
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
const [tree,fixture,output,python,repeatArg]=process.argv.slice(2);
const repeats=Number(repeatArg);
if(![1,3].includes(repeats))throw Error('repeat-cap');
const {main}=await import(pathToFileURL(join(tree,'scripts/recovery-inventory.mjs')));
const rows=[];
for(let i=0;i<repeats;i++){
 const path=join(output,'output-'+i+'.json');const start=performance.now();
 const code=await main(['--root',fixture,'--file','a.py','--file','b.js','--file','c.ts','--file','d.js','--python',python,'--precision','--redact','--output',path]);
 const raw=readFileSync(path);rows.push({exit:code,reportSha256:createHash('sha256').update(raw).digest('hex'),ms:performance.now()-start});
}
console.log(JSON.stringify({rows,hostMaxRssKiB:process.resourceUsage().maxRSS}));
