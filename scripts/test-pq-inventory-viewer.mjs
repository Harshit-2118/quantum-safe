import assert from "node:assert/strict";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
const root=mkdtempSync(join(tmpdir(),"qs-pq-viewer-"));
try{
 const builder=fileURLToPath(new URL("./build-pq-inventory-viewer.mjs",import.meta.url));
 const paths=["a.html","b.html"].map(n=>join(root,n));
 const build=(path)=>spawnSync(process.execPath,["--disable-warning=ExperimentalWarning",builder,path],{cwd:root,encoding:"utf8"});
 for(const p of paths)assert.equal(build(p).status,0);
 const a=readFileSync(paths[0]),b=readFileSync(paths[1]);assert(a.equals(b));
 assert.notEqual(build(paths[0]).status,0);
 const html=a.toString("utf8"),hash=s=>createHash("sha256").update(s).digest("base64");
 const script=html.match(/<script>([\s\S]*?)<\/script>/)?.[1],style=html.match(/<style>([\s\S]*?)<\/style>/)?.[1];
 assert(script&&style);
 assert(html.includes("script-src 'sha256-"+hash(script)+"'"));
 assert(html.includes("style-src 'sha256-"+hash(style)+"'"));
 for(const d of ["default-src 'none'","connect-src 'none'","object-src 'none'","base-uri 'none'","form-action 'none'","worker-src 'none'"])assert(html.includes(d));
 assert(!/<script[^>]*src=|<link\b|<iframe\b|<img\b/i.test(html));
 assert(!/innerHTML\s*=|localStorage|sessionStorage|fetch\(/.test(script));
 assert(html.includes('role="status"'));assert(html.includes('for="file"'));assert(html.includes('id="coverage"'));
 assert(script.includes("restrictPqAnyInventory(parsePqAnyInventory(bytes))"));assert(script.includes("ticket!==epoch"));
 console.log(JSON.stringify({passed:5,controls:["deterministic-build","exclusive-output","csp-hashes","offline-static-boundary","restricted-import-static"],browser:"not-run",bytes:a.length}));
}finally{rmSync(root,{recursive:true,force:true});}
