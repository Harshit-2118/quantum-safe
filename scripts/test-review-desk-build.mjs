// Static artifact integrity and reproducibility only; not browser interaction.
import assert from "node:assert/strict";
import {mkdtempSync,readFileSync,rmSync,mkdirSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,dirname} from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
const root=mkdtempSync(join(tmpdir(),"ReviewDesk test é "));
try {
 const script=fileURLToPath(new URL("./build-review-desk.mjs",import.meta.url));
 const a=join(root,"first review.html"),b=join(root,"second review.html");
 function build(path){return spawnSync(process.execPath,[script,path],{cwd:root,encoding:"utf8"});}
 let receipt;
 for(const name of [a,b]){const result=build(name);assert.equal(result.status,0,result.stderr);receipt=JSON.parse(result.stdout);}
 const html=readFileSync(a,"utf8");
 assert.equal(html,readFileSync(b,"utf8"));
 assert.notEqual(build(a).status,0);
 const source=fileURLToPath(new URL("../",import.meta.url));
 const copy=join(root,"CRLF source");
 const files=["scripts/build-review-desk.mjs","src/review-desk/index.html","src/review-desk/style.css",...receipt.modules.map(x=>"src/"+x)];
 const meta=JSON.parse(readFileSync(join(source,"tests/review-desk/examples/index.json"),"utf8"));
 files.push("tests/review-desk/examples/index.json",...meta.map(x=>"tests/review-desk/examples/"+x.id+".json"));
 for(const f of files){
  const dest=join(copy,f);mkdirSync(dirname(dest),{recursive:true});
  writeFileSync(dest,readFileSync(join(source,f),"utf8").replace(/\r?\n/g,"\r\n"));
 }
 const c=join(root,"CRLF result.html");
 const crlf=spawnSync(process.execPath,[join(copy,"scripts/build-review-desk.mjs"),c],{cwd:root,encoding:"utf8"});
 assert.equal(crlf.status,0,crlf.stderr);
 assert.equal(html,readFileSync(c,"utf8"));
 const inside=spawnSync(process.execPath,[join(copy,"scripts/build-review-desk.mjs"),join(copy,"must-not-create.html")],{cwd:root,encoding:"utf8"});
 assert.notEqual(inside.status,0);

 const scriptText=html.match(/<script>([\s\S]+?)<\/script>/)?.[1];
 const css=html.match(/<style>([\s\S]+?)<\/style>/)?.[1];
 assert.ok(scriptText&&css);
 const hash=x=>createHash("sha256").update(x).digest("base64");
 assert.ok(html.includes("script-src 'sha256-"+hash(scriptText)+"'"));
 assert.ok(html.includes("style-src 'sha256-"+hash(css)+"'"));
 assert.ok(html.includes("connect-src 'none'"));
 assert.ok(html.includes("default-src 'none'"));
 const data=JSON.parse(html.match(/<script type="application\/json" id="review-desk-examples">([\s\S]+?)<\/script>/)[1]);
 assert.equal(data.length,7);
 assert.equal(data.filter(x=>x.origin==="provided-measured").length,1);
 assert.ok(!html.includes("<!-- REVIEW_DESK_"));
 assert.ok(!/<(?:script|link|img)\b[^>]*(?:src|href)=["'](?:https?:|\/\/)/i.test(html));
 console.log(JSON.stringify({runtime:process.version,status:"pass",checks:["deterministic bytes","CRLF conversion identical","Unicode/spaced external paths","no overwrite","no output inside checkout","CSP hashes","no remote assets","seven bundled examples"],bytes:Buffer.byteLength(html),sha256:createHash("sha256").update(html).digest("hex"),browser:"not tested"}));
}finally{rmSync(root,{recursive:true,force:true});}
