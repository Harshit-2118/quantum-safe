// Offline, fixed-source PQ viewer. No embedded data, external assets or existing viewer changes.
import {readFileSync,writeFileSync,existsSync,realpathSync} from "node:fs";
import {join,resolve,relative,dirname,basename,sep,isAbsolute} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
import {stripTypeScriptTypes} from "node:module";
import {Script} from "node:vm";
const root=realpathSync(fileURLToPath(new URL("../",import.meta.url)));
const src=join(root,"src");
const ui=join(src,"pq-inventory-viewer");
const out=process.argv[2];
if(!out||process.argv.length!==3)throw new Error("Usage: node scripts/build-pq-inventory-viewer.mjs <new HTML path>");
const target=resolve(out);
const destination=resolve(realpathSync(dirname(target)),basename(target));
const targetRelative=relative(root,destination);
if(targetRelative==="" || (!targetRelative.startsWith(".."+sep) && targetRelative!==".." && !isAbsolute(targetRelative)))throw new Error("Choose output outside the source repository.");
if(existsSync(target))throw new Error("Choose a new output path (existing files are not overwritten).");
const sourceName=file=>relative(src,file).split(sep).join("/");
const allowed=new Set(["pq-inventory-viewer/main.ts","lib/pq-inventory-report.ts","lib/pq-inventory-types.ts","lib/pq-project-config.ts","lib/pq-project-report.ts"]);
const records=new Map();
function load(file){
 const name=sourceName(file);
 if(!allowed.has(name)||realpathSync(file)!==resolve(file))throw new Error("Unexpected viewer module: "+name);
 if(records.has(name)){
  if(records.get(name)===null)throw new Error("Cyclic viewer module: "+name);
  return name;
 }
 records.set(name,null);
 // Only a deliberately restricted static ESM subset is admitted. Strip TS types
 // with Node's built-in parser then compile imports and declarations into closures.
 // Unsupported syntax fails closed; this is not a general JS bundler.
 let js=stripTypeScriptTypes(readFileSync(file,"utf8").replace(/\r\n?/g,"\n"),{mode:"strip"});
 const moved=[];
 js=js.replace(/^import\s+\{([^}]+)\}\s+from\s+["'](\.[^"']+)["']\s*;[ \t]*$/gm,(_all,list,spec)=>{
  const dep=load(resolve(dirname(file),spec.endsWith(".ts")?spec:spec+".ts"));
  const names=list.split(",").map(s=>s.trim()).filter(Boolean).map(s=>{
   if(!/^[A-Za-z_$][\w$]*(?:\s+as\s+[A-Za-z_$][\w$]*)?$/.test(s))throw new Error("Unsupported static import in "+name);
   return s.replace(/\s+as\s+/,":");
  });
  return "const {"+names.join(",")+"}=__load("+JSON.stringify(dep)+");";
 });
 js=js.replace(/^export\s+(const|let|function|class)\s+([A-Za-z_$][\w$]*)/gm,(_all,kind,key)=>{moved.push([key,key]);return kind+" "+key;});
 js=js.replace(/^export\s+\{([^}]+)\}\s*;[ \t]*$/gm,(_all,list)=>{
  for(const item of list.split(",").map(s=>s.trim()).filter(Boolean)){
   if(!/^[A-Za-z_$][\w$]*(?:\s+as\s+[A-Za-z_$][\w$]*)?$/.test(item))throw new Error("Unsupported export in "+name);
   const [local,exported]=item.split(/\s+as\s+/); moved.push([exported||local,local]);
  }return "";
 });
 const code='"use strict";\n'+js+"\nreturn Object.freeze({"+moved.map(([key,value])=>JSON.stringify(key)+":"+value).join(",")+"});";
 new Script("(function(__load){"+code+"\n})",{filename:name});
 records.set(name,code);
 return name;
}
const entry=load(join(ui,"main.ts"));
const js='(()=>{"use strict";const modules=Object.freeze({\n'+[...records.entries()].map(([n,c])=>JSON.stringify(n)+":function(__load){\n"+c+"\n}").join(",\n")+'});\nconst loaded=new Map();function load(n){if(!Object.hasOwn(modules,n))throw new Error("Module not found");if(!loaded.has(n))loaded.set(n,modules[n](load));return loaded.get(n)}load('+JSON.stringify(entry)+');})();';
new Script(js);

const css=`*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#fafafa;color:#202124;max-width:64rem;margin:auto;padding:1rem;line-height:1.5}h1{font-size:1.65rem}h3{margin-top:0}button,input,select{font:inherit;max-width:100%;min-height:44px;color:inherit}button,select{padding:.4rem;background:white;border:1px solid #555;border-radius:.3rem}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #134d9b;outline-offset:2px}label{display:block;margin:.25rem 0}fieldset{display:flex;gap:.75rem;flex-wrap:wrap;min-width:0;margin:1rem 0;border:1px solid #777}fieldset>div{flex:1 1 12rem;min-width:0}select{width:100%}article{background:white;border:1px solid #777;border-radius:.35rem;padding:1rem;margin:.75rem 0;overflow-wrap:anywhere}article p{margin:.3rem 0}#coverage{background:white;border:1px solid #555;padding:1rem 1rem 1rem 2rem;overflow-wrap:anywhere}[hidden]{display:none!important}`;
const hash=s=>createHash("sha256").update(s).digest("base64");
const csp="default-src 'none'; script-src 'sha256-"+hash(js)+"'; style-src 'sha256-"+hash(css)+"'; connect-src 'none'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; worker-src 'none'";
if(/<\/script/i.test(js)||/<\/style/i.test(css))throw new Error("Unsafe source boundary");
const options=items=>items.map(x=>'<option value="'+x+'">'+(x||"All")+'</option>').join("");
const html='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="'+csp+'"><title>PQ source inventory</title><style>'+css+'</style></head><body><main><h1>PQ source inventory</h1><p>Static evidence only. Imported local coordinates and scope identities are discarded. This viewer does not grant approval or verify deployment.</p><label for="file">Open a PQ inventory JSON file</label><input type="file" id="file" accept=".json,application/json"><button type="button" id="clear">Clear inventory</button><button type="button" id="download" disabled>Download restricted JSON</button><h2>Coverage</h2><ul id="coverage"></ul><fieldset><legend>Filter observed categories</legend><div><label for="family">Family</label><select id="family">'+options(["","ML-KEM","ML-DSA","SLH-DSA","hybrid","legacy","generic","unknown"])+'</select></div><div><label for="state">Evidence level</label><select id="state">'+options(["","text","import","configured","resolved","operation-unknown","ambiguous","unsupported"])+'</select></div><div><label for="provider">Provider</label><select id="provider">'+options(["","node-crypto","python-cryptography","experimental","unknown"])+'</select></div></fieldset><p id="status" role="status" aria-live="polite">No inventory loaded.</p><div id="rows"></div><button type="button" id="more" hidden>Show more categories</button></main><script>'+js+'</script></body></html>\n';
writeFileSync(target,html,{flag:"wx",mode:0o600});
