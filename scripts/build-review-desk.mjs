// Offline, fixed-source standalone viewer. No dependency installation, no live server.
import {readFileSync,writeFileSync,existsSync,realpathSync} from "node:fs";
import {join,resolve,relative,dirname,basename,sep,isAbsolute} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
import {stripTypeScriptTypes} from "node:module";
import {Script} from "node:vm";
const root=realpathSync(fileURLToPath(new URL("../",import.meta.url)));
const src=join(root,"src");
const ui=join(src,"review-desk");
const out=process.argv[2];
if(!out||process.argv.length!==3)throw new Error("Usage: node scripts/build-review-desk.mjs <new HTML path>");
const target=resolve(out);
const destination=resolve(realpathSync(dirname(target)),basename(target));
const targetRelative=relative(root,destination);
if(targetRelative==="" || (!targetRelative.startsWith(".."+sep) && targetRelative!==".." && !isAbsolute(targetRelative)))throw new Error("Choose output outside the source repository.");
if(existsSync(target))throw new Error("Choose a new output path (existing files are not overwritten).");
const sourceName=file=>relative(src,file).split(sep).join("/");
const allowed=new Set([
 "review-desk/main.ts","review-desk/state.ts","review-desk/session.ts","lib/review-desk.ts","lib/explanation.ts","lib/comparison-contract.ts","lib/comparison-types.ts","lib/policy-diff-contract.ts","lib/policy-diff-types.ts","lib/policy-diff-tls.ts","lib/source-tls-report.ts","lib/provider-policy-contract.ts","lib/nacl-policy-types.ts","lib/aes-evidence.ts","lib/password-parameters.ts",
]);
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
const css=readFileSync(join(ui,"style.css"),"utf8").replace(/\r\n?/g,"\n");
const exampleDir=join(root,"tests","review-desk","examples");
const index=JSON.parse(readFileSync(join(exampleDir,"index.json"),"utf8"));
const expected=["jwt-measured","tls-aggregate","coverage-loss","restricted","unknowns","no-change","caller-swaps"];
if(index.map(x=>x.id).join("|")!==expected.join("|"))throw new Error("Unexpected examples");
const examples=index.map(({id,label,origin})=>({id,label,origin,report:JSON.parse(readFileSync(join(exampleDir,id+".json"),"utf8"))}));
const hash=s=>createHash("sha256").update(s).digest("base64");
const csp="default-src 'none'; script-src 'sha256-"+hash(js)+"'; style-src 'sha256-"+hash(css)+"'; connect-src 'none'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; worker-src 'none'";
function safeJson(v){return JSON.stringify(v).replace(/[<>&]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));}
if(/<\/script/i.test(js)||/<\/style/i.test(css))throw new Error("Unsafe source markup boundary");
let html=readFileSync(join(ui,"index.html"),"utf8").replace(/\r\n?/g,"\n");
const replacements={
 "<!-- REVIEW_DESK_SCRIPT -->":"<script>"+js+"</script>",
 "<!-- REVIEW_DESK_STYLE -->":"<style>"+css+"</style>",
 "<!-- REVIEW_DESK_EXAMPLES -->":'<script type="application/json" id="review-desk-examples">'+safeJson(examples)+"</script>",
 "<!-- REVIEW_DESK_CSP -->":'<meta http-equiv="Content-Security-Policy" content="'+csp+'">',
};
for(const [marker,value] of Object.entries(replacements)){
 if(html.split(marker).length!==2)throw new Error("Missing or duplicate template marker: "+marker);
 html=html.replace(marker,()=>value);
}
writeFileSync(target,html,{flag:"wx"});
console.log(JSON.stringify({file:"standalone HTML",sha256:createHash("sha256").update(html).digest("hex"),bytes:Buffer.byteLength(html),modules:[...records.keys()],compiler:"native node strip-types + restricted static imports"}));
