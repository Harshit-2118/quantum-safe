import assert from "node:assert/strict";
import { annotateJavaScriptProject } from "../src/lib/javascript-project";
import { scanText } from "../src/lib/scanner";

function scan(files: Record<string,string>, rootTsconfig?:string) {
  const input = Object.entries(files).map(([path,source]) => ({path, source, findings:scanText(source,path)}));
  const result = annotateJavaScriptProject(input,false,{rootTsconfig});
  assert(result.files.every(file=>file.status==="parsed"));
  return result.files.flatMap(file=>file.findings.flatMap(f=>f.dataFlow?[f.dataFlow.algorithm]:[]));
}
const digest=(expression:string,pre="",post="")=>scan({
  "service.js":`import * as c from "node:crypto";
    ${pre}
    const opts=${expression};
    ${post}
    c.createHash(opts.digest);`
});
assert.deepEqual(digest('{...input,digest:"sha384"}'),["SHA-384"]);
assert.deepEqual(digest('{digest:"sha256",...input}'),[]);
assert.deepEqual(digest('{...input,digest:"sha256"}',"","expose(opts);"),[]);
assert.deepEqual(digest('{...input,digest:"sha256"}',"",'opts.digest="sha1";'),[]);
assert.deepEqual(digest('Object.assign({},source,{digest:"sha512"})'),["SHA-512"]);
assert.deepEqual(digest('Object.assign({},source,{digest:"sha512"})',"const Object=mock;"),[]);
assert.deepEqual(digest('Object.assign(target,source,{digest:"sha256"})'),[]);
assert.deepEqual(digest('Object.assign({},{digest:"sha256"},source)'),[]);
const lazy=(expr:string)=>scan({"lazy.mjs":`const c=${expr}; c.createHash("sha256");`});
assert.deepEqual(lazy('await import("node:crypto")'),["SHA-256"]);
assert.deepEqual(lazy('import("node:crypto")'),[]);
assert.deepEqual(lazy('await import(provider)'),[]);
assert.deepEqual(lazy('await import("other")'),[]);
const service={
  "src/main.ts":'import {hash} from "@security/provider"; hash("sha384");',
  "src/provider.ts":'export {createHash as hash} from "node:crypto";'
};
const config=(...targets:string[])=>JSON.stringify({compilerOptions:{paths:{"@security/*":targets}}});
assert.deepEqual(scan(service,config("src/*")),["SHA-384"]);
assert.deepEqual(scan(service),[]);
assert.deepEqual(scan(service,config("../src/*")),[]);
assert.deepEqual(scan(service,config("src/*","other/*")),[]);
assert.deepEqual(scan({...service,"src/provider.ts":'export const hash=mock;'},config("src/*")),[]);
console.log("17 scoped JS/TS source-flow controls passed");
