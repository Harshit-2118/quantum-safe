import assert from "node:assert/strict";
import { assertPrivateSiteLookupAllowed, writePrivateSiteLookup, type PrivateSite } from "../src/lib/private-site-lookup";

const id = "qs1-" + "a".repeat(64);
const good = { stdinIsTTY:true, stdoutIsTTY:true, stderrIsTTY:true, conflictingOptions:false };
const site: PrivateSite = { id, file:"lib/cred-file.py", line:12, column:3, evidenceScope:"metadata-only" };
const emitted: string[] = [];
const request = { ...good, sites:[site], scanComplete:true, write:(line:string)=>emitted.push(line) };
const doNotEmit = (runner: () => void) => {
  const length = emitted.length;
  assert.throws(runner, error => error instanceof Error &&
    !/cred-file|LEAK_CANARY|qs1-a{8}/.test(error.message));
  assert.equal(emitted.length, length);
};

assertPrivateSiteLookupAllowed(id, good);
assert.equal(emitted.length, 0); // Checks, normal reports, and defaults never write.
writePrivateSiteLookup(id, request);
assert.deepEqual(emitted, ['Current protected site (relative to scan root): "lib/cred-file.py", line 12, column 3\n']);
writePrivateSiteLookup(id, {...request,sites:[{...site,column:undefined}]});
assert.match(emitted.at(-1)!, /, line 12\n$/);

for (const patch of [{stdinIsTTY:false},{stdoutIsTTY:false},{stderrIsTTY:false},{conflictingOptions:true},{ci:true}]) {
  doNotEmit(() => assertPrivateSiteLookupAllowed(id,{...good,...patch}));
  doNotEmit(() => writePrivateSiteLookup(id,{...request,...patch})); // checked again immediately before disclosure
}
for (const selector of [undefined, "", id + "\n", "file-0002", "LEAK_CANARY/path", "qs1-"+"A".repeat(64)]) {
  doNotEmit(() => writePrivateSiteLookup(selector,request));
}
for (const patch of [
  {scanComplete:false}, {sites:[]}, {sites:[site,site]},
  {sites:[{...site,id:"qs1-"+"e".repeat(64)}]},
  {sites:[{...site,evidenceScope:"source-bound" as const}]}, {sites:[{...site,evidenceScope:undefined}]},
  {sites:[{...site,line:0}]},{sites:[{...site,column:0}]},{sites:[{...site,column:2.5}]},{sites:[{...site,line:Infinity}]},
  {sites:[{...site,get file(): string {throw new Error("LEAK_CANARY");}}]},
  {sites:[{...site,file:"/LEAK_CANARY.py"}]}, {sites:[{...site,file:"../LEAK_CANARY.py"}]},
  {sites:[{...site,file:"lib/../LEAK_CANARY.py"}]}, {sites:[{...site,file:"C:/LEAK_CANARY.py"}]},
  {sites:[{...site,file:"\\\\server\\LEAK_CANARY"}]}, {sites:[{...site,file:"LEAK_CANARY\0.py"}]},
]) doNotEmit(() => writePrivateSiteLookup(id,{...request,...patch}));
doNotEmit(() => writePrivateSiteLookup(id,{...request,write(){throw new Error("LEAK_CANARY");}}));

const hostile = {...site, file:"inputs/café📍\u202e\u001b[2J\nline.py",
  source:"LEAK_CANARY_SOURCE", key:"LEAK_CANARY_KEY", details:{url:"LEAK_CANARY_TLS_CREDENTIALS"}};
writePrivateSiteLookup(id,{...request,sites:[hostile]});
const quoted = emitted.at(-1)!;
assert(quoted.includes('cafe') === false); // No transliteration or lossy label.
assert(quoted.includes('caf\\u00e9\\ud83d\\udccd\\u202e\\u001b[2J\\nline.py'));
assert.equal(quoted.slice(0,-1).split("\n").length,1);
assert(!/[^\x20-\x7e]/.test(quoted.slice(0,-1)));
assert(!quoted.includes("LEAK_CANARY"));
console.log("Private site terminal guards, hostile names, coordinates and metadata-only lookup passed");
