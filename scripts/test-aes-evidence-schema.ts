import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv from "ajv";

const root = JSON.parse(readFileSync("schemas/inventory-1.13.schema.json", "utf8"));
const schema = root.properties.inventory.items.properties.locations.items;
const ajv = new Ajv({allErrors: true, strictKeywords: true});
const valid = ajv.compile(schema);
const callee = "cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt";
const hash = "a".repeat(64);
const base = { id: "qs1-" + hash, evidenceHash: hash, review: {status: "unreviewed", record: null},
  path: "t.py", line: 1, matchedText: callee, assessment: "inventory-only", assessmentReason: "review actual use" };
const flow = { resolvedCallee: callee, algorithm: "AES-GCM", operation: "encryption", algorithmStatus: "known-family",
  keySizeStatus: "unverified", evidence: [{line:1,kind:"call"}], conditional: false, method: "bounded-python-static-flow" };
const aes = {version:"aes-static-1", provider:"cryptography", mode:"GCM", role:"encrypt", direction:"encrypt",
  keySource:"unknown", ivSource:"unknown", nonceSource:"caller-supplied", counterSource:"unknown",
  authentication:"appended-tag", tagFormat:"appended", nonceArgument:"supplied", reasons:[]};
assert.equal(valid(base), true);
assert.equal(valid({...base,dataFlow:flow}), true); // Existing 1.13 without AES data stays readable.
assert.equal(valid({...base,dataFlow:{...flow,aes}}), true);
assert.equal(valid({...base,dataFlow:{...flow,evidence:[{line:1,kind:"call",column:7}]}}), false);
const unknown = {...flow, resolvedCallee:"Crypto.Cipher.AES.new", algorithm:"AES API",operation:"aead-configuration",
  aes:{...aes,provider:"pycryptodome",mode:"unsupported",role:"configuration",direction:"unknown",authentication:"unknown",tagFormat:"unknown"}};
assert.equal(valid({...base, dataFlow:unknown}), true);
assert.equal(valid({...base, dataFlow:{...unknown,aes:{...unknown.aes,tagFormat:"separate",tagBytes:16}}}), false);
assert.equal(valid({...base,dataFlow:{...flow,aes,evidence:[
  {line:3,column:7,path:"t.py",kind:"aes-key-argument"}, {line:4,kind:"aes-tag-argument"},
]}}), true);
for (const patch of [
  {aes:{...aes,key:"DO_NOT_STORE"}}, {aes:{...aes,reasons:["literal-key"]}}, {aes:{...aes,reasons:["mode-review","mode-review"]}},
  {aes:{...aes,tagBytes:-5}}, {aes:{...aes,tagFormat:"guess"}}, {aes:{...aes,nonceArgument:"guess"}},
  {aes:{...aes,provider:"pycryptodome"}}, {aes:{...aes,direction:"decrypt"}},
  {aes:{...aes,role:"decrypt",direction:"decrypt"},operation:"decryption"},
  {aes:{...aes,mode:"CBC"}}, {aes:{...aes,tagFormat:"separate"}},
  {aes:{...aes,authentication:"separate-tag-output"}}, {aes:{...aes,authentication:"tag-supplied"}},
  {aes:{...aes,ivBytes:16,ivSource:"not-applicable"}}, {aes:{...aes,authentication:"same-context-verify-observed"}},
  {aes,operation:"verification"}, {aes,keySizeBits:4096}, {aes,projectHash:hash}, {aes,evidence:[{line:1,kind:"DO_NOT_STORE"}]},
  {aes,evidence:[{line:1,kind:"call",column:7}]}, {aes,evidence:[{line:1,kind:"aes-key-argument",column:0}]},
  {aes,evidence:[{line:1,kind:"aes-iv-argument",column:1.5}]},
]) assert.equal(valid({...base,dataFlow:{...flow,...patch}}), false, JSON.stringify(patch));
assert.equal(valid({...base,matchedText:"DO_NOT_STORE",dataFlow:{...flow,aes}}), false);
assert.equal(valid({...base,dataFlow:{...flow,algorithm:"AES API"}}), false);
const projectSchema = root.properties.syntaxAnalysis.properties.pythonProject;
const validProject = ajv.compile(projectSchema);
const project = {status:"parsed",modules:1,resolvedCalls:1,limitReached:false,projectHash:null};
assert.equal(validProject(project), true);
assert.equal(validProject({...project,projectHash:hash}), true);
assert.equal(validProject({...project,projectHash:"DO_NOT_STORE"}), false);
console.log("AES Draft-07 backward compatibility and malformed evidence checks passed");
