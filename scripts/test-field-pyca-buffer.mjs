// Pure report-reader controls; no provider, corpus, or target code execution.
import assert from "node:assert/strict";
import {readAesEvidence} from "../src/lib/aes-evidence.ts";
const callee="cryptography.hazmat.primitives.ciphers.aead.AESGCM.decrypt_into";
const ev={version:"aes-static-1",provider:"cryptography",mode:"GCM",role:"decrypt",direction:"decrypt",
  keySource:"unknown",ivSource:"unknown",nonceSource:"caller-supplied",counterSource:"unknown",
  authentication:"unknown",tagFormat:"appended",reasons:[]};
const cases=[
 ["buffer-valid",callee,ev,"AES-GCM","decryption",true],
 ["buffer-encrypt",callee.replace("decrypt_into","encrypt_into"),{...ev,role:"encrypt",direction:"encrypt"},"AES-GCM","encryption",true],
 ["buffer-no-output-order",callee,{...ev,authenticationOrder:"after-check-attempt"},"AES-GCM","decryption",false],
 ["buffer-no-verify-inference",callee,{...ev,authentication:"same-context-verify-observed"},"AES-GCM","decryption",false],
 ["buffer-no-auth-attempt",callee,{...ev,authentication:"verify-attempt"},"AES-GCM","decryption",false],
 ["buffer-mode",callee,{...ev,mode:"CBC"},"AES API","decryption",false],
 ["buffer-role",callee,{...ev,role:"encrypt",direction:"encrypt"},"AES-GCM","encryption",false],
 ["buffer-wrong-provider",callee.replace("cryptography","local"),ev,"AES-GCM","decryption",false],
];
const results=cases.map(([id,name,row,family,operation,expected])=>({id,expected,actual:!!readAesEvidence(row,name,family,operation)}));
for(const r of results)assert.equal(r.actual,r.expected,r.id);
console.log(JSON.stringify({results}));
