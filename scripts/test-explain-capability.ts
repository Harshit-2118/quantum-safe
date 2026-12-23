/** Inert text-only capability controls: regex inventory is not syntax analysis. */
import assert from "node:assert/strict";
import { scanText } from "../src/lib/scanner";
const python='import jwt\njwt.decode(token, key, algorithms=["RS256"], options={"verify_signature": False})\n';
const js='const { pbkdf2Sync } = require("node:crypto");\npbkdf2Sync(password, salt, 200000, 32, "sha256");\n';
const ts='import { pbkdf2Sync } from "node:crypto";\npbkdf2Sync(password, salt, 200000, 32, "sha256");\n';
const inputs=[["python-regex",python,"fixture.py"],["javascript-regex",js,"fixture.js"],["typescript-regex",ts,"fixture.ts"],["empty-regex","","fixture.py"],["comment-regex","# benign", "fixture.py"]] as const;
const results=inputs.map(([id,text,file])=>{
 const rows=scanText(text,file);
 const bins=new Map<string,number>();
 for(const row of rows)bins.set(row.rule.name,(bins.get(row.rule.name)??0)+1);
 if(id==="empty-regex"||id==="comment-regex")assert.equal(rows.length,0);
 return {id,observations:rows.length,algorithms:[...bins].sort(([a],[b])=>a.localeCompare(b)).map(([algorithm,observations])=>({algorithm,observations})),syntaxAttempted:false,syntaxAvailable:null,claim:"regex inventory only"};
});
console.log(JSON.stringify({fidelity:"actual production regex scanner on inert text; no JS/TS parser, no execution",results}));
