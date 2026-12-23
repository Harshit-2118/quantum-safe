import assert from "node:assert/strict";
import { assertTlsPairLookupAllowed, writeTlsPairLookup } from "../src/lib/private-site-lookup";

const guard={stdinIsTTY:true,stdoutIsTTY:true,stderrIsTTY:true,conflictingOptions:false};
const site={input:1,line:2,column:3,invocation:{input:4,line:2,column:3}};
const opts={...guard,scanComplete:true,rows:[site],files:new Map([[1,"pkg/net.py"],[4,"other/app\u001b.py"]])};
const good="1:2:3@4:2:3";
let output:string[]=[];
const run=(selector:unknown,overrides:Partial<typeof opts>={})=>writeTlsPairLookup(selector,{...opts,...overrides,write:s=>output.push(s)});
const cases:Record<string,()=>void>={
  "PT-LOOK01":()=>{run(good);assert.deepEqual(output,["Current provider: \"pkg/net.py\":2:3\nCurrent caller: \"other/app\\u001b.py\":2:3\n"]);},
  "PT-LOOK02":()=>assert.throws(()=>run(good,{stdinIsTTY:false})),
  "PT-LOOK03":()=>assert.throws(()=>run(good,{stdoutIsTTY:false})),
  "PT-LOOK04":()=>assert.throws(()=>run(good,{stderrIsTTY:false})),
  "PT-LOOK05":()=>assert.throws(()=>assertTlsPairLookupAllowed(good,{...guard,ci:true})),
  "PT-LOOK06":()=>assert.throws(()=>run(good,{conflictingOptions:true})),
  "PT-LOOK07":()=>assert.throws(()=>run(good,{scanComplete:false})),
  "PT-LOOK08":()=>assert.throws(()=>run(good,{rows:[site,site]})),
  "PT-LOOK09":()=>assert.throws(()=>run(good,{files:new Map([[1,"pkg/net.py"]])})),
  "PT-LOOK10":()=>assert.throws(()=>run(good,{files:new Map([[1,"../no.py"],[4,"other.py"]])})),
  "PT-LOOK11":()=>assert.throws(()=>run("1:2:3@1:2:3")),
  "PT-LOOK12":()=>assert.throws(()=>run("1:2:3@4:2:9007199254740992")),
  "PT-LOOK13":()=>assert.throws(()=>run("1:2:3@4:2:3\n")),
  "PT-LOOK14":()=>assert.throws(()=>run(good,{rows:[]})),
};
for (const [i,test] of Object.entries(cases)) {
  output=[]; test(); if (i !== "PT-LOOK01") assert.equal(output.length,0,i);
}
console.log("TLS private pair lookup:",Object.keys(cases).length,"cases passed");
