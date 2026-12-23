/** Production standalone JS exercised against a minimal DOM adapter. Not browser or a11y evidence. */
import assert from "node:assert/strict";
import {readFileSync,mkdtempSync,rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {spawnSync} from "node:child_process";
import {runInNewContext} from "node:vm";

class Element {
  constructor(tag){this.tagName=tag;this.children=[];this.events=new Map();this.dataset={};this.attributes={};this.text="";this.value="";this.checked=false;this.hidden=false;this.open=false;this.disabled=false;}
  set textContent(s){this.text=String(s);this.children=[];}
  get textContent(){return this.text+this.children.map(c=>c.textContent).join("");}
  append(...children){for(const child of children){this.children.push(child);if(this.tagName==="select"&&this.children.length===1)this.value=child.value;}}
  replaceChildren(...children){this.text="";this.children=children;}
  setAttribute(k,v){this.attributes[k]=v;}
  addEventListener(k,f){const group=this.events.get(k)||[];group.push(f);this.events.set(k,group);}
  emit(k,event={}){for(const f of this.events.get(k)||[])f({...event,preventDefault(){}});}
  click(){this.emit("click");if(this.tagName==="a")downloads.push({url:this.href,name:this.download});}
  focus(){focusState.active=this;}
}
const focusState={active:null},downloads=[];
const dir=mkdtempSync(join(tmpdir(),"review-desk-adapter-"));
const results=[];
function check(id,fn){try{fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail"});}}
function walk(el,tag){return [el,...el.children.flatMap(c=>walk(c,tag))].filter((c,i,a)=>a.indexOf(c)===i).filter(c=>c.tagName===tag);}
const tick=()=>new Promise(r=>setImmediate(r));
try{
  const htmlPath=join(dir,"offline example Ω.html");
  const build=spawnSync(process.execPath,["scripts/build-review-desk.mjs",htmlPath],{stdio:"pipe"});
  assert.equal(build.status,0,"build failed");
  const html=readFileSync(htmlPath,"utf8"),elements=new Map();
  for(const match of html.matchAll(/<(\w+)[^>]*?\bid="([^"]+)"[^>]*>/g)){
    const el=new Element(match[1]);el.hidden=/\bhidden\b/.test(match[0]);elements.set(match[2],el);
  }
  const $=id=>elements.get(id);
  const scripts=[...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length,2);
  $("review-desk-examples").textContent=scripts.find(m=>m[1].includes("application/json"))[2];
  const created=new Map();let urlCount=0;
  const context={document:{getElementById:$,createElement:tag=>new Element(tag),addEventListener(){}},
    window:{setTimeout(){},addEventListener(){}}, URL:{createObjectURL(blob){const url="blob:adapter-"+(++urlCount);created.set(url,blob);return url;},revokeObjectURL(url){created.delete(url);}},
    TextEncoder,TextDecoder,Uint8Array,Blob};
  // Execute the generated first-party bundle only. Report/example content is inert JSON.
  runInNewContext(scripts.find(m=>!m[1].includes("application/json"))[2],context);
  check("initial-empty",()=>assert($("report").hidden));
  const example=async n=>{$("example-select").value=String(n);$("load-example").click();await tick();};
  await example(0);
  check("measured-example",()=>{assert(!$("report").hidden);assert.match($("origin").textContent,/supplied measured/i);assert.match($("verdict").textContent,/unchanged.*differ/i);});
  const before=$("verdict").textContent,warning=$("limitations").textContent;
  $("family-filter").value="python-jwt";$("family-filter").emit("change");$("changes-only").checked=true;$("changes-only").emit("change");
  check("filter-global-verdict",()=>{assert.equal($("verdict").textContent,before);assert.equal($("limitations").textContent,warning);assert.match($("filter-summary").textContent,/1 of 9 families/);});
  const detail=$("sections").children[0];detail.open=true;detail.emit("toggle");
  check("detail-actual-rows",()=>{assert.match(detail.textContent,/signature/i);assert.equal(walk(detail,"tbody")[0].children.length,2);});
  detail.open=false;detail.emit("toggle");check("detail-collapse-removes-dom",()=>assert.equal(walk(detail,"tbody").length,0));
  $("export-summary").click();
  const dl=downloads.at(-1),payload=JSON.parse(await created.get(dl.url).text());
  check("summary-export-unfiltered",()=>{assert.equal(dl.name,"quantumsafe-review-summary.json");assert.equal(payload.sections.length,9);assert(!JSON.stringify(payload).includes("signature"));});
  $("clear-report").click();
  check("clear-and-revoke",()=>{assert($("report").hidden);assert.equal(created.size,0);assert.equal($("sections").children.length,0);assert.equal(focusState.active,$("choose-file"));});
  // Synthetic distinct-root counterexample; optional supplied historical report is
  // inert import bytes only, never scanner or browser execution evidence.
  const importBytes=async(bytes,name="example.json")=>{
    $("report-file").files=[{size:bytes.length,name,arrayBuffer:async()=>bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.length)}];
    $("report-file").emit("change");await tick();
  };
  const limited=JSON.parse(readFileSync("tests/review-desk/examples/jwt-measured.json","utf8"));
  limited.inventory.mode="aggregate";
  limited.inventory.reasons=["different-project","opaque-metadata-identity"];
  limited.inventory.counts.changedEvidence=0;limited.inventory.counts.unmatchedBefore=1;limited.inventory.counts.unmatchedAfter=1;
  for(const section of limited.sections){section.status="insufficient-evidence";section.siteChanges=[];for(const row of section.rows)row.delta=null;}
  const limitedBytes=process.argv[2]?readFileSync(process.argv[2]):Buffer.from(JSON.stringify(limited));
  await importBytes(limitedBytes,"PRIVATE_FILE_CANARY");
  check("equal-inventory-limited-difference",()=>{assert(!$("report").hidden);assert.match($("verdict").textContent,/unchanged; observed policy counts differ, but no direction can be inferred/);assert.match($("metrics").textContent,/2Unequal observed rows/);assert.match($("metrics").textContent,/1Distinct setting groups/);assert(! $("show-unequal").hidden);});
  const limitedVerdict=$("verdict").textContent,limitedWarn=$("limitations").textContent;
  $("family-filter").value="python-jwt";$("family-filter").emit("change");
  $("changes-only").checked=true;$("changes-only").emit("change");
  const limitedSection=$("sections").children[0];limitedSection.open=true;limitedSection.emit("toggle");
  check("changes-only-retains-all-15",()=>assert.equal(walk(limitedSection,"tbody")[0].children.length,15));
  $("unequal-only").checked=true;$("unequal-only").emit("change");
  const pairRows=walk($("sections"),"tbody")[0].children;
  check("unequal-intersection-exact-bins",()=>{assert.equal(pairRows.length,2);const cells=pairRows.map(r=>r.children.map(c=>c.textContent));assert(cells.some(r=>r[3]==="disabled"&&r[4]==="1"&&r[5]==="0"));assert(cells.some(r=>r[3]==="enabled"&&r[4]==="0"&&r[5]==="1"));assert(cells.every(r=>r[6]==="Not inferred"));});
  check("limited-global-invariant",()=>{assert.equal($("verdict").textContent,limitedVerdict);assert.equal($("limitations").textContent,limitedWarn);assert.match($("continuity").textContent,/Aggregate inventory only/);});
  $("reset-filters").click();$("show-unequal").click();
  check("one-action-unequal-and-focus",()=>{assert($("unequal-only").checked);assert(!$("changes-only").checked);assert.equal(focusState.active,$("unequal-only"));assert.equal(walk($("sections"),"tbody").flatMap(t=>t.children).length,2);});
  $("reset-filters").click();$("family-filter").value="python-jwt";$("family-filter").emit("change");
  const allSection=$("sections").children[0];allSection.open=true;allSection.emit("toggle");
  check("reset-restores-all-rows",()=>assert.equal(walk(allSection,"tbody")[0].children.length,15));
  $("family-filter").value="python-tls";$("family-filter").emit("change");$("unequal-only").checked=true;$("unequal-only").emit("change");
  check("empty-view-global-unchanged",()=>{assert.match($("sections").textContent,/No matches/);assert.equal($("verdict").textContent,limitedVerdict);});
  await example(2);
  check("incomplete-warning-separate",()=>{assert(!$("coverage-warning").hidden);assert.match($("coverage-warning").textContent,/Incomplete or lost coverage/);});
  await example(3);
  $("export-summary").click();const restrictedPayload=JSON.parse(await created.get(downloads.at(-1).url).text());
  check("restricted-export-after-details",()=>{assert(restrictedPayload.restricted);assert(restrictedPayload.sections.every(s=>s.distributionRows===0&&s.siteTransitionRows===0));assert(!JSON.stringify(restrictedPayload).includes("signature"));assert($("show-unequal").hidden);});
  check("restricted",()=>{assert.match($("verdict").textContent,/restricted/i);assert.match($("origin").textContent,/synthetic/i);assert(! $("sections").textContent.includes("signature"));});
  await example(6);
  check("caller-swaps",()=>assert.match($("verdict").textContent,/paired transitions differ/i));
  $("unequal-only").checked=true;$("unequal-only").emit("change");
  check("paired-transitions-survive-unequal",()=>{assert(walk($("sections"),"tbody").some(t=>t.children.length>0));assert.match($("filter-summary").textContent,/0 of .* distribution rows/);assert.match($("verdict").textContent,/paired transitions differ/i);});
  const privateCanary="PRIVATE_INVALID_REPORT_QS950";
  const invalid=new TextEncoder().encode(JSON.stringify({untrusted:privateCanary}));
  $("report-file").files=[{size:invalid.length,name:privateCanary,arrayBuffer:async()=>invalid.buffer}];$("report-file").emit("change");await tick();
  check("invalid-clears-no-canary",()=>{assert($("report").hidden);assert(![...elements.values()].some(e=>e.textContent.includes(privateCanary)));});
  await example(0);
  check("recover-after-invalid",()=>assert(!$("report").hidden));
  $("drop-zone").emit("drop",{dataTransfer:{files:[{},{}],items:[]}});
  check("reject-multiple",()=>{assert($("report").hidden);assert.match($("status").textContent,/exactly one/);});
  console.log(JSON.stringify({lane:"production standalone JavaScript with minimal DOM adapter (not a browser)",runtime:process.version,results}));
  if(results.some(r=>r.status==="fail"))process.exitCode=1;
}finally{rmSync(dir,{recursive:true,force:true});}
