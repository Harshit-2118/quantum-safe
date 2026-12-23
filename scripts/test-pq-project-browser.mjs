/** Installed project wrapper Chromium/Playwright only: no downloads or browser installation, no network. */
import {createRequire} from "node:module";
import {mkdtempSync,readFileSync,existsSync,rmSync,mkdirSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {pathToFileURL,fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
const cases=["file-import","global-coverage-filter","restricted-invalid-cancel-overlap","restricted-download","offline-privacy","keyboard-clear","viewport-320","measured-200-percent-zoom"];
const skip=reason=>{console.log(JSON.stringify({runtime:process.version,browser:null,results:cases.map(id=>({id,status:"skip",reason}))}));process.exitCode=2;};
async function main(){
 let pw;
 try{pw=createRequire(import.meta.url)("playwright");}catch{return skip("local Playwright unavailable");}
 const executable=process.env.REVIEW_DESK_CHROMIUM??pw.chromium.executablePath();
 if(!existsSync(executable))return skip("local Chromium executable unavailable");
 const tmp=mkdtempSync(join(tmpdir(),"qs-pq-browser-")),results=[],zoomMetrics=[];let browser;
 const run=async(id,fn)=>{try{await fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail",reason:"browser assertion failed"});}};
 try{
  const html=join(tmp,"viewer Ω.html"),builder=fileURLToPath(new URL("./build-pq-inventory-viewer.mjs",import.meta.url));
  assert.equal(spawnSync(process.execPath,[builder,html],{cwd:tmp,stdio:"pipe"}).status,0);
  const localInventory={kind:"quantumsafe-pq-inventory",version:"1.0",disclosure:"local",runtimeEvidence:"not-collected",scoreCredit:0,walkLimited:false,unsupportedSourceFiles:0,
   scope:{rootId:"a".repeat(64),selectionId:"b".repeat(64)},
   receipts:[{language:"python",status:"bounded",discovered:1,admitted:1,textSignalFiles:1,observed:2,reasons:[]},
    {language:"javascript-typescript",status:"unavailable",discovered:1,admitted:1,textSignalFiles:0,observed:null,reasons:["missing-parser"]}],
   rows:[{language:"python",provider:"python-cryptography",provenance:"documented",family:"ML-KEM",parameter:"ML-KEM-768",operation:"key-generation",state:"resolved",reason:"none",count:1},
    {language:"python",provider:"python-cryptography",provenance:"documented",family:"ML-KEM",parameter:"ML-KEM-768",operation:"reference",state:"import",reason:"none",count:1}],
   locations:[{row:0,input:1,line:2,column:1},{row:1,input:1,line:1,column:1}],
   totals:{records:2,resolved:1,experimental:0,textSignalFiles:1}};
  const local={kind:"quantumsafe-pq-project-inventory",version:"1.0",providerModel:"offline-project-1",inventory:localInventory,
   project:{python:{selectedRoots:1,rootsWithAdmitted:1,rootsWithoutAdmitted:0},node:{selectedRoots:1,rootsWithAdmitted:1,rootsWithoutAdmitted:0},
   aliases:1,packages:0,sourceUnits:2,incomplete:false},coverage:{python:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0},
   node:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0}},configToken:"c".repeat(64)};
  const restricted={...local,inventory:{...localInventory,disclosure:"restricted",scope:null,locations:null},configToken:null};
  const canary="PQ_PRIVATE_PICKER_7ea3";
  browser=await pw.chromium.launch({executablePath:executable,headless:true});
  const context=await browser.newContext({offline:true,acceptDownloads:true,viewport:{width:1280,height:900}}),page=await context.newPage();
  const forbidden=[],errors=[],logs=[];
  await context.route("**/*",async r=>r.request().url().startsWith("file:")||r.request().url().startsWith("blob:")?r.continue():r.abort());
  page.on("request",r=>{if(!/^(?:file|blob):/.test(r.url()))forbidden.push(r.url());});
  page.on("pageerror",e=>errors.push(e.message));page.on("console",m=>logs.push(m.text()));
  await page.goto(pathToFileURL(html).href);
  const input=page.locator("#file"),cards=page.locator("#rows article");
  async function load(data=local){
   await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(data))});
   await cards.first().waitFor({state:"visible",timeout:5000});
  }
  const privacy=async()=>{
   const state=await page.evaluate(()=>{let local=[],session=[];try{local=Object.keys(localStorage);session=Object.keys(sessionStorage);}catch{}
    return {text:document.body.innerText,title:document.title,href:location.href,local,session,file:document.getElementById("file").value};});
   assert(!JSON.stringify([state,errors,logs]).includes(canary));assert(!JSON.stringify(state).includes(local.inventory.scope.rootId));assert(!JSON.stringify(state).includes(local.configToken));
   assert.equal(state.local.length+state.session.length+forbidden.length+errors.length,0);assert.equal(state.file,"");
  };
  await run("file-import",async()=>{await load();assert.equal(await cards.count(),2);assert.match(await page.locator("#coverage").innerText(),/Explicit project configuration/);await privacy();});
  await run("global-coverage-filter",async()=>{
   const warning=await page.locator("#coverage").innerText();
   await page.locator("#state").selectOption("resolved");await cards.first().waitFor({state:"visible"});assert.equal(await cards.count(),1);
   await page.locator("#family").selectOption("ML-DSA");assert.equal(await cards.count(),0);assert.match(await page.locator("#rows").innerText(),/No categories match/);
   assert.equal(await page.locator("#coverage").innerText(),warning);await page.locator("#family").selectOption("");await page.locator("#state").selectOption("");assert.equal(await cards.count(),2);
  });
  await run("restricted-invalid-cancel-overlap",async()=>{
   await load(localInventory);assert.match(await page.locator("#coverage").innerText(),/Project configuration not selected/);await load(restricted);await privacy();
   await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:Buffer.from('{"source":"'+canary+'"}')});
   await page.waitForFunction(()=>document.getElementById("status").textContent.includes("Invalid"));
   assert.equal(await cards.count(),0);await privacy();
   await load(local);await input.dispatchEvent("cancel");assert.equal(await cards.count(),0);
   // A delayed synthetic File read completes after clear; must not restore old rows.
   await page.evaluate(bytes=>{
    const file=new File([bytes],"delayed.json");let finish;
    Object.defineProperty(file,"arrayBuffer",{value:()=>new Promise(r=>{finish=r;})});
    const i=document.getElementById("file");Object.defineProperty(i,"files",{configurable:true,value:[file]});
    i.dispatchEvent(new Event("change",{bubbles:true}));document.getElementById("clear").click();
    finish(new TextEncoder().encode(bytes).buffer);delete i.files;
   },JSON.stringify(local));
   await page.waitForFunction(()=>document.getElementById("status").textContent==="No inventory loaded.");
   assert.equal(await cards.count(),0);await load(restricted);
  });
  await run("restricted-download",async()=>{
   const promise=page.waitForEvent("download");await page.locator("#download").click();const dl=await promise;
   assert.equal(dl.suggestedFilename(),"pq-inventory-restricted.json");
   const bytes=readFileSync(await dl.path()),text=bytes.toString("utf8");assert(!text.includes(canary));assert(!text.includes(local.inventory.scope.rootId));assert(!text.includes(local.configToken));
   const loader=pathToFileURL(fileURLToPath(new URL("./review-desk-register.mjs",import.meta.url))).href;
   const lib=pathToFileURL(fileURLToPath(new URL("../src/lib/pq-project-report.ts",import.meta.url))).href;
   const validated=spawnSync(process.execPath,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",loader,"--input-type=module","-e",
    "import {parsePqAnyInventory} from "+JSON.stringify(lib)+";import {readFileSync} from 'node:fs';const r=parsePqAnyInventory(readFileSync(0));if(r.kind!=='quantumsafe-pq-project-inventory'||r.inventory.disclosure!=='restricted'||r.configToken!==null)process.exitCode=1;"],{input:bytes,stdio:"pipe"});
   assert.equal(validated.status,0);
  });
  await run("offline-privacy",privacy);
  await run("keyboard-clear",async()=>{
   await input.focus();await page.keyboard.press("Tab");assert(await page.locator("#clear").evaluate(el=>el===document.activeElement));
   await page.keyboard.press("Enter");assert.equal(await cards.count(),0);assert(await input.evaluate(el=>el===document.activeElement));assert(await page.locator("#download").isDisabled());
   await load(local);
  });
  await run("viewport-320",async()=>{await page.setViewportSize({width:320,height:800});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));});
  await run("measured-200-percent-zoom",async()=>{
   for(const factor of [1,2]){
    const profile=join(tmp,"zoom-"+factor);mkdirSync(join(profile,"Default"),{recursive:true});writeFileSync(join(profile,"Default","Preferences"),JSON.stringify({partition:{default_zoom_level:{x:Math.log(factor)/Math.log(1.2)}}}));
    const z=await pw.chromium.launchPersistentContext(profile,{executablePath:executable,headless:true,offline:true,viewport:null,args:["--window-size=1280,900","--force-device-scale-factor=1"]});
    try{
     const tab=z.pages()[0]??await z.newPage();await tab.goto(pathToFileURL(html).href);
     await tab.locator("#file").setInputFiles({name:"fixture.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(local))});
     await tab.locator("#rows article").first().waitFor({state:"visible"});
     const m=await tab.evaluate(()=>({width:innerWidth,outer:outerWidth,dpr:devicePixelRatio,scale:visualViewport.scale,scroll:document.documentElement.scrollWidth}));
     zoomMetrics.push(m);assert(m.scroll<=m.width);
    }finally{await z.close();}
   }
   const [a,b]=zoomMetrics;assert.equal(a.outer,b.outer);assert.equal(a.scale,1);assert.equal(b.scale,1);assert.equal(a.dpr,1);assert.equal(b.dpr,2);assert(Math.abs(a.width-2*b.width)<=2);
  });
  console.log(JSON.stringify({runtime:process.version,browser:browser.version(),results,zoomMetrics}));process.exitCode=results.some(r=>r.status==="fail")?1:0;
 }finally{if(browser)await browser.close();rmSync(tmp,{recursive:true,force:true});}
}
main().catch(()=>{console.log(JSON.stringify({runtime:process.version,results:cases.map(id=>({id,status:"fail",reason:"browser setup failed"}))}));process.exitCode=1;});
