/** Actual generated ReviewPair folder browser path, not a DOM adapter. */
import {createRequire} from "node:module";
import {mkdtempSync,readFileSync,existsSync,rmSync,mkdirSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
const cases=["generated-picker","generated-offline","generated-filter","generated-download","generated-keyboard","generated-clear","generated-320","generated-zoom","generated-restricted"];
function skip(reason){console.log(JSON.stringify({runtime:process.version,browser:null,results:cases.map(id=>({id,status:"skip",reason}))}));process.exitCode=2;}
async function main(){
 let playwright;
 try{playwright=createRequire(import.meta.url)("playwright");}catch{return skip("local Playwright unavailable");}
 const executable=process.env.REVIEW_DESK_CHROMIUM??playwright.chromium.executablePath();
 if(!existsSync(executable))return skip("local chromium executable unavailable");
 if(!["tsx","typescript","ajv"].every(n=>existsSync(join("node_modules",n,"package.json")))||!process.argv[2])return skip("installed scanner stack or explicit Python missing");
 const tmp=mkdtempSync(join(tmpdir(),"qs-pair-browser-"));let browser;
 const results=[],zoomMetrics=[];
 try{
  const run=async(id,fn)=>{try{await fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail",reason:"generated-folder assertion failed"});}};
  const folder=join(tmp,"generated review Ω"),restricted=join(tmp,"restricted");
  for(const [output,detailed] of [[folder,true],[restricted,false]]){
   const r=spawnSync(process.execPath,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs","scripts/review-pair.ts","--demo","--python",process.argv[2],"--out",output,"--json",...(detailed?["--detailed"]:[])],{stdio:"pipe",timeout:180000});
   assert.equal(r.status,0);assert.equal(JSON.parse(r.stdout).status,"complete");
  }
  const path=join(folder,"review.html"),bytes=readFileSync(join(folder,"comparison.json"));
  browser=await playwright.chromium.launch({executablePath:executable,headless:true});
  const context=await browser.newContext({offline:true,acceptDownloads:true,viewport:{width:1280,height:900}});
  const page=await context.newPage(),network=[],errors=[],log=[];
  await context.route("**/*",async r=>r.request().url().startsWith("file:")?r.continue():r.abort());
  page.on("request",r=>{if(!r.url().startsWith("file:"))network.push(r.url());});page.on("pageerror",e=>errors.push(e.message));page.on("console",m=>log.push(m.text()));
  await page.goto(pathToFileURL(path).href);
  const input=page.locator("#report-file"),report=page.locator("#report"),canary="PAIR_PRIVATE_PICKER_78af";
  const load=async()=>{await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:bytes});await report.waitFor({state:"visible"});};
  await run("generated-picker",async()=>{await load();assert(await report.isVisible());});
  await run("generated-offline",async()=>{const v=await page.evaluate(()=>{let local=[],session=[];try{local=Object.keys(localStorage);session=Object.keys(sessionStorage);}catch{}return {text:document.body.innerText,title:document.title,href:location.href,local,session};});assert(!JSON.stringify([v,errors,log]).includes(canary));assert.equal(v.local.length+v.session.length+network.length+errors.length,0);});
  await run("generated-filter",async()=>{
   const verdict=await page.locator("#verdict").innerText();assert.match(verdict,/Inventory count unchanged; observed policy counts differ/);
   const warning=await page.locator("#limitations").innerText();
   await page.locator("#family-filter").selectOption("python-jwt");
   await page.locator("#changes-only").check();
   await page.locator("#sections summary").first().click();
   await page.locator("#sections tbody tr").first().waitFor({state:"visible",timeout:5000});
   assert.equal(await page.locator("#sections tbody tr").count(),15);
   await page.locator("#unequal-only").check();
   const rows=page.locator("#sections tbody tr");
   assert.equal(await rows.count(),2);
   const values=await rows.evaluateAll(rs=>rs.map(r=>Array.from(r.cells).map(c=>c.innerText)));
   assert(values.every(r=>r[2]==="verify signature"&&r[6]==="Not inferred"));
   assert(values.some(r=>r[3]==="disabled"&&r[4]==="1"&&r[5]==="0"));
   assert(values.some(r=>r[3]==="enabled"&&r[4]==="0"&&r[5]==="1"));
   assert.equal(await page.locator("#verdict").innerText(),verdict);
   assert.equal(await page.locator("#limitations").innerText(),warning);
   await page.locator("#reset-filters").click();
   assert.equal(await page.locator("#unequal-only").isChecked(),false);
   assert.equal(await page.locator("#changes-only").isChecked(),false);
   await page.locator("#family-filter").selectOption("python-jwt");
   await page.locator("#sections summary").first().click();
   await page.locator("#sections tbody tr").first().waitFor({state:"visible",timeout:5000});
   assert.equal(await page.locator("#sections tbody tr").count(),15);
  });
  await run("generated-download",async()=>{const promise=page.waitForEvent("download");await page.locator("#export-summary").click();const file=await promise;const out=await file.path();const data=JSON.parse(readFileSync(out,"utf8"));assert.equal(data.format,"quantumsafe-review-summary");assert(!JSON.stringify(data).includes(canary));const validated=spawnSync(process.execPath,["--import","./scripts/review-desk-register.mjs","--input-type=module","-e","import {readDeskSummary} from './src/lib/review-desk.ts';import {readFileSync} from 'node:fs';if(!readDeskSummary(JSON.parse(readFileSync(0,'utf8'))))process.exitCode=1;"],{input:readFileSync(out),stdio:"pipe"});assert.equal(validated.status,0);});
  await run("generated-keyboard",async()=>{
   await page.locator("#choose-file").focus();await page.keyboard.press("Tab");assert(await page.locator("#clear-report").evaluate(el=>el===document.activeElement));
   for(let i=0;i<10;i++){
     if(await page.locator("#show-unequal").evaluate(el=>el===document.activeElement))break;
     await page.keyboard.press("Tab");
   }
   assert(await page.locator("#show-unequal").evaluate(el=>el===document.activeElement));
   await page.keyboard.press("Enter");
   assert(await page.locator("#unequal-only").evaluate(el=>el===document.activeElement));assert(await page.locator("#unequal-only").isChecked());
  });
  await run("generated-clear",async()=>{
   await page.locator("#clear-report").focus();await page.keyboard.press("Enter");await report.waitFor({state:"hidden"});
   assert.equal(await page.locator("#sections").innerText(),"");
   assert.equal(await page.locator("#verdict").textContent(),"");
   assert.equal(await page.locator("#unequal-only").isChecked(),false);
   assert(await page.locator("#choose-file").evaluate(el=>el===document.activeElement));
   // A delayed local read may finish after clear. It must not restore a report.
   await page.evaluate(data=>{
    const file=new File([new Uint8Array(data)],"synthetic-delay.json");
    let finish;
    Object.defineProperty(file,"arrayBuffer",{value:()=>new Promise(resolve=>{finish=resolve;})});
    const event=new DragEvent("drop",{bubbles:true,cancelable:true});
    Object.defineProperty(event,"dataTransfer",{value:{files:[file],items:[]}});
    document.getElementById("drop-zone").dispatchEvent(event);
    document.getElementById("clear-report").click();
    finish(new Uint8Array(data).buffer);
   },Array.from(bytes));
   await page.waitForTimeout(20);assert(await report.isHidden());assert.equal(await page.locator("#verdict").textContent(),"");
   await load();await report.waitFor({state:"visible"});
  });
  await run("generated-320",async()=>{await page.setViewportSize({width:320,height:800});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));});
  await run("generated-zoom",async()=>{for(const factor of [1,2]){
    const profile=join(tmp,"zoom-"+factor);mkdirSync(join(profile,"Default"),{recursive:true});writeFileSync(join(profile,"Default","Preferences"),JSON.stringify({partition:{default_zoom_level:{x:Math.log(factor)/Math.log(1.2)}}}));
    const z=await playwright.chromium.launchPersistentContext(profile,{executablePath:executable,headless:true,offline:true,viewport:null,args:["--window-size=1280,900","--force-device-scale-factor=1"]});
    try{const tab=z.pages()[0]??await z.newPage();await tab.goto(pathToFileURL(path).href);await tab.locator("#report-file").setInputFiles(join(folder,"comparison.json"));await tab.locator("#report").waitFor();const m=await tab.evaluate(()=>({width:innerWidth,outer:outerWidth,dpr:devicePixelRatio,scale:visualViewport.scale,scroll:document.documentElement.scrollWidth}));zoomMetrics.push(m);assert(m.scroll<=m.width);}finally{await z.close();}
   }const [a,b]=zoomMetrics;assert.equal(a.outer,b.outer);assert.equal(a.scale,1);assert.equal(b.scale,1);assert.equal(a.dpr,1);assert.equal(b.dpr,2);assert(Math.abs(a.width-2*b.width)<=2);});
  await run("generated-restricted",async()=>{await page.goto(pathToFileURL(join(restricted,"review.html")).href);await input.setInputFiles(join(restricted,"comparison.json"));await report.waitFor({state:"visible"});const text=await report.innerText();assert(/restricted/i.test(text));assert(!/verify.signature/i.test(text));const download=page.waitForEvent("download");await page.locator("#export-summary").click();const file=await download;const payload=JSON.parse(readFileSync(await file.path(),"utf8"));assert(payload.restricted);assert(payload.sections.every(section=>section.distributionRows===0&&section.siteTransitionRows===0));assert(!JSON.stringify(payload).includes("verify-signature"));});
  console.log(JSON.stringify({runtime:process.version,browser:browser.version(),results,zoomMetrics}));process.exitCode=results.some(r=>r.status==="fail")?1:0;
 }finally{if(browser)await browser.close();rmSync(tmp,{recursive:true,force:true});}
}
main().catch(()=>{console.log(JSON.stringify({runtime:process.version,results:cases.map(id=>({id,status:"fail",reason:"generated browser setup failed"}))}));process.exitCode=1;});
