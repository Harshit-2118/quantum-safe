/** Local Chromium challenge; no installs, downloads, web servers or external requests. */
import {mkdirSync,writeFileSync,mkdtempSync, existsSync, readFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
import {createRequire} from "node:module";
const cases=["browser-file-local","browser-restricted","browser-320","browser-zoom","browser-keyboard","browser-reset","browser-parity"];
const unavailable=reason=>{console.log(JSON.stringify({runtime:process.version,browser:null,results:cases.map(id=>({id,status:"skip",detail:reason}))}));process.exitCode=2;};
async function main(){
 let playwright;
 try{playwright=createRequire(import.meta.url)("playwright");}catch{unavailable("local Playwright package unavailable");return;}
 const executable=process.env.REVIEW_DESK_CHROMIUM ?? playwright.chromium.executablePath();
 if(!existsSync(executable)){unavailable("local Chromium executable unavailable");return;}
 const dir=mkdtempSync(join(tmpdir(),"qs-desk-browser-"));
 let browser;
 try{
  const path=join(dir,"viewer with spaces Ω.html");
  const build=spawnSync(process.execPath,["scripts/build-review-desk.mjs",path],{stdio:"pipe"});
  assert.equal(build.status,0,"standalone viewer build failed");
  browser=await playwright.chromium.launch({executablePath:executable,headless:true});
  const context=await browser.newContext({viewport:{width:1280,height:900},acceptDownloads:true,offline:true});
  const page=await context.newPage();
  const forbidden=[],logs=[],errors=[],canary="QS_FILE_PRIVATE_987432";
  await context.route("**/*",async route=>{
   if(!route.request().url().startsWith("file:")){forbidden.push(route.request().url());await route.abort();}
   else await route.continue();
  });
  page.on("console",m=>logs.push(m.text()));
  page.on("pageerror",e=>errors.push(e.message));
  page.on("request",r=>{if(!r.url().startsWith("file:"))forbidden.push(r.url());});
  await page.goto(pathToFileURL(path).href);
  const input=page.locator("#report-file"), report=page.locator("#report");
  const files="tests/review-desk/examples";
  const measure=readFileSync(join(files,"jwt-measured.json"));
  const helper=(...args)=>spawnSync(process.execPath,["--import","./scripts/review-desk-register.mjs","scripts/review-desk-browser-helper.ts",...args],{stdio:"pipe"});
  const pagination=helper("pagination");assert.equal(pagination.status,0,"pagination control unavailable");
  const results=[],timings=[];
  const run=async(id,fn)=>{try{await fn();results.push({id,status:"pass"});}catch{results.push({id,status:"fail",detail:"browser integration assertion failed"});}};
  const checkLocal=async()=>{
   const exposed=await page.evaluate(async()=>{
    let local=[],session=[],storageAccess="available";
    try{local=Object.keys(localStorage);session=Object.keys(sessionStorage);}catch{storageAccess="blocked";}
    return {text:document.body.innerText,title:document.title,href:location.href,local,session,storageAccess};
   });
   assert(!JSON.stringify(exposed).includes(canary));assert.equal(exposed.local.length,0);assert.equal(exposed.session.length,0);
   assert(!JSON.stringify(logs).includes(canary));assert(!JSON.stringify(errors).includes(canary));assert.equal(errors.length,0);assert.equal(forbidden.length,0);
  };
  const waitReport=async()=>{await report.waitFor({state:"visible"});};
  const painted=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  const loadMeasured=async()=>{
   const start=performance.now();
   await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:measure});await waitReport();await painted();
   timings.push({action:"file selection to visible report and two animation frames",bytes:measure.byteLength,wallMs:performance.now()-start});
  };
  await run("browser-file-local",async()=>{
   await loadMeasured();await checkLocal();
   // Native chooser cancellation is represented by an empty change event; current valid report remains.
   await input.setInputFiles([]);assert(await report.isVisible());
   await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:Buffer.from('{"extra":"'+canary+'"}')});
   await report.waitFor({state:"hidden"});await checkLocal();
   await loadMeasured();
   const downloadPromise=page.waitForEvent("download");
   await page.locator("#export-summary").click();
   const download=await downloadPromise;const output=await download.path();assert(output);
   const summary=readFileSync(output,"utf8");assert(!summary.includes(canary));assert(!summary.includes("verify-signature"));
   assert(!download.suggestedFilename().includes(canary));
   assert.equal(helper("validate",output).status,0,"independent summary reader rejected export");
   await checkLocal();
   // Multi-file and directory drop via actual event listener, with a synthetic directory entry.
   await page.locator("#drop-zone").evaluate(el=>{
    const dt=new DataTransfer();dt.items.add(new File(["{}"],"private-one.json"));dt.items.add(new File(["{}"],"private-two.json"));
    el.dispatchEvent(new DragEvent("drop",{dataTransfer:dt,bubbles:true,cancelable:true}));
   });await report.waitFor({state:"hidden"});assert(/exactly one/i.test(await page.locator("#status").innerText()));
   await loadMeasured();
   await page.locator("#drop-zone").evaluate(el=>{
    const dt=new DataTransfer();dt.items.add(new File(["{}"],"private-directory"));
    // Chromium may re-wrap DataTransferItem, losing per-instance overrides.
    const event=new DragEvent("drop",{bubbles:true,cancelable:true});
    const directory={kind:"file",webkitGetAsEntry:()=>({isDirectory:true})};
    Object.defineProperty(event,"dataTransfer",{value:{files:dt.files,items:[directory]}});
    el.dispatchEvent(event);
   });await report.waitFor({state:"hidden"});assert(/exactly one/i.test(await page.locator("#status").innerText()));
   await loadMeasured();
  });
  await run("browser-restricted",async()=>{
   await input.setInputFiles(resolve(files,"restricted.json"));await waitReport();
   const text=await report.innerText();assert(/restricted/i.test(text));assert(!/verify-signature|verify signature/i.test(text));await checkLocal();
  });
  await run("browser-320",async()=>{
   await loadMeasured();await page.setViewportSize({width:320,height:800});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
   for(const id of ["#choose-file","#clear-report","#family-filter","#status-filter"])assert(await page.locator(id).isVisible());
  });
  // Do not mistake a CSS viewport or page scale for a true desktop browser zoom test.
  const zoomMetrics=[];
  await run("browser-zoom",async()=>{
   for(const factor of [1,2]){
    const profile=join(dir,"zoom-"+factor);
    mkdirSync(join(profile,"Default"),{recursive:true});
    const level=Math.log(factor)/Math.log(1.2);
    writeFileSync(join(profile,"Default","Preferences"),JSON.stringify({partition:{default_zoom_level:{x:level}}}));
    const zoom=await playwright.chromium.launchPersistentContext(profile,{
     executablePath:executable,headless:true,offline:true,viewport:null,
     args:["--window-size=1280,900","--force-device-scale-factor=1"]
    });
    try{
     const tab=zoom.pages()[0]??await zoom.newPage();
     await tab.goto(pathToFileURL(path).href);
     await tab.locator("#report-file").setInputFiles({name:"example.json",mimeType:"application/json",buffer:measure});
     await tab.locator("#report").waitFor();
     const metrics=await tab.evaluate(()=>({width:innerWidth,outer:outerWidth,dpr:devicePixelRatio,
      scale:visualViewport.scale,scroll:document.documentElement.scrollWidth}));
     zoomMetrics.push(metrics);
     assert(metrics.scroll<=metrics.width);
     await tab.locator("#family-filter").selectOption("python-jwt");
     await tab.locator("#changes-only").check();
     await tab.locator("#clear-report").click();
     await tab.locator("#report").waitFor({state:"hidden"});
    }finally{await zoom.close();}
   }
   const [normal,enlarged]=zoomMetrics;
   assert.equal(normal.outer,enlarged.outer);
   assert.equal(normal.scale,1);assert.equal(enlarged.scale,1);
   assert.equal(normal.dpr,1);assert.equal(enlarged.dpr,2);
   assert(Math.abs(normal.width-2*enlarged.width)<=2);
  });
  await run("browser-keyboard",async()=>{
   await page.locator("#choose-file").focus();assert(await page.locator("#choose-file").evaluate(e=>e===document.activeElement));
   await page.keyboard.press("Tab");assert(await page.locator("#clear-report").evaluate(e=>e===document.activeElement));
   assert(await page.locator("#clear-report").evaluate(e=>getComputedStyle(e).outlineStyle!=="none"));
  });
  await run("browser-parity",async()=>{
   await loadMeasured();const verdict=await page.locator("#verdict").innerText();
   assert(/unchanged|same/i.test(verdict));assert(/chang/i.test(verdict));
   await page.locator("#family-filter").selectOption("python-jwt");
   await page.locator("#changes-only").check();
   assert.equal(await page.locator("#verdict").innerText(),verdict);
   await page.locator("#reset-filters").click();
   assert.equal(await page.locator("#verdict").innerText(),verdict);
   // 81 unique validated rows; closed details contain no row DOM, expansion renders 40, 40, 1.
   await input.setInputFiles({name:canary+".json",mimeType:"application/json",buffer:pagination.stdout});
   await waitReport();
   const details=page.locator("#sections details").first();
   assert.equal(await details.locator("tbody tr").count(),0);
   const expandStart=performance.now();
   await details.locator("summary").click();
   await details.locator("tbody tr").first().waitFor({state:"visible"});await painted();
   timings.push({action:"expand 81-row section to first 40 rendered rows and two animation frames",wallMs:performance.now()-expandStart});
   assert.equal(await details.locator("tbody tr").count(),40);
   const next=details.getByRole("button",{name:"Next distribution rows page"}),prev=details.getByRole("button",{name:"Previous distribution rows page"});
   assert(await prev.isDisabled());await next.click();assert.equal(await details.locator("tbody tr").count(),40);
   await next.click();assert.equal(await details.locator("tbody tr").count(),1);assert(await next.isDisabled());
   await prev.click();assert.equal(await details.locator("tbody tr").count(),40);
   await details.locator("summary").click();await details.locator("tbody tr").first().waitFor({state:"detached"});
   await checkLocal();
  });
  await run("browser-reset",async()=>{
   await page.locator("#clear-report").click();await report.waitFor({state:"hidden"});
   await page.reload();await report.waitFor({state:"hidden"});await checkLocal();
  });
  console.log(JSON.stringify({runtime:process.version,browser:browser.version(),viewportWidths:[1280,320],zoomMetrics,timings,results}));
  if(results.some(r=>r.status==="fail"))process.exitCode=1;
  else if(results.some(r=>r.status==="skip"))process.exitCode=2;
 } finally {if(browser)await browser.close();rmSync(dir,{recursive:true,force:true});}
}
main().catch(()=>{console.error("Local browser harness failed before completion.");process.exitCode=1;});
