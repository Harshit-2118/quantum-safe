/** Separate offline static inventory viewer. All local coordinates removed at import. */
import {PQ_REPORT_LIMIT,type PqInventory} from "../lib/pq-inventory-report";
import {parsePqAnyInventory,restrictPqAnyInventory,basePqInventory,type PqAnyInventory} from "../lib/pq-project-report";
const pick=<T extends HTMLElement>(id:string):T=>document.getElementById(id) as T;
const input=pick<HTMLInputElement>("file"),family=pick<HTMLSelectElement>("family"),state=pick<HTMLSelectElement>("state"),
  provider=pick<HTMLSelectElement>("provider"),clear=pick<HTMLButtonElement>("clear"),page=pick<HTMLButtonElement>("more"),download=pick<HTMLButtonElement>("download"),
  status=pick<HTMLParagraphElement>("status"),coverage=pick<HTMLUListElement>("coverage"),rows=pick<HTMLDivElement>("rows");
let epoch=0,inventory:PqInventory|null=null,report:PqAnyInventory|null=null,limit=100;
const line=(tag:"li"|"p",text:string)=>{const e=document.createElement(tag);e.textContent=text;return e;};
function update(){
  rows.replaceChildren();coverage.replaceChildren();
  if(!inventory){status.textContent="No inventory loaded.";page.hidden=true;download.disabled=true;return;}
  download.disabled=false;
  const x=inventory;
  coverage.append(line("li","Runtime evidence not collected; no score credit."));
  if(report?.kind==="quantumsafe-pq-project-inventory"){
    coverage.append(line("li","Explicit project configuration; aliases "+report.project.aliases+"; package entries "+report.project.packages+
      (report.project.incomplete?"; project evidence incomplete.":"; configured graph admission bounded.")));
    for(const k of ["python","node"] as const){
      const r=report.project[k],g=report.coverage[k];
      coverage.append(line("li",k+" roots with admitted units "+r.rootsWithAdmitted+"/"+r.selectedRoots+
        "; missing physical roots "+g.missingPhysicalRoots+"; withheld resolved "+g.withheldResolved+
        (g.graphIncomplete?"; graph incomplete.":"; no admission omission reported.")));
    }
  }else coverage.append(line("li","Project configuration not selected."));
  coverage.append(line("li","A mention or import is not a resolved call. Ambiguous candidates cannot prove a provider binding."));
  coverage.append(line("li",x.walkLimited?"Traversal incomplete.":"Traversal bounded."));
  coverage.append(line("li","Unsupported source files: "+x.unsupportedSourceFiles));
  for(const r of x.receipts){
    coverage.append(line("li",r.language+": "+r.status+"; files "+r.admitted+"/"+r.discovered+
      "; observed "+(r.observed??"unavailable")+"; weak text signal files "+r.textSignalFiles+
      (r.reasons.length?"; "+r.reasons.join(", "):"")));
  }
  const selected=x.rows.filter(r=>(!family.value||r.family===family.value)&&(!state.value||r.state===state.value)&&(!provider.value||r.provider===provider.value));
  status.textContent="Showing "+Math.min(limit,selected.length)+" of "+selected.length+" matching categories ("+x.rows.length+" total). Observed records: "+
    x.totals.records+"; documented resolved: "+x.totals.resolved+"; experimental: "+x.totals.experimental+".";
  if(!selected.length)rows.append(line("p",x.rows.length?"No categories match the filters.":"No API records observed; inspect coverage before interpreting zero."));
  for(const r of selected.slice(0,limit)){
    const card=document.createElement("article");
    const title=document.createElement("h3");title.textContent=r.family+" · "+r.operation;
    card.append(title,line("p","Count "+r.count+" · "+r.language+" · "+r.provider),line("p","Evidence: "+r.state+" ("+r.provenance+")"),
      line("p","Parameter: "+r.parameter+" · Reason: "+r.reason));
    rows.append(card);
  }
  page.hidden=selected.length<=limit;
}
function reset(){
  inventory=null;report=null;family.value="";state.value="";provider.value="";limit=100;update();
}
input.addEventListener("change",async()=>{
  const ticket=++epoch,selected=input.files?.[0];reset();
  // Clear the native selected filename as soon as a File object has been captured.
  input.value="";
  if(!selected)return;
  status.textContent="Reading inventory…";
  try{
    if(selected.size>PQ_REPORT_LIMIT||selected.size<=0)throw Error();
    const bytes=new Uint8Array(await selected.arrayBuffer());
    if(ticket!==epoch)return;
    report=restrictPqAnyInventory(parsePqAnyInventory(bytes));inventory=basePqInventory(report);update();
  }catch{if(ticket===epoch){reset();status.textContent="Invalid or oversized PQ inventory."}}
});
input.addEventListener("cancel",()=>{epoch++;reset();input.value="";});
clear.addEventListener("click",()=>{epoch++;input.value="";reset();input.focus();});
for(const f of [family,state,provider])f.addEventListener("change",()=>{limit=100;update();});
page.addEventListener("click",()=>{limit+=100;update();if(page.hidden)clear.focus();});
download.addEventListener("click",()=>{
  if(!report)return;
  const restricted=restrictPqAnyInventory(report);
  const url=URL.createObjectURL(new Blob([JSON.stringify(restricted)+"\n"],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="pq-inventory-restricted.json";
  document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
update();
