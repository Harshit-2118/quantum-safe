import { explainDesk } from "../lib/explanation";
import { parseReviewDesk, filterDesk, exportDesk, readDeskSummary, MAX_DESK_BYTES, type DeskModel } from "../lib/review-desk";
import { policyFamilies, policyStatuses, type PolicyFamily, type PolicyStatus, type PolicySection } from "../lib/policy-diff-types";
import { createDeskSession, type DeskState, type DeskReason } from "./session";

const $ = <T extends HTMLElement>(id:string):T => document.getElementById(id) as T;
const text = (tag:string, value:string, className?:string):HTMLElement => {
  const el=document.createElement(tag);el.textContent=value;if(className)el.className=className;return el;
};
const familyLabels:Record<PolicyFamily,string> = {
  "python-tls":"Python TLS","node-tls":"Node TLS","python-jwt":"Python JWT",
  "python-kdf":"Python key derivation","node-kdf":"Node key derivation",
  "python-password":"Python password hashing","python-aes":"Python AES",
  "node-aes":"Node AES","python-nacl":"Python PyNaCl",
};
const statusLabels:Record<PolicyStatus,string> = {
  "observed-distribution-changed":"Distribution changed",
  "comparable-distribution-unchanged":"Distribution unchanged",
  "coverage-changed":"Coverage changed / no direction",
  "insufficient-evidence":"Insufficient evidence",
};
const reasons:Record<DeskReason,string> = {
  invalid:"Invalid comparison. Choose a valid PolicyDiff v2 JSON report.",
  unsupported:"Unsupported report format. Create a PolicyDiff v2 comparison with the CLI.",
  "too-large":"Report exceeds the local size limit. Choose a smaller comparison.",
  empty:"The report is empty. Choose another comparison.",
  "read-failed":"Could not read the report. Choose it again or try another.",
  multiple:"Choose exactly one JSON file, not a directory or multiple files.",
};
const choose=$<HTMLButtonElement>("choose-file"), input=$<HTMLInputElement>("report-file");
const family=$<HTMLSelectElement>("family-filter"), status=$<HTMLSelectElement>("status-filter");
const changes=$<HTMLInputElement>("changes-only"), exampleSelect=$<HTMLSelectElement>("example-select");
const unequal=$<HTMLInputElement>("unequal-only");
const showUnequal=$<HTMLButtonElement>("show-unequal");
let loadedExampleOrigin="";
const exportButton=$<HTMLButtonElement>("export-summary");
const exampleData=$<HTMLScriptElement>("review-desk-examples");
type Example = {id:string;label:string;origin:"provided-measured"|"synthetic";report:unknown};
let examples:Example[]=[];
try {
  const bundled:unknown=JSON.parse(exampleData?.textContent||"[]");
  if(Array.isArray(bundled))examples=bundled as Example[];
} catch { /* no external fallback */ }
function option(select:HTMLSelectElement,value:string,label:string){const el=document.createElement("option");el.value=value;el.textContent=label;select.append(el);}
for(const v of policyFamilies)option(family,v,familyLabels[v]);
for(const v of policyStatuses)option(status,v,statusLabels[v]);
examples.forEach((item,n)=>option(exampleSelect,String(n),item.label+" ("+(item.origin==="provided-measured"?"supplied measured":"synthetic")+")"));
$<HTMLButtonElement>("load-example").disabled=examples.length===0;
const set=(id:string,value:string)=>{$(id).textContent=value;};
// All dynamic tokens here have already passed the shared closed contract.
const token=(v:string|number):string=>typeof v==="number"?String(v):v.replaceAll("-"," ");
const urlSet=new Set<string>();
function releaseUrls(){for(const url of urlSet)URL.revokeObjectURL(url);urlSet.clear();}
function resetFilters(){family.value="";status.value="";changes.checked=false;unequal.checked=false;}
function setMetric(parent:HTMLElement,label:string,value:number){
  const cell=text("div","","metric");cell.append(text("strong",String(value)),text("span",label));parent.append(cell);
}
function renderSummary(model:DeskModel,origin:"file"|"example"){
  const measured=model.comparableFamilies>0;
  const explanation=explainDesk(model);
  set("origin",origin==="file"?"Local report in memory":loadedExampleOrigin);
  let verdict:string;
  if(model.restricted)verdict="Restricted comparison: detailed policy evidence is not available.";
  else if(!measured)verdict=explanation.unequalRows>0?
    (model.before===model.after?"Inventory count unchanged; ":"Inventory count differs; ")+"observed policy counts differ, but no direction can be inferred.":
    "No comparable policy sections. No direction can be inferred.";
  else if(model.changedFamilies>0)verdict=model.before===model.after?
    "Inventory count unchanged; measured policy distributions differ.":"Inventory count and measured policy distributions differ.";
  else if(explanation.unequalRows>0)verdict=(model.before===model.after?"Inventory count unchanged; ":"Inventory count differs; ")+"observed policy counts differ in limited families; no direction can be inferred for those differences.";
  else if(model.sections.some(s=>s.siteChanges.length))verdict="Measured distributions unchanged; explicit paired transitions differ.";
  else verdict=model.before===model.after?"Inventory count unchanged; no measured distribution difference in comparable families.":"Inventory count differs; no measured distribution difference in comparable families.";
  set("verdict",verdict);
  const metrics=$("metrics");metrics.replaceChildren();
  setMetric(metrics,"Inventory observations before",model.before);
  setMetric(metrics,"Inventory observations after",model.after);
  setMetric(metrics,"Comparable policy families",model.comparableFamilies);
  setMetric(metrics,"Distribution changes (families)",model.changedFamilies);
  setMetric(metrics,"Limited policy families",model.limitedFamilies);
  if(!model.restricted){
    setMetric(metrics,"Unequal observed rows",explanation.unequalRows);
    setMetric(metrics,"Distinct setting groups with unequal counts",explanation.unequalSettings);
    setMetric(metrics,"Explicit paired transition rows",explanation.pairedTransitionRows);
  }
  showUnequal.hidden=model.restricted||explanation.unequalRows===0;
  const incomplete=model.reasons.some(r=>r==="partial-before"||r==="partial-after"||r==="coverage-lost")||
    model.sections.some(s=>s.beforeCoverage==="partial"||s.afterCoverage==="partial");
  $("coverage-warning").hidden=!incomplete;
  set("coverage-warning",incomplete?"Incomplete or lost coverage: observed counts do not establish absence or a complete population.":"");
  set("continuity",model.mode==="sites"?
    "Inventory site matching available. Only explicit paired policy transitions establish matching policy evidence; a missing transition does not prove unchanged callers.":
    "Aggregate inventory only. No site continuity inferred from counts.");
  set("limitations",model.limitedFamilies>0?
    "Coverage or evidence is limited in some families. This warning stays visible across all filters; no direction is inferred for those families.":
    "All families are comparable in this report; this is static evidence, not runtime verification.");
  const list=$("limit-families");list.replaceChildren();
  for(const section of model.sections)if(!section.status.startsWith("comparable")&&section.status!=="observed-distribution-changed"){
    list.append(text("li",familyLabels[section.family]+": "+statusLabels[section.status]+
      " (before "+section.beforeCoverage+", after "+section.afterCoverage+")"));
  }
  if(model.reasons.length)list.append(text("li","Inventory limitations: "+model.reasons.map(token).join("; ")));
}
const PAGE=40;
type Cell=string;
function pagedTable(parent:HTMLElement,title:string,columns:string[],data:(lo:number,hi:number)=>Cell[][],length:number){
  // Rows are transformed for the visible slice only.
  let page=0;const wrap=text("div","","table-wrap");
  const table=document.createElement("table"), caption=text("caption",title),thead=document.createElement("thead");
  const tr=document.createElement("tr");
  columns.forEach((col)=>{const th=text("th",col);th.setAttribute("scope","col");th.setAttribute("role","columnheader");if(["Before","After","Delta","Count"].includes(col))th.className="num";tr.append(th);});
  thead.append(tr);
  const tbody=document.createElement("tbody");table.setAttribute("role","table");thead.setAttribute("role","rowgroup");tbody.setAttribute("role","rowgroup");tr.setAttribute("role","row");table.append(caption,thead,tbody);wrap.append(table);
  const controls=text("div","","pages"), prev=document.createElement("button"),next=document.createElement("button"),note=text("span","");
  prev.type=next.type="button";prev.textContent="Previous";next.textContent="Next";prev.setAttribute("aria-label","Previous "+title.toLowerCase()+" page");next.setAttribute("aria-label","Next "+title.toLowerCase()+" page");
  note.setAttribute("role","status");controls.append(prev,note,next);
  function render(){
    const lo=page*PAGE, hi=Math.min(lo+PAGE,length);
    tbody.replaceChildren();
    // Bounded DOM output; data() projects only the visible validated rows.
    for(const row of data(lo,hi)){
      const r=document.createElement("tr");r.setAttribute("role","row");
      row.forEach((cell,i)=>{const td=text("td",cell);td.dataset.col=columns[i];td.setAttribute("role","cell");if(["Before","After","Delta","Count"].includes(columns[i]))td.className="num";r.append(td);});tbody.append(r);
    }
    note.textContent=length?("Rows "+(lo+1)+"–"+hi+" of "+length):"No rows";
    prev.disabled=page===0;next.disabled=hi>=length;
  }
  prev.addEventListener("click",()=>{if(page>0){page--;render();}});
  next.addEventListener("click",()=>{if((page+1)*PAGE<length){page++;render();}});
  render();parent.append(wrap);if(length>PAGE)parent.append(controls);
}
function sectionView(section:PolicySection,total:PolicySection,expand:boolean):HTMLElement {
  const detail=document.createElement("details");detail.className="family";
  detail.open=expand;
  const summary=document.createElement("summary");
  summary.append(text("strong",familyLabels[section.family]),text("span",statusLabels[section.status]+" · "+section.rows.length+" of "+total.rows.length+" distribution rows; "+section.siteChanges.length+" paired rows","badge"));
  detail.append(summary);
  detail.append(text("p","Coverage before: "+section.beforeCoverage+"; after: "+section.afterCoverage+"."));
  const content=text("div","");
  detail.append(content);
  // render rows lazily, only while expanded.
  function renderDetails(){
    content.replaceChildren();
    if(!detail.open)return;
    content.append(text("h3","Observed setting distributions"));
    if(!section.rows.length)content.append(text("p","No visible distribution rows for this selection. This is not proof that there are no settings."));
    else pagedTable(content,"Distribution rows",["Provider","Operation / context","Setting","Value","Before","After","Delta"],(lo,hi)=>section.rows.slice(lo,hi).map(row=>[
      token(row.provider),token(row.operation)+" / "+token(row.context),token(row.setting),token(row.value),
      section.beforeCoverage==="unavailable"?"Unavailable":String(row.before),
      section.afterCoverage==="unavailable"?"Unavailable":String(row.after),
      row.delta===null?"Not inferred":row.delta>0?"+"+row.delta:String(row.delta),
    ]),section.rows.length);
    content.append(text("h3","Explicit paired site transitions"));
    if(!section.siteChanges.length)content.append(text("p","No explicit paired transitions in this section. Distribution differences alone do not identify changed sites."));
    else pagedTable(content,"Paired site changes",["Provider / context","Operation","Setting","Before value","After value","Count"],(lo,hi)=>section.siteChanges.slice(lo,hi).map(row=>[
      token(row.provider)+" / "+token(row.context),token(row.operation),token(row.setting),token(row.beforeValue),token(row.afterValue),String(row.count),
    ]),section.siteChanges.length);
  }
  detail.addEventListener("toggle",renderDetails);
  if(detail.open)renderDetails();
  return detail;
}
function renderFilters(){
  const state=session.getState();if(state.kind!=="valid")return;
  const model=state.model;
  const shown=filterDesk(model,{
    ...(family.value?{family:family.value as PolicyFamily}:{}),
    ...(status.value?{status:status.value as PolicyStatus}:{}),
    changesOnly:changes.checked,unequalOnly:unequal.checked,
  });
  const count=(sections:PolicySection[])=>sections.reduce((sum,s)=>sum+s.rows.length,0);
  const paired=(sections:PolicySection[])=>sections.reduce((sum,s)=>sum+s.siteChanges.length,0);
  set("filter-summary","Showing "+shown.length+" of "+model.sections.length+" families; "+count(shown)+" of "+count(model.sections)+" distribution rows; "+paired(shown)+" of "+paired(model.sections)+" explicit paired rows. Global summary is unfiltered.");
  const container=$("sections");container.replaceChildren();
  if(!shown.length)container.append(text("p","No matches. Reset filters to show all families."));
  else shown.forEach(section=>container.append(sectionView(section,model.sections.find(s=>s.family===section.family)!,unequal.checked)));
}
function renderState(state:DeskState<DeskModel>){
  releaseUrls();resetFilters();
  $("sections").replaceChildren();$("metrics").replaceChildren();$("limit-families").replaceChildren();
  for(const id of ["verdict","origin","continuity","limitations","coverage-warning","filter-summary"])set(id,"");
  $("report").hidden=state.kind!=="valid";
  exportButton.disabled=state.kind!=="valid";
  if(state.kind==="empty")set("status","No comparison loaded. Choose a file or example to start.");
  else if(state.kind==="cleared")set("status","Comparison cleared. Choose a file or example to start.");
  else if(state.kind==="loading")set("status","Reading and validating comparison…");
  else if(state.kind==="error")set("status",reasons[state.reason]);
  else {
    set("status",state.model.restricted?"Restricted comparison loaded.":"Comparison loaded.");
    renderSummary(state.model,state.origin);renderFilters();
  }
}
const session=createDeskSession(parseReviewDesk,renderState,MAX_DESK_BYTES);
function fileChosen(files:FileList|null){
  if(!files||files.length===0)return; // chooser cancellation leaves current state alone
  if(files.length!==1){session.reject("multiple");return;}
  const file=files[0];
  if(!file){session.reject("invalid");return;}
  void session.load(file.size,async()=>new Uint8Array(await file.arrayBuffer()),"file");
}
choose.addEventListener("click",()=>{input.value="";input.click();});
input.addEventListener("change",()=>{fileChosen(input.files);input.value="";});
const drop=$("drop-zone");
for(const event of ["dragover","drop"])document.addEventListener(event,e=>e.preventDefault());
drop.addEventListener("drop",(event)=>{
  event.preventDefault();
  const data=event.dataTransfer;if(!data||data.files.length!==1){session.reject("multiple");return;}
  const items=Array.from(data.items||[]);
  if(items.some(item=>{
    try{return item.webkitGetAsEntry?.()?.isDirectory===true;}catch{return true;}
  })){session.reject("multiple");return;}
  fileChosen(data.files);
});
$("clear-report").addEventListener("click",()=>{input.value="";loadedExampleOrigin="";session.clear();choose.focus();});
$("load-example").addEventListener("click",()=>{
  const item=examples[Number(exampleSelect.value)];
  if(!item){session.reject("invalid");return;}
  loadedExampleOrigin="Bundled example · "+(item.origin==="provided-measured"?"supplied measured comparison":"synthetic comparison")+" · "+item.label;
  const bytes=new TextEncoder().encode(JSON.stringify(item.report));
  void session.load(bytes.byteLength,async()=>bytes,"example");
});
for(const el of [family,status,changes,unequal])el.addEventListener("change",renderFilters);
showUnequal.addEventListener("click",()=>{resetFilters();unequal.checked=true;renderFilters();unequal.focus();});
$("reset-filters").addEventListener("click",()=>{resetFilters();renderFilters();family.focus();});
$("filters").addEventListener("submit",e=>e.preventDefault());
exportButton.addEventListener("click",()=>{
  const state=session.getState();if(state.kind!=="valid")return;
  try {
    const payload=exportDesk(state.model);
    if(!readDeskSummary(JSON.parse(payload)))throw new Error("invalid");
    const url=URL.createObjectURL(new Blob([payload],{type:"application/json"}));urlSet.add(url);
    const anchor=document.createElement("a");anchor.href=url;anchor.download="quantumsafe-review-summary.json";
    anchor.click();
    // revoke shortly after user-initiated activation; reset revokes earlier.
    window.setTimeout(()=>{if(urlSet.delete(url))URL.revokeObjectURL(url);},1000);
  } catch {set("status","Could not export the review summary.");}
});
window.addEventListener("pagehide",()=>{session.clear();releaseUrls();});
