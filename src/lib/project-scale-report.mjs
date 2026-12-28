// Separate aggregate-only opt-in contract. No path, source, option value,
// finding ID, per-file ordering, provider or authority detail enters it.
export const SCALE_LANGUAGES = Object.freeze(["python","javascript","typescript","other"]);
export const SCALE_COUNTERS = Object.freeze(["discovered","admitted","read","parsed","graphAdmitted","graphAnalyzed","graphPartial","fileOnly","textOnly","skipped","unavailable","withheld"]);
const TERMINALS = ["graphAnalyzed","graphPartial","fileOnly","textOnly","skipped","unavailable"];
const REASONS = new Set([
  "excluded","unsupported","reserved-output","symbolic-link","special-file","file-byte-limit","inventory-byte-limit",
  "invalid-encoding","unsafe-path","directory-changed","directory-unreadable","depth-limit","entry-limit",
  "file-changed","file-unreadable","retention-limit","line-limit","parser-unavailable","syntax-incomplete",
  "dependency-or-worker-fallback","worker-incomplete","result-limit","requirements-limit","user-exclusion",
  "legacy-privacy-retained","source-privacy","text-only","other-bounded-limit","ambiguous-path","unresolved-import",
  "vertex-budget","fan-out-budget","edge-budget","component-limit","work-budget","global-scope-incomplete",
  "legacy-incomplete","parser-unavailable-or-limited","admission-incomplete","parse-error","index-node-budget","index-resolution-budget","unit-incomplete","cross-unit-authority-uncertain","unplanned-file","ambient-shared-scope","ambiguous-local-module","missing-or-unsupported-module","unsupported-specifier","unsupported-path-alias","unsupported-dynamic-import","unsupported-import-equals","unsupported-dynamic-require","dynamic-scope","declaration-only","scope-incomplete","index-unavailable","opaque-mutation","dynamic-dependency","graph-budget","worker-unavailable","unavailable-local-import","unresolved-import","pending-result-limit","result-budget","graph-partial",
]);
const RESOURCE_FIELDS = ["entriesRead","bytesRead","filesRead","retainedFiles","retainedBytes","skippedDirectories","units","workFiles","workBytes"];
const zero = () => Object.fromEntries(SCALE_COUNTERS.map(k=>[k,0]));
const integer = x=>Number.isSafeInteger(x)&&x>=0;
const check=(ok)=>{if(!ok) throw new Error("Invalid scalability coverage aggregate.");};
function exact(obj,keys){return obj && typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));}
function countMap(counts) {
  const out=Object.create(null);
  for(const [key,value] of Object.entries(counts??{})){
    check(integer(value)); if(!value)continue;
    const reason=REASONS.has(key)?key:"other-bounded-limit";
    out[reason]=(out[reason]??0)+value;
  }
  return out;
}
export function scaleLanguage(file){
  if(/\.py$/i.test(file))return "python";
  if(/\.(?:[cm]?ts|tsx)$/i.test(file))return "typescript";
  if(/\.(?:[cm]?js|jsx)$/i.test(file))return "javascript";
  return "other";
}
export function makeScaleSummary(records, {admission, skippedDirectories=0, units=0, workFiles=0, workBytes=0,
    incomplete=false, privacyWithheld=false, helperReasons={}, findings=0}) {
  const languages=Object.fromEntries(SCALE_LANGUAGES.map(l=>[l,zero()]));
  const reasons=countMap(admission.reasonCounts);
  for(const [k,v] of Object.entries(countMap(helperReasons))) reasons[k]=(reasons[k]??0)+v;
  for(const record of records){
    const r=languages[record.language];
    check(r&&TERMINALS.includes(record.terminal));
    r.discovered++;r[record.terminal]++;
    for(const k of ["admitted","read","parsed","graphAdmitted"])if(record[k])r[k]++;
    if(privacyWithheld&&record.read)r.withheld++;
    if(record.reason){const reason=REASONS.has(record.reason)?record.reason:"other-bounded-limit";reasons[reason]=(reasons[reason]??0)+1;}
  }
  const totals=zero();for(const row of Object.values(languages))for(const k of SCALE_COUNTERS)totals[k]+=row[k];
  const resources={entriesRead:admission.entriesRead,bytesRead:admission.bytesRead,filesRead:admission.filesRead,
    retainedFiles:admission.retainedFiles,retainedBytes:admission.retainedBytes,skippedDirectories,units,workFiles,workBytes};
  const result={version:1,kind:"scale-coverage",scope:"opt-in-bounded-static",discoveryComplete:!admission.limited,
    incomplete:Boolean(incomplete),privacyWithheld:Boolean(privacyWithheld),languages,totals,resources,
    reasons:Object.fromEntries(Object.entries(reasons).sort(([a],[b])=>a<b?-1:a>b?1:0)),reportedFindings:findings};
  assertScaleSummary(result);return result;
}
export function assertScaleSummary(value){
  check(exact(value,["version","kind","scope","discoveryComplete","incomplete","privacyWithheld","languages","totals","resources","reasons","reportedFindings"]));
  check(value.version===1&&value.kind==="scale-coverage"&&value.scope==="opt-in-bounded-static");
  check(["discoveryComplete","incomplete","privacyWithheld"].every(k=>typeof value[k]==="boolean"));
  check(value.discoveryComplete||value.incomplete);
  check(exact(value.languages,SCALE_LANGUAGES)&&exact(value.totals,SCALE_COUNTERS)&&exact(value.resources,RESOURCE_FIELDS)&&integer(value.reportedFindings));
  for(const row of [...Object.values(value.languages),value.totals]){
    check(exact(row,SCALE_COUNTERS)&&Object.values(row).every(integer));
    check(TERMINALS.reduce((a,k)=>a+row[k],0)===row.discovered);
    check(row.graphAnalyzed+row.graphPartial<=row.graphAdmitted&&row.graphAdmitted<=row.read&&row.graphAnalyzed+row.graphPartial+row.fileOnly===row.parsed&&row.parsed<=row.read&&row.read<=row.admitted&&row.admitted<=row.discovered);
    check(row.withheld===(value.privacyWithheld?row.read:0));
  }
  for(const k of SCALE_COUNTERS)check(value.totals[k]===SCALE_LANGUAGES.reduce((a,l)=>a+value.languages[l][k],0));
  check(Object.values(value.resources).every(integer));
  check(value.resources.retainedFiles<=1000&&value.resources.retainedBytes<=16*1024*1024&&value.resources.bytesRead<=16*1024*1024&&value.resources.entriesRead<=4097);
  check(value.totals.read<=value.resources.filesRead&&value.totals.graphAdmitted<=value.resources.retainedFiles);
  check(value.resources.retainedFiles<=value.totals.read&&value.resources.retainedBytes<=value.resources.bytesRead);
  check(value.totals.graphAdmitted<=value.resources.workFiles&&value.resources.units<=value.resources.workFiles);
  check(value.resources.workFiles<=2*value.resources.retainedFiles&&value.resources.workBytes<=2*value.resources.retainedBytes);
  check(value.resources.workFiles<=2000&&value.resources.workBytes<=32*1024*1024&&value.reportedFindings<=4096);
  check(value.reasons&&typeof value.reasons==="object"&&!Array.isArray(value.reasons)&&Object.entries(value.reasons).every(([k,n])=>REASONS.has(k)&&integer(n)&&n>0));
  return value;
}
