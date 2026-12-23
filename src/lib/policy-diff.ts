/** Static policy distributions. Only validated and explicitly projected report data crosses this boundary. */
import { compareReports, type ComparisonInput } from "./report-comparison";
import { projectTlsPolicy, validTlsPolicyFact } from "./policy-diff-tls";
import { projectProviderPolicy, projectProviderSite, validProviderPolicyFact } from "./report-policy-evidence";
import { factKey, siteKey, policyFamilies, POLICY_COUNT_LIMIT, POLICY_DISTINCT_LIMIT, POLICY_RESULT_LIMIT,
  type PolicyDiff, type PolicyFact, type PolicyFamily, type PolicyProjection, type PolicySection, type SiteChange } from "./policy-diff-types";

type Inventory = Extract<ComparisonInput,{schemaVersion:"1.13"}>;
type Loc = Inventory["inventory"][number]["locations"][number];
type SourceTlsScope = {scope?:unknown; coverage?:Record<string,{inputs?:number;mode?:string}>;
  projectGraph?:unknown; admission?:Record<string,{discovered?:number;eligible?:number;unsupported?:number;admitted?:number;
    parsed?:number;analyzed?:number;skipped?:number;failed?:number;notParsed?:number;notAnalyzed?:number}>};
const ordinal = <T extends string>(a:T,b:T) => a<b ? -1 : a>b ? 1 : 0;
const tlsFamily = (family:PolicyFamily) => family === "python-tls" || family === "node-tls";
const missing = (family:PolicyFamily): PolicyProjection => ({family,coverage:"unavailable",facts:[]});
const validFact = (family:PolicyFamily, fact:PolicyFact) =>
  tlsFamily(family) ? validTlsPolicyFact(family,fact) : validProviderPolicyFact(family,fact);

function projections(report:Inventory) {
  const typed = (report as Inventory & {sourceTls?:SourceTlsScope}).sourceTls;
  const results = new Map<PolicyFamily, PolicyProjection>();
  for (const source of [...projectTlsPolicy(typed), ...projectProviderPolicy(report)]) {
    if (!policyFamilies.includes(source.family) || results.has(source.family) ||
        source.facts.length > POLICY_DISTINCT_LIMIT || (source.coverage==="unavailable" && source.facts.length))
      throw new Error("inconsistent policy projection");
    results.set(source.family, source);
  }
  return results;
}
function factMap(p:PolicyProjection) {
  const rows = new Map<string,{fact:PolicyFact;count:number}>();
  for (const {count,...fact} of p.facts) {
    if (!validFact(p.family,fact) || !Number.isSafeInteger(count) || count<1 || count>POLICY_COUNT_LIMIT)
      throw new Error("invalid policy fact");
    const key = factKey(fact);
    if (rows.has(key)) throw new Error("duplicate policy fact");
    rows.set(key,{fact,count});
  }
  return rows;
}
function excluded(report:Inventory) {
  // The protected inventory removes actual --exclude arguments. A declared
  // omission cannot be distinguished from a disjoint hidden exclusion list.
  return report.coverage.skipped.some(row => (row as {reason?:string}).reason === "Excluded");
}
function scopeCompatible(a:Inventory,b:Inventory,inventory:PolicyDiff["inventory"],family:PolicyFamily) {
  if (inventory.reasons.some(r=>r==="different-project"||r==="different-rules-or-tool"||
      r==="different-evidence-profile") || excluded(a) || excluded(b)) return false;
  if (!tlsFamily(family)) return !inventory.reasons.includes("different-scan-configuration") &&
    !inventory.reasons.includes("unknown-evidence-profile");
  const canonicalOptions=(options:unknown)=>JSON.stringify(Object.entries(options as Record<string,unknown>)
    .sort(([x],[y])=>ordinal(x,y)).map(([k,v])=>[k,Array.isArray(v)?[...new Set(v)].sort():v]));
  return canonicalOptions(a.provenance.options)===canonicalOptions(b.provenance.options) &&
    (family==="python-tls" ? a.syntaxAnalysis.pythonAnalyzerVersion===b.syntaxAnalysis.pythonAnalyzerVersion
      : a.syntaxAnalysis.analyzerVersion===b.syntaxAnalysis.analyzerVersion);
}
function sameFamilyCoverage(a:Inventory,b:Inventory,family:PolicyFamily) {
  if (tlsFamily(family)) {
    const familyLanguage = family==="python-tls"?"python":"node";
    const ta = a.sourceTls as SourceTlsScope|undefined, tb = b.sourceTls as SourceTlsScope|undefined;
    if (!ta || !tb || ta.scope!=="local-project" || tb.scope!=="local-project") return false;
    const ca = ta.coverage?.[familyLanguage], cb = tb.coverage?.[familyLanguage];
    const aa = ta.admission?.[familyLanguage], ab = tb.admission?.[familyLanguage];
    // Do not join membership or ordinals across snapshots. Equal admission
    // populations support a distribution comparison, not site continuity.
    const admitted = (entry:NonNullable<typeof aa>) => entry.eligible===entry.admitted &&
      entry.admitted===entry.parsed && entry.parsed===entry.analyzed && entry.skipped===0 &&
      entry.failed===0 && entry.notParsed===0 && entry.notAnalyzed===0;
    return !!ca && !!cb && ca.inputs===cb.inputs && ca.mode===cb.mode &&
      !!ta.projectGraph===!!tb.projectGraph && !!aa===!!ab &&
      (!aa || (!!ab && admitted(aa) && admitted(ab) && aa.eligible===ab.eligible &&
        aa.discovered===ab.discovered && aa.unsupported===ab.unsupported));
  }
  const aFiles=new Set(a.provenance.sourceFiles.map(row=>row.path));
  const bFiles=new Set(b.provenance.sourceFiles.map(row=>row.path));
  if (aFiles.size!==bFiles.size || [...aFiles].some(path=>!bFiles.has(path))) return false;
  if (aFiles.size) {
    const relevant = family.startsWith("python-") ? /\.py$/i : /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
    const parseA=new Map(a.syntaxAnalysis.files.map(row=>[row.path,row.status]));
    const parseB=new Map(b.syntaxAnalysis.files.map(row=>[row.path,row.status]));
    if ([...aFiles].some(path=>relevant.test(path) &&
        (parseA.get(path)!=="parsed" || parseB.get(path)!=="parsed"))) return false;
  }
  return a.summary.totalFilesScanned===b.summary.totalFilesScanned &&
    a.syntaxAnalysis.pythonAnalyzerVersion===b.syntaxAnalysis.pythonAnalyzerVersion &&
    a.syntaxAnalysis.analyzerVersion===b.syntaxAnalysis.analyzerVersion &&
    !a.summary.incomplete && !b.summary.incomplete;
}
function sites(report:Inventory) {
  const byKey=new Map<string,{loc:Loc;algorithm:string;ambiguous:boolean}>();
  for (const bucket of report.inventory) for (const loc of bucket.locations) {
    if (loc.evidenceScope!=="source-bound" || !loc.column) continue;
    const key=JSON.stringify([loc.path,loc.line,loc.column,bucket.algorithm]);
    const prior=byKey.get(key);
    if (prior) prior.ambiguous=true; else byKey.set(key,{loc,algorithm:bucket.algorithm,ambiguous:false});
  }
  return byKey;
}
function siteDifferences(a:Inventory,b:Inventory,sections:PolicySection[],inventory:PolicyDiff["inventory"]) {
  if (inventory.mode!=="sites" || inventory.reasons.includes("ambiguous-sites") ||
      inventory.reasons.includes("unmatched-source-scope") || !(inventory.counts.changedEvidence + inventory.counts.persisted)) return;
  const ready = new Set(sections.filter(s=>!tlsFamily(s.family) && s.rows.length &&
    (s.status==="observed-distribution-changed"||s.status==="comparable-distribution-unchanged")).map(s=>s.family));
  if (!ready.size) return;
  const sideA=sites(a), sideB=sites(b);
  const result=new Map<PolicyFamily,Map<string,SiteChange>>();
  for (const [key,x] of sideA) {
    const y=sideB.get(key);
    // Require the existing identity in addition to an exact unique coordinate,
    // never attach an application decision or export the identifier.
    if (!y || x.ambiguous || y.ambiguous || x.loc.id!==y.loc.id) continue;
    const first=projectProviderSite(x.algorithm,x.loc), second=projectProviderSite(y.algorithm,y.loc);
    const identity=(family:PolicyFamily, {value:_removed,...fact}:PolicyFact) => JSON.stringify([family,fact.provider,fact.operation,fact.context,fact.setting]);
    const secondByFact=new Map(second.map(({family,fact})=>[identity(family,fact),fact]));
    if (secondByFact.size!==second.length || new Set(first.map(({family,fact})=>identity(family,fact))).size!==first.length)
      continue;
    for (const {family,fact} of first) {
      if (!ready.has(family)) continue;
      const next=secondByFact.get(identity(family,fact));
      if (!next || fact.value===next.value || !validFact(family,fact) || !validFact(family,next)) continue;
      const {value:beforeValue,...descriptor}=fact;
      const change={...descriptor,beforeValue,afterValue:next.value,count:1};
      if (!result.has(family)) result.set(family,new Map());
      const familyResult=result.get(family)!;
      const sk=siteKey(change);
      const current=familyResult.get(sk);
      if (current) current.count++; else familyResult.set(sk,change);
    }
  }
  for (const section of sections) section.siteChanges=[...(result.get(section.family)??new Map()).entries()]
    .sort(([x],[y])=>ordinal(x,y)).map(([,site])=>site);
}

/** Call only with inputs from the existing inventory/restricted validator. */
export function comparePolicyDiff(previous:ComparisonInput,next:ComparisonInput):PolicyDiff {
  const inventory=compareReports(previous,next);
  const result=(sections:PolicySection[]):PolicyDiff=>({schemaVersion:"2.0",format:"quantumsafe-policy-diff",inventory,sections});
  if (previous.schemaVersion!=="1.13" || next.schemaVersion!=="1.13") {
    return result(policyFamilies.map(family=>({family,status:"insufficient-evidence",beforeCoverage:"unavailable",
      afterCoverage:"unavailable",rows:[],siteChanges:[]})));
  }
  const a=projections(previous), b=projections(next);
  let rowCount=0;
  const sections=policyFamilies.map((family):PolicySection=>{
    const common=scopeCompatible(previous,next,inventory,family);
    const aa=a.get(family)??missing(family), bb=b.get(family)??missing(family);
    const comparable=common && aa.coverage==="complete" && bb.coverage==="complete" &&
      sameFamilyCoverage(previous,next,family);
    const groupA=factMap(aa), groupB=factMap(bb);
    const keys=new Set([...groupA.keys(),...groupB.keys()]);
    if (keys.size>POLICY_DISTINCT_LIMIT || (rowCount+=keys.size)>POLICY_RESULT_LIMIT) throw new Error("policy distinct budget exceeded");
    const rows=[...keys].sort(ordinal).map(key=>{
      const before=groupA.get(key), after=groupB.get(key), fact=(before??after)!.fact;
      const oldCount=before?.count??0, newCount=after?.count??0;
      return {...fact,before:oldCount,after:newCount,delta:comparable ? newCount-oldCount : null};
    });
    const status=comparable
      ? (rows.some(row=>row.delta!==0) ? "observed-distribution-changed" : "comparable-distribution-unchanged")
      : aa.coverage!==bb.coverage || (common && aa.coverage==="complete" && bb.coverage==="complete") ? "coverage-changed" : "insufficient-evidence";
    return {family,status,beforeCoverage:aa.coverage,afterCoverage:bb.coverage,rows,siteChanges:[]};
  });
  siteDifferences(previous,next,sections,inventory);
  if (sections.some(s=>s.siteChanges.length>POLICY_DISTINCT_LIMIT) ||
      sections.reduce((n,s)=>n+s.siteChanges.length,rowCount)>POLICY_RESULT_LIMIT)
    throw new Error("policy result budget exceeded");
  return result(sections);
}

export function policyDiffText(diff:PolicyDiff):string {
  const out=["QuantumSafe static policy comparison (v2)",
    `Ordinary inventory: ${diff.inventory.before.observations} before, ${diff.inventory.after.observations} after (${diff.inventory.mode}).`];
  const changed=diff.sections.filter(s=>s.status==="observed-distribution-changed").length;
  const unresolved=diff.sections.filter(s=>s.status==="coverage-changed"||s.status==="insufficient-evidence").length;
  out.push(`${changed} policy distributions changed; ${unresolved} families have changed coverage or insufficient evidence.`);
  for (const section of diff.sections) {
    out.push(`${section.family}: ${section.status} (${section.beforeCoverage} before; ${section.afterCoverage} after).`);
    if (!section.rows.length) out.push(section.beforeCoverage==="unavailable" || section.afterCoverage==="unavailable"
      ? "  Policy facts unmeasured on at least one side." : "  No policy observations in the indicated scope.");
    for (const row of section.rows) {
      const before=section.beforeCoverage==="unavailable" ? "unmeasured" : String(row.before);
      const after=section.afterCoverage==="unavailable" ? "unmeasured" : String(row.after);
      const direction=row.delta===null ? ", no supported delta" : row.delta===0 ? ", unchanged count" : row.delta<0 ? ", decreased" : ", increased";
      out.push(`  ${row.provider} / ${row.operation} / ${row.context} / ${row.setting}=${row.value}: ${before} before, ${after} after${direction}.`);
    }
    for (const change of section.siteChanges)
      out.push(`  Matched source-bound sites: ${change.provider} / ${change.operation} / ${change.context} / ${change.setting}: ${change.beforeValue} before, ${change.afterValue} after (${change.count}).`);
  }
  out.push("Equal distributions may hide swaps between sites. Counts are not one-to-one transitions.",
    "Static evidence only. No remediation, runtime protection or decision transfer is implied.");
  return out.join("\n")+"\n";
}
