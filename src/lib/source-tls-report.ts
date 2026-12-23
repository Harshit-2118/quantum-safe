// Stateless contract shared by CLI and browser. No provider execution or network I/O.
export const TLS_SOURCE_CONSUMERS = [
  "python.ssl.context","python.ssl.wrap-socket","python.requests.request","python.requests.session",
  "python.httpx.request","python.httpx.client","python.urllib.urlopen","python.urllib.opener",
  "node.tls.connect","node.tls.context","node.https.request","node.https.get","node.https.agent",
  "node.tls.environment","node.https.global-agent",
] as const;
export const TLS_SOURCE_ROLES = ["client","server","unknown","configuration-only"] as const;
export const TLS_SOURCE_CONFIDENCE = ["high","conditional"] as const;
const versions = ["tls1","tls1.1","tls1.2","tls1.3","default","unknown"] as const;
export const TLS_SOURCE_SETTINGS = {
  "trust-chain":["enabled","disabled","default","custom-ca","optional","unknown"],
  "hostname-check":["enabled","disabled","default","custom","unknown"],
  "server-hostname":["present","omitted","unknown"],
  "min-version":versions, "max-version":versions,
  "ca-source":["custom","default","unknown"],
  "context":["supplied","default","unknown"],
  "agent":["supplied","default","unknown"],
  "environment-policy":["explicit-disable","explicit-enable","unknown"],
  "configuration-conflict":["present","unknown"],
} as const;
export const PROJECT_TLS_REASONS = ["local-missing","local-ambiguous","local-unsupported","parse-failure","graph-budget","cycle"] as const;
export const TLS_SOURCE_MODES = ["bounded","partial","not-inspected"] as const;
export const TLS_SOURCE_REASONS = ["input-omitted","input-budget","parser-not-enabled","analysis-failed","bounded-analysis","web-upload-only"] as const;
export const TLS_SOURCE_UNVERIFIED = {
  providerCapability:"not-assessed", observedNegotiation:"not-observed", hostnameValidation:"not-observed",
  certificateAttribution:"not-observed", deploymentProof:"not-observed", readinessCredit:"none",
} as const;
export const TLS_SOURCE_LIMIT = 2048;
// Bound work on pre-deduplication observations, even if every path is equivalent.
export const TLS_SOURCE_RAW_LIMIT = TLS_SOURCE_LIMIT * 2;
export type TlsSourceConsumer = typeof TLS_SOURCE_CONSUMERS[number];
type TlsSettingName = keyof typeof TLS_SOURCE_SETTINGS;
export type TlsSourceSetting = { [N in TlsSettingName]: {name:N; value:typeof TLS_SOURCE_SETTINGS[N][number]} }[TlsSettingName];
export type TlsSourceReason = typeof TLS_SOURCE_REASONS[number];
export type TlsSourcePoint = {line:number;column:number};
export type TlsSourceInvocation = TlsSourcePoint & {input?:number};
export type ProjectTlsReason = typeof PROJECT_TLS_REASONS[number];
export type TlsProjectLanguage = {members:number[];reasons:ProjectTlsReason[]};
export type TlsProjectGraph = {version:"tls-project-1";inputs:number;python:TlsProjectLanguage;node:TlsProjectLanguage};
/** Provider coordinates remain at the API; invocation coordinates name its outer explicit local call. */
export type TlsSourceObservation = TlsSourcePoint & {invocation?:TlsSourceInvocation; consumer:TlsSourceConsumer;
  role:typeof TLS_SOURCE_ROLES[number]; confidence:typeof TLS_SOURCE_CONFIDENCE[number]; settings:TlsSourceSetting[]};
export type TlsSourceSite = TlsSourceObservation & {input:number};
export type TlsLanguageScope = {mode:typeof TLS_SOURCE_MODES[number]; inputs:number; reasons:TlsSourceReason[]};
export const TLS_ADMISSION_COUNTS = ["discovered","eligible","admitted","parsed","analyzed",
  "unsupported","skipped","failed","notParsed","notAnalyzed"] as const;
export const TLS_ADMISSION_REASONS = TLS_SOURCE_REASONS.filter(reason=>reason!=="web-upload-only");
type TlsAdmissionCountKey = typeof TLS_ADMISSION_COUNTS[number];
/** Language-specific census. Not a count of all files in a repository. */
export type TlsAdmissionLanguage = Record<TlsAdmissionCountKey,number> & {reasons:TlsSourceReason[]};
export type TlsSourceAdmission = {version:"tls-admission-1";python:TlsAdmissionLanguage;node:TlsAdmissionLanguage};
export type TlsSourceReport = {
  version:"tls-source-1"; evidenceKind:"static-configuration"; scope:"local-project"|"web-upload";
  coverage:{python:TlsLanguageScope; node:TlsLanguageScope};
  boundaries:typeof TLS_SOURCE_UNVERIFIED; observations:TlsSourceSite[]; projectGraph?:TlsProjectGraph; admission?:TlsSourceAdmission;
};
export type TlsSourceRestricted = Omit<TlsSourceReport,"observations"|"projectGraph"> & {
  counts:{observations:number; explicitReview:number; unknownOrConditional:number},
};

const positive = (value:unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const unsigned = (value:unknown): value is number => value === 0 || positive(value);
const object = (value:unknown): value is Record<string,unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const has = <T>(options:readonly T[], value:unknown): value is T => options.includes(value as T);
const exact = (value:Record<string,unknown>, keys:readonly string[]) =>
  Object.keys(value).length === keys.length && keys.every(name=>Object.hasOwn(value,name));
const observationKeys = ["line","column","consumer","role","confidence","settings"] as const;
const settingOrder = Object.keys(TLS_SOURCE_SETTINGS);
const orderedSettings = (settings: TlsSourceSetting[]) => settings.map(({name,value})=>({name,value} as TlsSourceSetting))
  .sort((a,b) => settingOrder.indexOf(a.name) - settingOrder.indexOf(b.name));
const languageOf = (row: TlsSourceObservation): "python" | "node" =>
  row.consumer.startsWith("python.") ? "python" : "node";

const config = (consumer:TlsSourceConsumer) => [
  "python.ssl.context","python.requests.session","python.httpx.client","python.urllib.opener",
  "node.tls.context","node.https.agent","node.https.global-agent","node.tls.environment",
].includes(consumer);
export function readTlsSourceObservation(raw:unknown): TlsSourceObservation | undefined {
  if (!object(raw) || !exact(raw,Object.hasOwn(raw,"invocation") ? [...observationKeys,"invocation"] : observationKeys) ||
      !positive(raw.line) || !positive(raw.column) || !has(TLS_SOURCE_CONSUMERS,raw.consumer) ||
      !has(TLS_SOURCE_ROLES,raw.role) || !has(TLS_SOURCE_CONFIDENCE,raw.confidence) ||
      !Array.isArray(raw.settings) || raw.settings.length > Object.keys(TLS_SOURCE_SETTINGS).length) return;
  const consumer=raw.consumer, role=raw.role;
  let invocation: TlsSourceInvocation | undefined;
  if (Object.hasOwn(raw,"invocation")) {
    const point = raw.invocation;
    if (!object(point)) return;
    const crossFile = Object.hasOwn(point,"input");
    if (!exact(point,crossFile ? ["input","line","column"] : ["line","column"]) ||
      !positive(point.line) || !positive(point.column)) return;
    if (crossFile) {
      if (!positive(point.input)) return;
      invocation = {input:point.input,line:point.line,column:point.column};
    } else {
      if (point.line===raw.line && point.column===raw.column) return;
      invocation = {line:point.line,column:point.column};
    }
  }
  if (consumer === "python.urllib.opener" ? !["configuration-only","client"].includes(role) :
      config(consumer) ? role !== "configuration-only" : role === "configuration-only" ||
      (role !== "client" && consumer !== "python.ssl.wrap-socket")) return;
  const settings:TlsSourceSetting[]=[];
  const unique=new Set<string>();
  for (const item of raw.settings) {
    if (!object(item) || !exact(item,["name","value"]) || typeof item.name !== "string" ||
        !Object.hasOwn(TLS_SOURCE_SETTINGS,item.name) || unique.has(item.name)) return;
    const name=item.name as TlsSettingName;
    if (!has(TLS_SOURCE_SETTINGS[name] as readonly string[],item.value) ||
        (consumer === "node.tls.environment") !== (name === "environment-policy") ||
        (name === "agent" && !["node.https.request","node.https.get"].includes(consumer)) ||
        (name === "hostname-check" && item.value === "custom" && consumer.startsWith("python.")) ||
        ((role === "server" || consumer === "node.tls.context") &&
          (["trust-chain","hostname-check","server-hostname"] as string[]).includes(name)) ||
        (role === "unknown" && (name === "trust-chain" || name === "hostname-check") && item.value !== "unknown")) return;
    unique.add(name);
    settings.push({name,value:item.value} as TlsSourceSetting);
  }
  if (consumer === "node.tls.environment" && !unique.has("environment-policy")) return;
  return {line:raw.line,column:raw.column,consumer,role,confidence:raw.confidence,settings,
    ...(invocation ? {invocation} : {})};
}

export const tlsSourceSiteKey = (row:TlsSourceSite): string =>
  JSON.stringify([row.input,row.line,row.column,row.consumer,row.invocation?.input??0,row.invocation?.line??0,row.invocation?.column??0]);

function joinCompatibleProjectSettings(a:TlsSourceSite,b:TlsSourceSite): TlsSourceSite | undefined {
  if (a.role!==b.role) return;
  const left=new Map(a.settings.map(setting=>[setting.name,setting.value]));
  const right=new Map(b.settings.map(setting=>[setting.name,setting.value]));
  const names=new Set([...left.keys(),...right.keys()]);
  const settings=orderedSettings([...names].map(name=>{
    const value=left.get(name);
    return {name,value:value!==undefined && right.get(name)===value ? value : "unknown"} as TlsSourceSetting;
  }));
  const {input,...row}=a;
  const checked=readTlsSourceObservation({...row,settings,confidence:"conditional"});
  return checked && {...checked,input};
}

/** Producer-side join only. Wire ingress rejects duplicate identities. */
export function canonicalizeTlsSourceSites(rows: readonly TlsSourceSite[],
  {joinProjectConflicts=false}: {joinProjectConflicts?:boolean} = {}): {
  observations:TlsSourceSite[]; conflicts:{python:boolean;node:boolean}; limited:boolean;
} {
  const conflicts = {python:false,node:false};
  if (rows.length > TLS_SOURCE_RAW_LIMIT) return {observations:[],conflicts,limited:true};
  const buckets = new Map<string, {row:TlsSourceSite; payload:string; conflict:boolean}>();
  for (const candidate of rows) {
    const row = { ...candidate, settings:orderedSettings(candidate.settings) };
    const key = tlsSourceSiteKey(row);
    const payload = JSON.stringify([row.role,row.confidence,row.settings]);
    const prior = buckets.get(key);
    if (!prior) buckets.set(key,{row,payload,conflict:false});
    else if (prior.payload !== payload) {
      conflicts[languageOf(row)] = true;
      if (!prior.conflict) {
        const joined=joinProjectConflicts ? joinCompatibleProjectSettings(prior.row,row) : undefined;
        if (joined) prior.row=joined;
        else prior.conflict=true;
      }
    }
  }
  // Never expose conflicting policies as independent calls. Legacy analysis
  // withholds the bucket; the project lane may retain its supported common facts.
  const observations = Array.from(buckets.values()).filter(bucket=>!bucket.conflict).map(bucket=>bucket.row);
  observations.sort((a,b)=>a.input-b.input || a.line-b.line || a.column-b.column ||
    TLS_SOURCE_CONSUMERS.indexOf(a.consumer)-TLS_SOURCE_CONSUMERS.indexOf(b.consumer) ||
    (a.invocation?.input??0)-(b.invocation?.input??0) ||
    (a.invocation?.line??0)-(b.invocation?.line??0) || (a.invocation?.column??0)-(b.invocation?.column??0));
  return {observations:observations.slice(0,TLS_SOURCE_LIMIT),conflicts,limited:observations.length>TLS_SOURCE_LIMIT};
}

function readScope(raw:unknown):TlsLanguageScope | undefined {
  if (!object(raw) || !exact(raw,["mode","inputs","reasons"]) || !has(TLS_SOURCE_MODES,raw.mode) || !unsigned(raw.inputs) ||
      !Array.isArray(raw.reasons) || raw.reasons.length > TLS_SOURCE_REASONS.length ||
      !Array.from(raw.reasons).every(reason=>has(TLS_SOURCE_REASONS,reason)) ||
      new Set(raw.reasons).size !== raw.reasons.length || (raw.mode === "partial") !== (raw.reasons.length > 0) ||
      (raw.mode === "not-inspected") !== (raw.inputs === 0 && raw.reasons.length === 0)) return;
  return {mode:raw.mode,inputs:raw.inputs,reasons:[...raw.reasons] as TlsSourceReason[]};
}
function readProjectLanguage(raw:unknown, inputs:number, scope:TlsLanguageScope):TlsProjectLanguage | undefined {
  if (!object(raw) || !exact(raw,["members","reasons"]) || !Array.isArray(raw.members) ||
      raw.members.length !== scope.inputs || !Array.isArray(raw.reasons) || raw.reasons.length > PROJECT_TLS_REASONS.length ||
      (raw.reasons.length > 0 && scope.mode !== "partial")) return;
  const members:number[]=[];
  for (const member of raw.members) {
    if (!positive(member) || member>inputs || member<=(members.at(-1)??0)) return;
    members.push(member);
  }
  const reasons=new Set<ProjectTlsReason>();
  for (const reason of raw.reasons) {
    if (!has(PROJECT_TLS_REASONS,reason) || reasons.has(reason)) return;
    reasons.add(reason);
  }
  return {members,reasons:[...reasons]};
}

function readProjectGraph(raw:unknown, coverage:TlsSourceReport["coverage"]):TlsProjectGraph | undefined {
  if (!object(raw) || !exact(raw,["version","inputs","python","node"]) ||
      raw.version!=="tls-project-1" || !unsigned(raw.inputs)) return;
  const python=readProjectLanguage(raw.python,raw.inputs,coverage.python);
  const node=readProjectLanguage(raw.node,raw.inputs,coverage.node);
  if (!python || !node || python.members.some(input=>node.members.includes(input))) return;
  return {version:raw.version,inputs:raw.inputs,python,node};
}

function readAdmissionLanguage(raw:unknown, scope:TlsLanguageScope):TlsAdmissionLanguage | undefined {
  if (!object(raw) || !exact(raw,[...TLS_ADMISSION_COUNTS,"reasons"]) ||
      !TLS_ADMISSION_COUNTS.every(field=>unsigned(raw[field])) ||
      !Array.isArray(raw.reasons) || raw.reasons.length > TLS_ADMISSION_REASONS.length) return;
  const counts=Object.fromEntries(TLS_ADMISSION_COUNTS.map(field=>[field,raw[field]])) as Record<TlsAdmissionCountKey,number>;
  const {discovered,eligible,admitted,parsed,analyzed,unsupported,skipped,failed,notParsed,notAnalyzed}=counts;
  if (discovered!==eligible+unsupported || eligible!==admitted+skipped ||
      admitted!==parsed+failed+notParsed || parsed!==analyzed+notAnalyzed || admitted!==scope.inputs ||
      ((skipped>0 || failed>0 || notParsed>0 || notAnalyzed>0) &&
       (scope.mode!=="partial" || !raw.reasons.length))) return;
  // Admission reasons are a subset of scoped evidence reasons, not arbitrary text.
  const reasons=new Set<TlsSourceReason>();
  for (const reason of raw.reasons) {
    if (!has(TLS_ADMISSION_REASONS,reason) || !scope.reasons.includes(reason) || reasons.has(reason)) return;
    reasons.add(reason);
  }
  return {...counts,reasons:[...reasons]};
}

function readAdmission(raw:unknown,coverage:TlsSourceReport["coverage"]):TlsSourceAdmission | undefined {
  if (!object(raw) || !exact(raw,["version","python","node"]) || raw.version!=="tls-admission-1") return;
  const python=readAdmissionLanguage(raw.python,coverage.python), node=readAdmissionLanguage(raw.node,coverage.node);
  return python && node ? {version:raw.version,python,node} : undefined;
}

function readHeader(raw:Record<string,unknown>):Omit<TlsSourceReport,"observations"|"projectGraph"|"admission"> | undefined {
  if (raw.version !== "tls-source-1" || raw.evidenceKind !== "static-configuration" ||
      (raw.scope !== "local-project" && raw.scope !== "web-upload") || !object(raw.coverage) ||
      !exact(raw.coverage,["python","node"]) || !object(raw.boundaries)) return;
  const boundaries=raw.boundaries;
  if (!exact(boundaries,Object.keys(TLS_SOURCE_UNVERIFIED)) ||
      Object.entries(TLS_SOURCE_UNVERIFIED).some(([key,value])=>boundaries[key]!==value)) return;
  const python=readScope(raw.coverage.python), node=readScope(raw.coverage.node);
  if (!python || !node || python.inputs>128 || node.inputs>64 ||
      (raw.scope === "web-upload" && (python.mode !== "not-inspected" || node.inputs>32))) return;
  return {version:"tls-source-1",evidenceKind:"static-configuration",scope:raw.scope,coverage:{python,node},
    boundaries:{...TLS_SOURCE_UNVERIFIED}};
}
export function readTlsSourceReport(raw:unknown):TlsSourceReport | undefined {
  if (!object(raw) || !Array.isArray(raw.observations) || raw.observations.length > TLS_SOURCE_LIMIT) return;
  const keysInReport = ["version","evidenceKind","scope","coverage","boundaries","observations"];
  const hasProject = Object.hasOwn(raw,"projectGraph");
  const hasAdmission = Object.hasOwn(raw,"admission");
  if (!exact(raw,[...keysInReport,...(hasProject ? ["projectGraph"] : []),...(hasAdmission ? ["admission"] : [])])) return;
  const header=readHeader(raw);
  if (!header || ((hasProject || hasAdmission) && header.scope !== "local-project")) return;
  const projectGraph = hasProject ? readProjectGraph(raw.projectGraph,header.coverage) : undefined;
  const admission = hasAdmission ? readAdmission(raw.admission,header.coverage) : undefined;
  if ((hasProject && !projectGraph) || (hasAdmission && !admission)) return;
  const observations:TlsSourceSite[]=[];
  const keys=new Set<string>();
  const inputs={python:new Set<number>(),node:new Set<number>()};
  const membership = projectGraph && {python:new Set(projectGraph.python.members),node:new Set(projectGraph.node.members)};
  for (const entry of raw.observations) {
    if (!object(entry) || !positive(entry.input)) return;
    const {input,...row}=entry;
    const checked=readTlsSourceObservation(row);
    if (!checked) return;
    const site={...checked,input};
    const key=tlsSourceSiteKey(site);
    const language=languageOf(checked);
    const caller = checked.invocation?.input;
    if (!header.coverage[language].inputs || keys.has(key) || (membership && !membership[language].has(input)) ||
        (caller !== undefined && (!membership || caller===input || !membership[language].has(caller)))) return;
    keys.add(key);
    inputs[language].add(input);
    if (inputs[language].size>header.coverage[language].inputs) return;
    observations.push(site);
  }
  return {...header,observations,...(projectGraph ? {projectGraph} : {}),...(admission ? {admission} : {})};
}
export function readTlsSourceRestricted(raw:unknown):TlsSourceRestricted | undefined {
  if (!object(raw) || !object(raw.counts)) return;
  const hasAdmission=Object.hasOwn(raw,"admission");
  if (!exact(raw,["version","evidenceKind","scope","coverage","boundaries","counts",...(hasAdmission?["admission"]:[])])) return;
  const header=readHeader(raw);
  const { observations, explicitReview, unknownOrConditional }=raw.counts;
  if (!header || header.scope !== "local-project" || !exact(raw.counts,["observations","explicitReview","unknownOrConditional"]) ||
      !unsigned(observations) || !unsigned(explicitReview) || !unsigned(unknownOrConditional) ||
      observations>TLS_SOURCE_LIMIT || explicitReview>observations || unknownOrConditional>observations) return;
  const admission = hasAdmission ? readAdmission(raw.admission,header.coverage) : undefined;
  if (hasAdmission && !admission) return;
  return {...header,counts:{observations,explicitReview,unknownOrConditional},...(admission?{admission}:{})};
}
export function tlsSourceGuidance(row:TlsSourceObservation):string {
  if (row.role !== "server" && row.role !== "unknown" && row.settings.some(({name,value}) =>
      ((name === "trust-chain" || name === "hostname-check") && value === "disabled") ||
      (name === "environment-policy" && value === "explicit-disable")))
    return "Review explicit bypass configuration and ownership; separately validate trust chain and endpoint identity in the intended deployment.";
  if (row.settings.some(({name,value})=>name === "configuration-conflict" && value === "present"))
    return "Review conflicting settings and initialization order; this does not show the configuration was accepted.";
  if (row.settings.some(({name,value})=>name === "ca-source" && value === "custom" || name === "hostname-check" && value === "custom"))
    return "Review ownership and behavior of the custom trust or hostname checking configuration.";
  if (row.settings.some(({name})=>name === "min-version" || name === "max-version"))
    return "Check protocol compatibility and separately observe negotiation on the intended runtime.";
  return "Confirm the consumer, its effective settings, and trust ownership in the intended deployment.";
}
export function restrictTlsSource(source:TlsSourceReport):TlsSourceRestricted {
  const checked=readTlsSourceReport(source);
  if (!checked || checked.scope !== "local-project") throw new Error("Invalid static TLS metadata.");
  const {observations,projectGraph:_projectGraph,...header}=checked;
  return {...header,counts:{observations:observations.length,
    explicitReview:observations.filter(row=>tlsSourceGuidance(row).startsWith("Review explicit bypass")).length,
    unknownOrConditional:observations.filter(row=>row.role === "unknown" || row.confidence === "conditional" ||
      row.settings.some(setting=>setting.value === "unknown")).length}};
}
