import { TLS_ADMISSION_LIMITS, compareTlsPaths, fitsTlsAdmission, safePhysicalTlsPath, supportsProjectTlsFile,
  tlsAdmissionLanguage, type AdmissionLanguage } from "../src/lib/tls-project-admission";
import { TlsProjectGraph, canonicalTlsPath } from "../src/lib/tls-project-graph";
import { analyzeJavaScriptTls } from "../src/lib/javascript-tls";
import { checkedProjectReasons, pythonTlsObservations, type TlsProjectFailure } from "../src/lib/source-tls-analysis";
import { canonicalizeTlsSourceSites, readTlsSourceObservation, readTlsSourceReport, TLS_SOURCE_RAW_LIMIT, TLS_SOURCE_UNVERIFIED,
  tlsSourceGuidance, type TlsLanguageScope, type TlsSourceReport, type TlsSourceSite, type TlsSourceReason } from "../src/lib/source-tls-report";
import { assertPrivateSiteLookupAllowed, writePrivateSiteLookup, assertTlsPairLookupAllowed, writeTlsPairLookup } from "../src/lib/private-site-lookup";
import { loadActions, sourceAction, tlsAction, actionTemplate, type ActionRecord } from "../src/lib/migration-actions";
import { assertContract } from "../src/lib/report-contracts";
import { redactReport } from "../src/lib/redacted-report";
import { parseArgs } from "node:util";
import { constants as fsConstants } from "node:fs";
import { opendir, open, readdir, lstat, readFile, realpath } from "node:fs/promises";
import { writePrivateArtifact } from "../src/lib/private-atomic-writer.mjs";
import path from "node:path";
import { scanText, scanTextWithCoverage } from "../src/lib/scanner";
import {groupedPurposeAdvice,isUnsupportedSourceSyntax} from "../src/lib/closure-policy";
import { hasPotentialAesSource } from "../src/lib/aes-evidence";
import { hasNonScanLineBreak, logicalScanLines, MAX_SCAN_LINE_LENGTH } from "../src/lib/scan-lines";
import { detectPqcSignals } from "../src/lib/quantum-score";
import type { Finding } from "../src/lib/crypto-rules";
import { digest, gitProvenance, identifyFindings, identifyPrivateFindings, loadReviews, resolveFindingReview, ruleSetVersion, toolVersion, type EvidenceScope, type Review } from "../src/lib/cli-evidence";
import { pythonDeclarations, collectPython, validateSnapshot, type PythonSnapshot } from "../src/lib/python-inventory";
import { probeTLS, parseTarget, connectionReferences, isVerifiedHybridProbe, type ConnectionReference } from "../src/lib/tls-inventory";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "../src/lib/source-context";
import type { JavaScriptFlowSummary } from "../src/lib/javascript-flow";
import { annotateJavaScriptProject, type JavaScriptInput } from "../src/lib/javascript-project";
import { annotateScalableJavaScriptProject } from "../src/lib/javascript-scale-project";
import { ScaleAdmission, SCALE_LIMITS, safeScalePath, compareScalePaths, planScaleUnits } from "../src/lib/project-scale-plan.mjs";
import { makeScaleSummary, scaleLanguage } from "../src/lib/project-scale-report.mjs";
import { annotatePython, annotatePythonProject, annotatePythonScaleProject, PYTHON_CONTEXT_VERSION, type PythonFlowSummary, type PythonProjectSummary } from "../src/lib/python-source-context";

const HELP = [
  "Usage: npm run scan -- <project-folder> [options]",
  "--format text|json       Default text",
  "--output <file>          Save the inventory",
  "--exclude <name-or-path> Repeat to exclude a name or relative path",
  "--max-file-mb <number>   Default 2, maximum 32",
  "--fail-on high|critical Exit 1 when the threshold is met",
  "--help                  Show help",
  "--scale-project         Opt-in bounded dependency-closed project analysis (static scan only)",
  "--scale-summary         With --scale-project --format json, aggregate-only stdout coverage",
  "--source-tls-project    Follow supported local imports; requires --source-tls (local CLI only)",
  "--lookup-tls-pair <provider@caller>   Resolve one numeric cross-file evidence pair in a trusted terminal",
  "--source-tls            Bounded static TLS configuration (no connections); Python needs --python-syntax",
  "--lookup-private-site <qs1-id>  Resolve one fresh site on a trusted local terminal, no report",
  "--tls <https-origin>    Probe this endpoint (repeatable, maximum 8)",
  "--openssl <executable>  OpenSSL CLI (default openssl)",
  "--ca-file <file>        Trust bundle for certificate validation",
  "--tls-timeout-ms <ms>   Per-command timeout, 1000–30000 (default 10000)",
  "--actions <file>        Apply operator migration declarations",
  "--export-actions <file> Create an action template (new file only)",
  "--redact                Restricted JSON export; cannot combine with template/snapshot exports",
  "--reviews <file>        Apply saved review decisions",
  "--export-reviews <file> Create a review template (new file only)",
  "--python <executable>   Explicitly collect that local Python runtime",
  "--python-syntax <exe>   Explicitly parse Python source without executing it",
  "--environment-id <id>   Required label for runtime collection",
  "--python-snapshot <file> Import an existing runtime/package snapshot",
  "--export-python-snapshot <file> Save collected snapshot (new file only)",
  "Exit codes: 0 completed, 1 severity threshold met, 2 error or incomplete scan.",
  "Dependency, build, VCS, and credential paths are excluded. Symlinks are skipped.",
].join("\n") + "\n";
const EXCLUDED = new Set([
  ".git", ".svn", ".hg", "node_modules", ".next", ".nuxt", "dist", "build",
  "coverage", ".venv", "venv", "__pycache__", "vendor", "target", ".idea",
  ".env", ".npmrc", ".pypirc", ".netrc", ".aws", ".ssh", ".pytest_cache", ".ruff_cache",
]);
const EXTENSIONS = new Set([
  ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".java", ".go", ".cs",
  ".php", ".rb", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".kt", ".kts",
  ".swift", ".scala", ".sh", ".ps1", ".sql", ".yaml", ".yml", ".json", ".toml",
  ".xml", ".ini", ".conf", ".config", ".properties", ".gradle", ".tf", ".hcl",
  ".vue", ".svelte", ".html",
]);
const CONFIG_NAMES = new Set(["Dockerfile", "Makefile", "Gemfile", "sshd_config", "ssh_config", "CMakeLists.txt"]);
const LOCKFILES = new Set(["package-lock.json", "composer.lock", "bun.lock", "yarn.lock", "pnpm-lock.yaml"]);
type CoverageItem = { path: string; reason: string };
const normalized = (value: string) => value.split(path.sep).join("/");

async function main() {
  const { values, positionals, tokens } = parseArgs({
    tokens: true,
    allowPositionals: true,
    options: {
      help: { type: "boolean", short: "h" },
      format: { type: "string", default: "text" },
      output: { type: "string" },
      actions: { type: "string" },
      "export-actions": { type: "string" },
      redact: { type: "boolean" },
      reviews: { type: "string" },
      "export-reviews": { type: "string" },
      python: { type: "string" },
      "python-syntax": { type: "string" },
      "environment-id": { type: "string" },
      "python-snapshot": { type: "string" },
      "export-python-snapshot": { type: "string" },
      "source-tls": { type: "boolean" },
      "source-tls-project": { type: "boolean" },
      "scale-project": { type: "boolean" },
      "scale-summary": { type: "boolean" },
      "lookup-tls-pair": { type: "string" },
      "lookup-private-site": { type: "string" },
      tls: { type: "string", multiple: true, default: [] },
      openssl: { type: "string", default: "openssl" },
      "ca-file": { type: "string" },
      "tls-timeout-ms": { type: "string", default: "10000" },
      exclude: { type: "string", multiple: true, default: [] },
      "max-file-mb": { type: "string", default: "2" },
      "fail-on": { type: "string" },
    },
  });
  const lookup = values["lookup-private-site"];
  const pairLookup = values["lookup-tls-pair"];
  const projectTls = values["source-tls-project"] === true;
  const scaleProject = values["scale-project"] === true;
  const scaleSummary = values["scale-summary"] === true;
  if (scaleSummary && (!scaleProject || values.format !== "json" || values.output || values.redact ||
      values.actions || values.reviews || values["export-actions"] || values["export-reviews"] || values["export-python-snapshot"] || values["fail-on"])) {
    throw new Error("Scale summary is an aggregate-only stdout JSON scan.");
  }
  if (scaleProject && (values["source-tls"] || values["source-tls-project"] || values.tls!.length ||
      values.python || values["python-snapshot"] || pairLookup !== undefined)) {
    throw new Error("Scale mode supports offline static source scanning only.");
  }
  if (projectTls && !values["source-tls"]) throw new Error("--source-tls-project requires --source-tls.");
  if (pairLookup !== undefined && (!projectTls || lookup !== undefined)) throw new Error("TLS pair lookup needs only the local project TLS mode.");
  const selectedLookup = pairLookup === undefined ? "lookup-private-site" : "lookup-tls-pair";
  const lookupGuards = {stdinIsTTY:process.stdin.isTTY === true,stdoutIsTTY:process.stdout.isTTY === true,
    stderrIsTTY:process.stderr.isTTY === true,
    conflictingOptions:tokens.filter(t=>t.kind==="option" && t.name==="scale-project").length>1 || tokens.some(token=>token.kind === "option" &&
      ![selectedLookup,...(lookup !== undefined ? ["scale-project"] : []),"source-tls","source-tls-project","python-syntax","exclude","max-file-mb"].includes(token.name)) ||
      tokens.filter(token=>token.kind === "option" && token.name === selectedLookup).length !== 1,
    ci:["CI","GITHUB_ACTIONS","GITLAB_CI","TF_BUILD","BUILDKITE","TEAMCITY_VERSION","JENKINS_URL","CIRCLECI"]
      .some(name=>Object.hasOwn(process.env,name))};
  if (lookup !== undefined) assertPrivateSiteLookupAllowed(lookup,lookupGuards);
  if (pairLookup !== undefined) assertTlsPairLookupAllowed(pairLookup,lookupGuards);
  if (values["source-tls"] && (values.tls!.length || values.python || values["python-snapshot"] ||
      values["export-reviews"] || values["export-actions"] || values["export-python-snapshot"])) {
    throw new Error("Static TLS inventory cannot be combined with runtime evidence collection, imports or template exports.");
  }
  if (values.help) { process.stdout.write(HELP); return; }
  if (positionals.length !== 1) throw new Error("Provide one project folder. Use --help for usage.");
  if (!["text", "json"].includes(values.format!)) throw new Error("--format must be text or json.");
  if (values["fail-on"] && !["high", "critical"].includes(values["fail-on"])) {
    throw new Error("--fail-on must be high or critical.");
  }
  if (values.redact && (values.format !== "json" || values["export-actions"] || values["export-reviews"] || values["export-python-snapshot"])) throw new Error("--redact requires JSON and cannot be combined with private template or snapshot exports.");
  const maxMb = Number(values["max-file-mb"]);
  if (!Number.isFinite(maxMb) || maxMb <= 0 || maxMb > 32) throw new Error("--max-file-mb must be greater than 0 and at most 32.");
  const root = await realpath(positionals[0]);
  if (values.tls!.length > 8) throw new Error("At most 8 explicit TLS targets are supported.");
  values.tls!.forEach(parseTarget);
  const tlsTimeout = Number(values["tls-timeout-ms"]);
  if (!Number.isInteger(tlsTimeout) || tlsTimeout < 1000 || tlsTimeout > 30000) throw new Error("TLS timeout must be 1000–30000 milliseconds.");
  if (values.python && values["python-snapshot"]) throw new Error("Choose Python collection or snapshot import.");
  if (values.python && !values["environment-id"]?.trim()) throw new Error("--python requires --environment-id.");
  if (values["export-python-snapshot"] && !values.python) throw new Error("Snapshot export requires --python.");
  if (!(await lstat(root)).isDirectory()) throw new Error("The project path must be a directory.");
  const output = values.output ? path.resolve(values.output) : undefined;
  const reviewInput = values.reviews ? path.resolve(values.reviews) : undefined;
  const reviewOutput = values["export-reviews"] ? path.resolve(values["export-reviews"]) : undefined;
  const snapshotInput = values["python-snapshot"] ? path.resolve(values["python-snapshot"]) : undefined;
  const snapshotOutput = values["export-python-snapshot"] ? path.resolve(values["export-python-snapshot"]) : undefined;
  const actionInput = values.actions ? path.resolve(values.actions) : undefined;
  const actionOutput = values["export-actions"] ? path.resolve(values["export-actions"]) : undefined;
  const writePaths = [output, reviewOutput, snapshotOutput, actionOutput].filter((p): p is string => p !== undefined);
  // Guard explicitly consumed local files too, without resolving bare
  // executable names through PATH or changing source traversal.
  const explicitExecutable = (value: string | undefined) => value && /[\\/]/.test(value) ? path.resolve(value) : undefined;
  const inputPaths = [reviewInput, snapshotInput, actionInput,
    values["ca-file"] ? path.resolve(values["ca-file"]) : undefined,
    explicitExecutable(values.python), explicitExecutable(values["python-syntax"]), explicitExecutable(values.openssl),
  ].filter((p): p is string => p !== undefined);
  const pathKey = async (file: string, writable: boolean) => {
    try {
      let resolved: string;
      let identity: string | undefined;
      try {
        resolved = await realpath(file);
        const info = await lstat(resolved, { bigint: true });
        if (info.isFile() && info.ino.toString() !== "0") identity = info.dev.toString() + ":" + info.ino.toString();
      } catch (error) {
        if ((error as {code?: string})?.code !== "ENOENT") throw error;
        try { resolved = path.join(await realpath(path.dirname(file)), path.basename(file)); }
        catch (parentError) {
          // A nonexistent explicit interpreter/input is still passed to the
          // existing input/coverage validation. Do not make a missing input
          // parent an output-path failure, and never relax output parents.
          if (writable || (parentError as {code?: string})?.code !== "ENOENT") throw parentError;
          resolved = path.resolve(file);
        }
      }
      // Conservatively reject case/normalization aliases on every host:
      // absent names cannot be realpath-disambiguated on casefolding or
      // normalization-insensitive filesystems.
      return { name: resolved.normalize("NFC").toLowerCase(), resolved, identity };
    } catch {
      throw new Error("Report, review, action, and snapshot destinations must be valid local paths.");
    }
  };
  const writeKeys = await Promise.all(writePaths.map(file => pathKey(file, true)));
  const inputKeys = await Promise.all(inputPaths.map(file => pathKey(file, false)));
  const aliases = (a: typeof writeKeys[number], b: typeof writeKeys[number]) =>
    a.name === b.name || (a.identity !== undefined && a.identity === b.identity);
  if (writeKeys.some((file, index) => writeKeys.slice(0, index).some(other => aliases(file, other)) ||
    inputKeys.some(other => aliases(file, other)))) throw new Error("Report, review, action, and snapshot paths must differ; exports cannot overwrite inputs.");
  const projectIdentity = digest(root);
  const outputKey = output ? writeKeys[0] : undefined;
  const rootKey = root.normalize("NFC").toLowerCase();
  const withinRoot = (name: string) => name === rootKey || name.startsWith(rootKey.endsWith(path.sep) ? rootKey : rootKey + path.sep);
  const protectedProjectOutput = output && (withinRoot(output.normalize("NFC").toLowerCase()) || (outputKey && withinRoot(outputKey.name)));
  const projectOutputRefusal = () => new Error("Existing project files cannot be replaced with a report. Choose a new path or a private report directory outside the project; a validated prior JSON inventory may be replaced.");
  // Only inspect an explicitly selected existing in-project output, never
  // enumerate additional files. Existing arbitrary text or configuration
  // must not be mistaken for a prior scanner report.
  const validateProjectReportDestination = async () => {
    if (!output || !protectedProjectOutput) return;
    let initial;
    try { initial = await lstat(output, { bigint: true }); }
    catch (error) { if ((error as {code?: string})?.code === "ENOENT") return; throw projectOutputRefusal(); }
    const basename = path.basename(output).toLowerCase();
    const knownManifest = /^(?:package|package-lock|tsconfig(?:\..*)?|jsconfig|composer|deno|manifest|appsettings(?:\..*)?)\.json$/.test(basename);
    const limit = 16 * 1024 * 1024;
    if (!initial.isFile() || initial.isSymbolicLink() || initial.ino.toString() === "0" ||
      path.extname(basename) !== ".json" || knownManifest || Number(initial.size) > limit || Number(initial.size) < 1)
      throw projectOutputRefusal();
    const equal = (a: typeof initial, b: typeof initial) => a.dev === b.dev && a.ino === b.ino &&
      a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    try {
      if ((await realpath(output)).normalize("NFC").toLowerCase() !== output.normalize("NFC").toLowerCase()) throw projectOutputRefusal();
      const handle = await open(output, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
      try {
        const opened = await handle.stat({ bigint: true });
        if (!opened.isFile() || !equal(initial, opened)) throw projectOutputRefusal();
        const data = Buffer.alloc(Number(opened.size) + 1);
        let used = 0;
        while (used < data.length) {
          const {bytesRead} = await handle.read(data, used, data.length - used, used);
          if (!bytesRead) break;
          used += bytesRead;
        }
        if (used !== Number(opened.size) || !equal(initial, await handle.stat({ bigint: true })) ||
          !equal(initial, await lstat(output, { bigint: true }))) throw projectOutputRefusal();
        const old = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(0, used)));
        if (old?.format === "quantumsafe-redacted") assertContract("redacted", old);
        else {
          assertContract("inventory", old);
          if (old.provenance?.projectIdentity !== projectIdentity) throw projectOutputRefusal();
        }
      } finally { await handle.close(); }
    } catch { throw projectOutputRefusal(); }
  };
  await validateProjectReportDestination();
  const outputIdentityParts = outputKey?.identity?.split(":").map(Number);
  let outputAliasesProjectInput = false;
  const reviews = await loadReviews(reviewInput, projectIdentity);
  assertContract("reviews", reviews);
  const actions = await loadActions(actionInput, projectIdentity);
  const scaleAdmission = scaleProject ? new ScaleAdmission(root) : null;
  if(scaleAdmission) for(const file of [...writePaths,...inputPaths]) scaleAdmission.reserve(file);
  // The opt-in lane deliberately does not probe the project checkout.
  const gitBefore = scaleProject ? {status:"unknown",commit:null,dirty:null} : gitProvenance(root);
  const sourceFiles: { path: string; sha256: string }[] = [];
  if(scaleProject&&(values.exclude!.length>256||values.exclude!.reduce((n,x)=>n+Buffer.byteLength(x),0)>64*1024))throw new Error("Scale exclusion budget exceeded.");
  const exclusions = values.exclude!.map(item => item.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/$/, ""));
  if (exclusions.some(item => !item || item.startsWith("/") || item.split("/").includes(".."))) {
    throw new Error("--exclude accepts a name or a path relative to the project.");
  }
  const findings: (Finding & { evidenceHash: string; evidenceScope: EvidenceScope })[] = [];
  const skipped: CoverageItem[] = [];
  const errors: CoverageItem[] = [];
  const pqc: { path: string; signals: string[] }[] = [];
  const longLines: { path: string; count: number }[] = [];
  let scanned = 0;
  let bytesScanned = 0;
  const manifests: string[] = [];
  const declaredImages: { path: string; line: number; reference: string }[] = [];
  const references: ConnectionReference[] = [];
  const renderConfigs: string[] = [];
  const syntaxAnalysis: { path: string; status: string; flow?: JavaScriptFlowSummary & Partial<PythonFlowSummary> }[] = [];
  const aesPrivacyCandidates = new Set<string>();
  let aesPrivacyUndetermined = false;
  const canCarryAes = (file: string) => /\.(?:py|[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file);
  type ScaleTerminal = "graphAnalyzed"|"graphPartial"|"fileOnly"|"textOnly"|"skipped"|"unavailable";
  type ScaleRecord = {language:string;admitted:boolean;read:boolean;parsed:boolean;graphAdmitted:boolean;terminal:ScaleTerminal;reason?:string};
  const scaleRecords=new Map<string,ScaleRecord>();
  const scaleAllowedRequirements=new Set<string>();
  let scaleUncertain=false, scaleCoverageIncomplete=false, scaleLegacyPrivacy=false, scaleResultLimit=false, scaleSkippedDirectories=0;
  let scaleUnits=0,scaleWorkFiles=0,scaleWorkBytes=0;
  const scaleHelperReasons:Record<string,number>={};
  const scaleReason=(file:string,terminal:ScaleTerminal,reason:string,uncertain=false)=>{
    if(!scaleProject)return;
    const r=scaleRecords.get(file);
    if(r){r.terminal=terminal;r.reason=reason;}
    if(uncertain)scaleUncertain=true;
  };
  const addScaleReasons=(reasons:Record<string,number>)=>{
    for(const [key,value] of Object.entries(reasons??{})) if(Number.isSafeInteger(value)&&value>0)
      scaleHelperReasons[key]=(scaleHelperReasons[key]??0)+value;
  };
  // At most 4096 enriched results; no silent truncation on the opt-in lane.
  const recordFindings=(hits:Finding[],source:string)=>{
    if(!scaleProject){findings.push(...identifyFindings(hits,source));return;}
    const remaining=Math.max(0,4096-findings.length);
    if(hits.length>remaining){scaleResultLimit=true;scaleUncertain=true;}
    if(remaining) findings.push(...identifyFindings(hits.slice(0,remaining),source));
  };
  const pythonSources: { path: string; source: string; findings: Finding[] }[] = [];
  let pythonProject: PythonProjectSummary | null = null;
  let pythonSourceBytes = 0;
  let pythonProjectSizeLimit = false;
  const javascriptSources:JavaScriptInput[]=[];
  let javascriptBytes=0, javascriptLimit=false;
  const tlsLocalModules = new Set<string>();
  let tlsPythonEncountered = false, tlsPythonOmitted = false, tlsNodeOmitted = false;
  const discovered = {python:new Set<string>(),node:new Set<string>()};
  const unsupported = {python:new Set<string>(),node:new Set<string>()};
  const pythonUnavailable=new Set<string>();
  let inventoryWalkLimited=false, opaqueProjectTraversal=false, entriesRead=0, inventoryReadBytes=0,regexRetained=0;
  const regexOmitted={python:false,node:false,other:false};
  const readInputFlags=fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  const noteTlsOmission = (file:string) => {
    if (!values["source-tls"]) return;
    if (/\.py$/i.test(file)) { tlsPythonOmitted=true;tlsPythonEncountered=true; if(projectTls && safePhysicalTlsPath(file))pythonUnavailable.add(file); }
    if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file)) tlsNodeOmitted=true;
  };
  // In project mode cap both entry collection and bytes actually read, before
  // allocating file contents. Do not retain an order-dependent prefix from an
  // overflowing directory. Default non-project scans keep the historical walk.
  async function boundedEntries(directory:string,scaleDirectoryDepth=0) {
    if (scaleAdmission) return scaleAdmission.entries(directory,scaleDirectoryDepth);
    if (!projectTls) return readdir(directory,{withFileTypes:true});
    const entries: import("node:fs").Dirent[]=[];
    for await (const entry of await opendir(directory)) {
      if (entriesRead++>=TLS_ADMISSION_LIMITS.entries) {inventoryWalkLimited=true;return [];}
      entries.push(entry);
    }
    return entries;
  }
  async function boundedRead(file:string, limit:number) {
    if (scaleAdmission) return (await scaleAdmission.read(file,Math.floor(maxMb*1024*1024))) ?? undefined;
    if (!projectTls) return readFile(file);
    const handle=await open(file, readInputFlags);
    try {
      const stat=await handle.stat(),size=stat.size;
      if (!stat.isFile()) return;
      if (!Number.isSafeInteger(size) || size<0 || size>=limit) return;
      const bytes=Buffer.alloc(size+1);
      let offset=0;
      while(offset<bytes.length) {
        const {bytesRead}=await handle.read(bytes,offset,bytes.length-offset,offset);
        if (!bytesRead) break;
        offset+=bytesRead;
        inventoryReadBytes+=bytesRead;
      }
      return offset===size ? bytes.subarray(0,offset) : undefined;
    } finally {await handle.close();}
  }
  // Files beyond the ordinary 128-member Python project admit limit always
  // received isolated analysis. Batch only that same independent context in
  // contiguous order; no cross-spill import authority, project hash or TLS
  // admission is added. Keep the old single-file recovery for large members.
  const pythonSpill: {path:string;source:string;findings:Finding[]}[]=[];
  let spillBytes=0, spillFindings=0;
  async function flushPythonSpill() {
    if(!pythonSpill.length)return;
    const admitted=pythonSpill.splice(0);
    spillBytes=0;spillFindings=0;
    let results: Awaited<ReturnType<typeof annotatePythonProject>>["files"]|undefined;
    try {
      const batch=await annotatePythonProject(admitted,values["python-syntax"]!,true,false);
      if(batch.files.length===admitted.length && batch.files.every((file,i)=>file.path===admitted[i].path && file.source===admitted[i].source))results=batch.files;
    } catch { /* recover the same independent per-file path below */ }
    for(const [i,entry] of admitted.entries()) {
      try {
        const file=results?.[i]??await annotatePython(entry.source,values["python-syntax"]!,entry.findings,entry.path);
        syntaxAnalysis.push({path:entry.path,status:file.status,flow:file.flowSummary});
        findings.push(...identifyFindings(file.findings,entry.source));
      } catch {
        noteTlsOmission(entry.path);
        aesPrivacyUndetermined ||= canCarryAes(entry.path);
        errors.push({path:entry.path,reason:"File could not be inspected or read"});
      }
    }
  }
  function ordinaryPythonSpill(relative:string,content:string,omitted:number) {
    if(scaleProject || projectTls || !values["python-syntax"] || !/\.py$/i.test(relative) || omitted || hasNonScanLineBreak(content))return false;
    const size=Buffer.byteLength(content);
    return pythonProjectSizeLimit || pythonSources.length>=128 || size>1024*1024 || pythonSourceBytes+size>4*1024*1024;
  }
  async function visit(directory: string, depth=0): Promise<void> {
    if (projectTls && depth>TLS_ADMISSION_LIMITS.depth) {inventoryWalkLimited=true;return;}
    let entries;
    try { entries = await boundedEntries(directory,depth); }
    catch { errors.push({ path: normalized(path.relative(root, directory)) || ".", reason: "Directory could not be read" }); return; }
    entries.sort((a, b) => scaleProject ? compareScalePaths(a.name,b.name) : projectTls ? compareTlsPaths(a.name,b.name) : a.name.localeCompare(b.name, "en"));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = normalized(path.relative(root, absolute));
      const language=projectTls && !entry.isDirectory() ? tlsAdmissionLanguage(relative) : undefined;
      if(scaleProject&&!entry.isDirectory())scaleRecords.set(relative,{language:scaleLanguage(relative),admitted:false,read:false,parsed:false,graphAdmitted:false,terminal:"skipped"});
      if(scaleProject&&!safeScalePath(relative)){
        if(entry.isDirectory())scaleSkippedDirectories++;
        else scaleReason(relative,"skipped","unsafe-path",true);
        scaleAdmission!.note("unsafe-path");continue;
      }
      if (language) discovered[language].add(relative);
      if (values["source-tls"]) {
        const candidate=entry.name.match(/^(ssl|requests|httpx|urllib)(?:\..+)?$/)?.[1];
        if (candidate) tlsLocalModules.add(candidate);
      }
      if (EXCLUDED.has(entry.name) || entry.name.startsWith(".env.") || exclusions.some(item =>
        item === entry.name || relative === item || relative.startsWith(item + "/"))) {
        if (language && !entry.isDirectory()) noteTlsOmission(relative);
        if (projectTls && entry.isDirectory() && exclusions.some(item=>item===entry.name || item===relative)) {
          opaqueProjectTraversal=true;
        }
        if(scaleProject){
          const explicit=exclusions.some(item=>item===entry.name||relative===item||relative.startsWith(item+"/"));
          if(entry.isDirectory())scaleSkippedDirectories++;
          if(explicit&&(entry.isDirectory()||canCarryAes(relative)))scaleUncertain=true;
          scaleReason(relative,"skipped",explicit?"user-exclusion":"excluded");
        }
        skipped.push({ path: relative, reason: "Excluded" }); continue;
      }
      try {
        const stat = await lstat(absolute);
        if (stat.isSymbolicLink()) {
          if (values["source-tls"]) {noteTlsOmission(relative);tlsPythonOmitted=true;tlsNodeOmitted=true;}
          if (projectTls) opaqueProjectTraversal=true;
          scaleReason(relative,"skipped","symbolic-link",true);
          if(scaleAdmission)scaleAdmission.note("symbolic-link");
          skipped.push({path:relative,reason:"Symbolic link"});continue;
        }
        if (stat.isDirectory()) { if(scaleProject)scaleRecords.delete(relative); await visit(absolute,depth+1); continue; }
        if (!stat.isFile()) { if(language)noteTlsOmission(relative);scaleReason(relative,"skipped","special-file",canCarryAes(relative));skipped.push({ path: relative, reason: "Special file" }); continue; }
        if ([output, reviewInput, reviewOutput, snapshotInput, snapshotOutput, actionInput, actionOutput].includes(absolute) ||
            outputKey?.resolved === absolute) { if(language)noteTlsOmission(relative);scaleReason(relative,"skipped","reserved-output",canCarryAes(relative));skipped.push({ path: relative, reason: "Report, review, or snapshot file" }); continue; }
        // A replaceable report path outside the project may be a hardlink to
        // an admitted source. Compare only actual entries visited through the
        // existing authorized walk. Confirm numeric candidate matches with
        // exact bigint identity; do not enumerate excluded directories.
        if (outputIdentityParts && stat.dev === outputIdentityParts[0] && stat.ino === outputIdentityParts[1] &&
            (EXTENSIONS.has(path.extname(entry.name).toLowerCase()) || CONFIG_NAMES.has(entry.name) ||
              LOCKFILES.has(entry.name) || /^requirements(?:[-_.].*)?\.txt$/i.test(entry.name) || language === "node")) {
          try {
            const exact = await lstat(absolute, { bigint: true });
            if (!exact.isFile() || exact.dev.toString() + ":" + exact.ino.toString() === outputKey?.identity) {
              outputAliasesProjectInput = true;
              continue;
            }
          } catch {
            // A likely alias whose identity cannot be confirmed is not safe
            // to replace. Ordinary nonmatching files keep existing behavior.
            outputAliasesProjectInput = true;
            continue;
          }
        }
        if(scaleProject)scaleAllowedRequirements.add(relative);
        if (/^requirements(?:[-_.].*)?\.txt$/i.test(entry.name)) {
          manifests.push(relative);
          skipped.push({ path: relative, reason: "Handled by Python dependency collector" }); continue;
        }
        if (LOCKFILES.has(entry.name) || (!EXTENSIONS.has(path.extname(entry.name).toLowerCase()) && !CONFIG_NAMES.has(entry.name) && language!=="node")) {
          if (language) unsupported[language].add(relative);
          scaleReason(relative,"skipped","unsupported");
          skipped.push({ path: relative, reason: "Unsupported file or lockfile" }); continue;
        }
        if (values["source-tls"] && /\.py$/i.test(relative)) tlsPythonEncountered=true;
        if (stat.size > maxMb * 1024 * 1024) { noteTlsOmission(relative); aesPrivacyUndetermined ||= canCarryAes(relative);scaleReason(relative,"skipped","file-byte-limit",true); skipped.push({ path: relative, reason: "File size limit" }); continue; }
        if (projectTls && stat.size>=TLS_ADMISSION_LIMITS.inventoryBytes-inventoryReadBytes) {
          inventoryWalkLimited=true; noteTlsOmission(relative);
          skipped.push({path:relative,reason:"Project inventory byte limit"});continue;
        }
        if(scaleProject)scaleRecords.get(relative)!.admitted=true;
        const bytes = await boundedRead(absolute,Math.min(maxMb * 1024 * 1024 + 1,TLS_ADMISSION_LIMITS.inventoryBytes-inventoryReadBytes));
        if (!bytes) {noteTlsOmission(relative);scaleReason(relative,"unavailable","file-unreadable",true);errors.push({path:relative,reason:"File could not be inspected or read"});continue;}
        if(scaleProject)scaleRecords.get(relative)!.read=true;
        if (bytes.length > maxMb * 1024 * 1024) { noteTlsOmission(relative); aesPrivacyUndetermined ||= canCarryAes(relative); skipped.push({ path: relative, reason: "File size limit" }); continue; }
        if (bytes.includes(0)) { noteTlsOmission(relative); aesPrivacyUndetermined ||= canCarryAes(relative);scaleReason(relative,"skipped","invalid-encoding",true); skipped.push({ path: relative, reason: "Binary or UTF-16 input" }); continue; }
        let content;
        try { content = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
        catch { noteTlsOmission(relative); aesPrivacyUndetermined ||= canCarryAes(relative);scaleReason(relative,"skipped","invalid-encoding",true); skipped.push({ path: relative, reason: "Invalid UTF-8" }); continue; }
        const lines = logicalScanLines(content);
        let omitted = 0;
        const inspectedLines = lines.map(line => {
          if (line.length <= MAX_SCAN_LINE_LENGTH) return line;
          omitted++;
          return "";
        });
        const inspectedSource = omitted ? inspectedLines.join("\n") : content;
        if(!projectTls) {
          const refs=connectionReferences(inspectedSource,relative,scaleProject?Math.max(0,2048-references.length)+1:Infinity);
          if(scaleProject&&refs.length>Math.max(0,2048-references.length)){scaleResultLimit=true;scaleUncertain=true;references.push(...refs.slice(0,Math.max(0,2048-references.length)));}
          else references.push(...refs);
        }
        if (entry.name === "render.yaml" && /^\s*services:/m.test(inspectedSource)) renderConfigs.push(relative);
        if (entry.name === "Dockerfile") inspectedLines.forEach((line, index) => {
          const from = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i);
          if(from){
            if(scaleProject&&declaredImages.length>=2048){scaleResultLimit=true;scaleUncertain=true;}
            else declaredImages.push({ path: relative, line: index + 1, reference: from[1] });
          }
        });
        if (omitted) longLines.push({ path: relative, count: omitted });
        if (canCarryAes(relative) && (hasPotentialAesSource(content) || /\\(?:u[0-9a-f]{4}|u\{[0-9a-f]+\}|x[0-9a-f]{2})/i.test(content))) aesPrivacyCandidates.add(relative);
        let rawFindings:Finding[];
        if(projectTls || scaleProject) {
          const reviewed=scanTextWithCoverage(content,relative,Math.max(0,Math.min(TLS_ADMISSION_LIMITS.findingsPerFile,
            (scaleProject?4096:TLS_ADMISSION_LIMITS.findingsTotal)-regexRetained)));
          rawFindings=reviewed.findings;
          regexRetained+=rawFindings.length;
          if(reviewed.findingLimitReached) {regexOmitted[language??"other"]=true;if(scaleProject){scaleResultLimit=true;scaleUncertain=true;}}
        } else rawFindings=scanText(content,relative);
        const requestedSyntax = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(relative) ||
          (Boolean(values["python-syntax"]) && /\.py$/i.test(relative));
        if (omitted || hasNonScanLineBreak(content)) noteTlsOmission(relative);
        // Preserve the historical finding order in mixed-language projects.
        if(!ordinaryPythonSpill(relative,content,omitted))await flushPythonSpill();
        if(scaleProject) {
          const rec=scaleRecords.get(relative)!;
          const size=Buffer.byteLength(content);
          if(requestedSyntax){
            const py=/\.py$/i.test(relative);
            if(py ? pythonSources.length>=128||pythonSourceBytes+size>4*1024*1024||size>1024*1024 :
              javascriptSources.length>=64||javascriptBytes+size>4*1024*1024||size>1024*1024)scaleLegacyPrivacy=true;
          }
          if(requestedSyntax&&(omitted||hasNonScanLineBreak(content))){
            scaleReason(relative,"textOnly","line-limit",true);
            syntaxAnalysis.push({path:relative,status:omitted?"line-length-limit":"syntax-line-break-mismatch"});
            recordFindings(rawFindings,content);
          } else if(requestedSyntax && scaleAdmission!.retain(size)){
            rec.terminal="unavailable"; // remains so until validated worker result
            if(/\.py$/i.test(relative)){pythonSources.push({path:relative,source:content,findings:rawFindings});pythonSourceBytes+=size;}
            else {javascriptSources.push({path:relative,source:content,findings:rawFindings});javascriptBytes+=size;}
          } else {
            if(requestedSyntax){
              // No more semantic work beyond the global retain budget.
              scaleReason(relative,"textOnly","retention-limit",true);
              syntaxAnalysis.push({path:relative,status:"project-limit"});
            }else{
              // Python automatic and other languages retain historical lexical
              // inventory, without invoking a Python executable.
              const annotated=annotateSource(content,relative,rawFindings);
              syntaxAnalysis.push({path:relative,status:annotated.status,flow:annotated.flowSummary});
              rec.parsed=annotated.status==="parsed";
              rec.terminal=rec.parsed?"fileOnly":"textOnly";
              recordFindings(annotated.findings,content);
            }
            if(requestedSyntax)recordFindings(rawFindings,content);
          }
        } else if (projectTls && language && !safePhysicalTlsPath(relative)) {
          noteTlsOmission(relative);
          syntaxAnalysis.push({path:relative,status:"project-invalid-virtual-path"});
          findings.push(...identifyFindings(rawFindings,content));
        } else if (projectTls && language==="node" && !supportsProjectTlsFile(relative)) {
          unsupported.node.add(relative);
          syntaxAnalysis.push({path:relative,status:"project-declaration-only"});
          findings.push(...identifyFindings(rawFindings,content));
        } else if (requestedSyntax && (omitted || hasNonScanLineBreak(content))) {
          // Do not let the AST use omitted content or reorder regex coordinates
          // when the parser sees line separators differently from the scanner.
          syntaxAnalysis.push({ path: relative, status: omitted ? "line-length-limit" : "syntax-line-break-mismatch" });
          findings.push(...identifyFindings(rawFindings, content));
        } else if (values["python-syntax"] && /\.py$/i.test(relative)) {
          const size = Buffer.byteLength(content);
          if (projectTls ? !fitsTlsAdmission("python",pythonSources.length,pythonSourceBytes,size) :
              pythonProjectSizeLimit || pythonSources.length >= 128 || size > 1024 * 1024 || pythonSourceBytes + size > 4 * 1024 * 1024) {
            pythonProjectSizeLimit = true;
            if (projectTls) {
              noteTlsOmission(relative);
              syntaxAnalysis.push({path:relative,status:"project-limit"});
              findings.push(...identifyFindings(rawFindings,content));
            } else {
              if(size>1024*1024 || rawFindings.length>4096) {
                await flushPythonSpill();
                const annotated=await annotatePython(content,values["python-syntax"],rawFindings,relative);
                syntaxAnalysis.push({path:relative,status:annotated.status,flow:annotated.flowSummary});
                findings.push(...identifyFindings(annotated.findings,content));
              } else {
                if(pythonSpill.length>=64 || spillBytes+size>2*1024*1024 || spillFindings+rawFindings.length>4096)await flushPythonSpill();
                pythonSpill.push({path:relative,source:content,findings:rawFindings});
                spillBytes+=size;spillFindings+=rawFindings.length;
              }
            }
          } else {
            pythonSources.push({ path: relative, source: content, findings: rawFindings });
            pythonSourceBytes += size;
          }
        } else if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(relative)) {
          const size=Buffer.byteLength(content);
          if(projectTls ? !fitsTlsAdmission("node",javascriptSources.length,javascriptBytes,content.length) :
              javascriptSources.length>=64 || size>1024*1024 || javascriptBytes+size>4*1024*1024) {
            javascriptLimit=true;
            if(projectTls)noteTlsOmission(relative);
            const annotated=projectTls ? {findings:rawFindings,flowSummary:undefined} : annotateSource(content,relative,rawFindings);
            syntaxAnalysis.push({path:relative,status:"project-limit",flow:annotated.flowSummary});
            findings.push(...identifyFindings(annotated.findings,content));
          } else {
            javascriptSources.push({path:relative,source:content,findings:rawFindings});javascriptBytes+=projectTls ? content.length : size;
          }
        } else {
          const annotated = annotateSource(content, relative, rawFindings);
          syntaxAnalysis.push({ path: relative, status: annotated.status, flow: annotated.flowSummary });
          findings.push(...identifyFindings(annotated.findings, content));
        }
        sourceFiles.push({ path: relative, sha256: digest(content.replace(/\r\n/g, "\n")) });
        const signals = detectPqcSignals(inspectedSource);
        if (signals.length) pqc.push({ path: relative, signals });
        scanned++;
        bytesScanned += bytes.length;
      } catch {
        noteTlsOmission(relative);
        aesPrivacyUndetermined ||= canCarryAes(relative);
        scaleReason(relative,"unavailable","file-unreadable",true);
        errors.push({ path: relative, reason: "File could not be inspected or read" });
      }
    }
  }
  await visit(root);
  if (outputAliasesProjectInput) throw projectOutputRefusal();
  const excludedDeclaration=(relative:string)=>relative.split("/").some(part => EXCLUDED.has(part) || part.startsWith(".env.")) ||
      exclusions.some(item => relative === item || relative.startsWith(item + "/") || relative.split("/").includes(item));
  const scalePythonDependencies=scaleProject?await pythonDeclarations(root,manifests,Math.floor(maxMb*1024*1024),excludedDeclaration,{
    allowed:(file)=>scaleAllowedRequirements.has(normalized(path.relative(root,file))),
    read:async(file,maxBytes)=>{
      const rel=normalized(path.relative(root,file));const rec=scaleRecords.get(rel);
      if(!rec||!scaleAllowedRequirements.has(rel))return null;
      rec.admitted=true;
      const data=await scaleAdmission!.read(file,Math.floor(maxBytes));
      if(data){rec.read=true;if(rec.terminal==="skipped"){rec.terminal="textOnly";rec.reason="text-only";}}
      return data;
    },maxRecords:4096
  }):null;
  if(scalePythonDependencies?.issues.length){scaleUncertain=true;scaleHelperReasons["requirements-limit"]=scalePythonDependencies.issues.length;}
  await flushPythonSpill();
  if(scaleProject){
    // Check whole retained namespace (even small and mixed-language projects)
    // for portable path/prefix ambiguity before any semantic worker sees it.
    const pathOnly=planScaleUnits([...pythonSources,...javascriptSources].map(f=>({path:f.path,bytes:Buffer.byteLength(f.source),dependencies:[]})),{maxFiles:128,maxBytes:4*1024*1024});
    const aliases=pathOnly.fallback.filter(f=>f.reason==="ambiguous-path"||f.reason==="unsafe-path");
    if(aliases.length){scaleUncertain=true;scaleHelperReasons["ambiguous-path"]=aliases.length;}
    const scopeIncomplete=scaleUncertain||Boolean(scaleAdmission!.diagnostics.limited);
    const update=(file:any,admitted:boolean,graph:boolean,fileOnly=false,graphPartial=false)=>{
      if((graph||graphPartial)&&file.status!=="parsed")throw new Error("Invalid scalability graph result.");

      const rec=scaleRecords.get(file.path);
      if(!rec)throw new Error("Scalability worker result outside admitted scope.");
      rec.parsed=file.status==="parsed"||fileOnly;rec.graphAdmitted=admitted;
      rec.terminal=graph&&rec.parsed?"graphAnalyzed":graphPartial&&rec.parsed?"graphPartial":rec.parsed?"fileOnly":"unavailable";
      if(rec.terminal!=="graphAnalyzed")rec.reason=rec.terminal==="graphPartial"?"graph-partial":rec.parsed?"dependency-or-worker-fallback":"worker-incomplete";
      syntaxAnalysis.push({path:file.path,status:file.status,flow:file.flowSummary});
    };
    if(javascriptSources.length){
      const project=annotateScalableJavaScriptProject(javascriptSources,scopeIncomplete);
      const admitted=new Set(project.scope.graphAdmittedPaths),graph=new Set(project.scope.graphPaths),fallback=new Set(project.scope.fallbackPaths),partial=new Set(project.scope.graphPartialPaths);
      const byPath=new Map(javascriptSources.map(x=>[x.path,x]));
      if(project.files.length!==byPath.size||new Set(project.files.map(f=>f.path)).size!==byPath.size||
         [...admitted,...graph,...fallback,...partial].some(p=>!byPath.has(p))||graph.size!==project.scope.graphPaths.length||
         admitted.size!==project.scope.graphAdmittedPaths.length||fallback.size!==project.scope.fallbackPaths.length||partial.size!==project.scope.graphPartialPaths.length||
         [...graph].some(p=>!admitted.has(p)||fallback.has(p)||partial.has(p))||[...partial].some(p=>!admitted.has(p)||fallback.has(p)))throw new Error("Invalid scalability result membership.");
      for(const f of project.files){const source=byPath.get(f.path);if(!source)throw new Error("Scalability worker result outside admitted scope.");update(f,admitted.has(f.path),graph.has(f.path),fallback.has(f.path),partial.has(f.path));recordFindings(f.findings,source.source);}
      scaleUnits+=project.scope.units;scaleWorkFiles+=project.scope.workFiles;scaleWorkBytes+=project.scope.workBytes;addScaleReasons(project.scope.reasonCounts);
      scaleCoverageIncomplete ||= project.scope.incomplete;
      scaleUncertain ||= project.scope.incomplete&&!project.scope.legacyExact;
    }
    if(values["python-syntax"]&&pythonSources.length){
      const project=await annotatePythonScaleProject(pythonSources,values["python-syntax"],scopeIncomplete);
      pythonProject=project.summary;
      const byPath=new Map(pythonSources.map(x=>[x.path,x]));
      if(project.files.length!==byPath.size||new Set(project.files.map(f=>f.path)).size!==byPath.size)throw new Error("Invalid scalability result membership.");
      for(const f of project.files){if(byPath.get(f.path)?.source!==f.source)throw new Error("Invalid scalability source identity.");update(f,f.graphAdmitted,f.scaleState==="graph-analyzed",f.scaleState==="file-only",f.scaleState==="graph-partial");recordFindings(f.findings,f.source);}
      scaleUnits+=project.coverage.units;scaleWorkFiles+=project.coverage.workFiles;scaleWorkBytes+=project.coverage.workBytes;addScaleReasons(project.coverage.reasons);
      const uncertain=project.coverage.incomplete||project.coverage.fileOnly>0||project.coverage.unavailable>0;
      scaleCoverageIncomplete ||= uncertain;
      scaleUncertain ||= uncertain&&!project.coverage.legacyExact;
    }
    syntaxAnalysis.sort((a,b)=>compareScalePaths(a.path,b.path));
    if(scaleAdmission!.diagnostics.limited)scaleUncertain=true;
    // Ignore the old count cap only for coverage completeness, never privacy.
    if(scaleLegacyPrivacy)scaleHelperReasons["legacy-privacy-retained"]=1;
    if(scaleResultLimit)scaleHelperReasons["result-limit"]=1;
    if(scaleLegacyPrivacy||scaleUncertain||scaleResultLimit)aesPrivacyUndetermined=true;
  } else if(javascriptSources.length) {
    const project=annotateJavaScriptProject(javascriptSources,javascriptLimit);
    for(const file of project.files) {
      syntaxAnalysis.push({path:file.path,status:file.status,flow:file.flowSummary});
      findings.push(...identifyFindings(file.findings,javascriptSources.find(source=>source.path===file.path)!.source));
    }
    syntaxAnalysis.sort((a,b)=>a.path.localeCompare(b.path,"en"));
  }
  if (!scaleProject && values["python-syntax"]) {
    const project = await annotatePythonProject(pythonSources, values["python-syntax"], pythonProjectSizeLimit || (projectTls && (tlsPythonOmitted || inventoryWalkLimited || opaqueProjectTraversal)),projectTls);
    pythonProject = project.summary;
    for (const file of project.files) {
      syntaxAnalysis.push({ path: file.path, status: file.status, flow: file.flowSummary });
      findings.push(...identifyFindings(file.findings, file.source));
    }
    syntaxAnalysis.sort((a, b) => a.path.localeCompare(b.path, "en"));
  }
  // A helper or configuration can supply material without naming AES, even
  // across language boundaries. A single gate protects the local scan scope
  // until a sound dependency boundary is available.
  for (const finding of findings) if (finding.dataFlow?.aes) aesPrivacyCandidates.add(finding.file);
  aesPrivacyUndetermined ||= syntaxAnalysis.some(file => canCarryAes(file.path) && file.status !== "parsed" &&
    (!/\.py$/i.test(file.path) || Boolean(values["python-syntax"])));
  aesPrivacyUndetermined ||= pythonProject !== null && pythonProject.status !== "parsed";
  const protectSourceScope = values["source-tls"] === true || aesPrivacyCandidates.size > 0 || aesPrivacyUndetermined;
  const opaquePaths = new Map<string, string>();
  if (protectSourceScope) {
    const paths = [...new Set([...sourceFiles, ...syntaxAnalysis, ...skipped, ...errors, ...longLines].map(item => item.path))];
    paths.sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
    for (const file of paths) opaquePaths.set(file, "file-" + String(opaquePaths.size + 1).padStart(4, "0"));
  }
  const reportPath = (file: string): string => {
    if (!protectSourceScope) return file;
    let label = opaquePaths.get(file);
    if (!label) {
      label = "file-" + String(opaquePaths.size + 1).padStart(4, "0");
      opaquePaths.set(file, label);
    }
    return label;
  };

  let sourceTls: TlsSourceReport | undefined;
  if (values["source-tls"]) {
    const pyReasons=new Set<TlsSourceReason>(), nodeReasons=new Set<TlsSourceReason>();
    if (inventoryWalkLimited || regexOmitted.other) {pyReasons.add("input-budget");nodeReasons.add("input-budget");}
    if (regexOmitted.python) pyReasons.add("input-budget");
    if (regexOmitted.node) nodeReasons.add("input-budget");
    if (errors.length || opaqueProjectTraversal) {pyReasons.add("input-omitted");nodeReasons.add("input-omitted");}
    if (tlsPythonOmitted) pyReasons.add("input-omitted");
    if (tlsNodeOmitted) nodeReasons.add("input-omitted");
    if (pythonProjectSizeLimit) pyReasons.add("input-budget");
    if (javascriptLimit) nodeReasons.add("input-budget");
    if (tlsPythonEncountered && !values["python-syntax"]) pyReasons.add("parser-not-enabled");
    const projectReasons={python:new Set<TlsProjectFailure>(),node:new Set<TlsProjectFailure>()};
    const ordinal=(file:string)=>Number(reportPath(file).slice(5));
    const tlsRows:TlsSourceSite[]=[];
    const inspected={python:new Set<string>(),node:new Set<string>()};
    const nodeAccounting=new Map<string,{parsed:boolean;analyzed:boolean;failed?:true}>();
    const add = (rows:readonly {file:string;callerFile?:string;invocation?:{line:number;column:number}}[],
      accepted:ReadonlyMap<string,string|null>,reasons:Set<TlsSourceReason>,language:"python."|"node.") => {
      if (rows.length+tlsRows.length> TLS_SOURCE_RAW_LIMIT) {reasons.add("input-budget");return false;}
      const safe:TlsSourceSite[]=[];
      for (const {file,callerFile,...raw} of rows) {
        const point=raw.invocation;
        const provider=accepted.get(file);
        const caller=callerFile===undefined ? undefined : accepted.get(callerFile);
        if ((point && Object.hasOwn(point,"input")) || !provider || !opaquePaths.has(provider) ||
            (callerFile!==undefined && (!projectTls || !point || !caller || caller===provider || !opaquePaths.has(caller)))) {
          reasons.add("analysis-failed");
          return false;
        }
        const row=readTlsSourceObservation(caller ? {...raw,invocation:{...point,input:ordinal(caller)}} : raw);
        if (!row || !row.consumer.startsWith(language)) {reasons.add("analysis-failed");return false;}
        safe.push({...row,input:ordinal(provider)});
      }
      tlsRows.push(...safe);
      return true;
    };
    if (javascriptSources.length) {
      try {
        const graph=projectTls && !inventoryWalkLimited && !opaqueProjectTraversal && !tlsNodeOmitted && !errors.length
          ? new TlsProjectGraph(javascriptSources.map(source=>source.path)) : undefined;
        if (projectTls && !graph) projectReasons.node.add(inventoryWalkLimited || javascriptLimit ? "graph-budget" : "local-unsupported");
        const result=analyzeJavaScriptTls(javascriptSources,{
          ...(graph ? {project:graph} : {}),
          ...(projectTls ? {onFile:(status: {path:string;parsed:boolean;analyzed:boolean;failed?:true})=>{
            nodeAccounting.set(status.path,status);
          }} : {}),
        });
        if (result.limited) nodeReasons.add("bounded-analysis");
        if (projectTls) for (const reason of checkedProjectReasons(result.projectReasons)) projectReasons.node.add(reason);
        const accepted=new Map<string,string|null>();
        for (const source of javascriptSources) {
          const key=graph ? canonicalTlsPath(source.path) : source.path;
          if (key) accepted.set(key,accepted.has(key) ? null : source.path);
        }
        if (add(result.observations,accepted,nodeReasons,"node."))
          for (const [key,status] of nodeAccounting) {
            const canonical=graph ? canonicalTlsPath(key) : key;
            const file=canonical ? accepted.get(canonical) : undefined;
            if (file && status.analyzed) inspected.node.add(file);
          }
      } catch { nodeReasons.add("analysis-failed"); }
    }
    if (values["python-syntax"] && pythonSources.length) {
      try {
        const unavailable=projectTls ? [...pythonUnavailable].sort(compareTlsPaths) : [];
        const useGraph=projectTls && !inventoryWalkLimited && !opaqueProjectTraversal && !errors.length && unavailable.length<=256;
        if (projectTls && !useGraph) projectReasons.python.add(inventoryWalkLimited || unavailable.length>256
          ? "graph-budget" : "local-unsupported");
        // Unknown directory contents could include a local lookalike. In that
        // case fail closed for known name-based providers during direct fallback.
        const localModules=inventoryWalkLimited || errors.length
          ? ["ssl","requests","httpx","urllib"] : [...tlsLocalModules].sort(compareTlsPaths);
        const result=await pythonTlsObservations(pythonSources.map(({path,source})=>({path,source})),localModules,
          values["python-syntax"],useGraph,useGraph ? unavailable : [],projectTls);
        if (projectTls) for (const reason of result.projectReasons) projectReasons.python.add(reason);
        if (result.limited) pyReasons.add("bounded-analysis");
        if (result.inputBudget) pyReasons.add("input-budget");
        if(add(result.observations,new Map(pythonSources.map(source=>[source.path,source.path])),pyReasons,"python."))
          for (const file of result.inspected) inspected.python.add(file);
      } catch { pyReasons.add("analysis-failed"); }
    }
    const {observations,conflicts,limited}=canonicalizeTlsSourceSites(tlsRows,{joinProjectConflicts:projectTls});
    if (conflicts.python) pyReasons.add("bounded-analysis");
    if (conflicts.node) nodeReasons.add("bounded-analysis");
    if (limited) {
      if (pythonSources.length) pyReasons.add("input-budget");
      if (javascriptSources.length) nodeReasons.add("input-budget");
    }
    if (projectReasons.python.size) pyReasons.add("bounded-analysis");
    if (projectReasons.node.size) nodeReasons.add("bounded-analysis");
    const projectMembers=(sources:readonly {path:string}[])=>sources.map(row=>ordinal(row.path)).sort((a,b)=>a-b);
    const scope = (inputs:number,reasons:Set<TlsSourceReason>):TlsLanguageScope=>
      ({inputs,mode:reasons.size ? "partial" : inputs ? "bounded" : "not-inspected",reasons:[...reasons]});
    const statusByFile=new Map(syntaxAnalysis.map(file=>[file.path,file.status]));
    const ledger=(language:AdmissionLanguage,sources:readonly {path:string}[],reasons:Set<TlsSourceReason>)=>{
      const found=discovered[language].size,notSupported=unsupported[language].size;
      const eligible=found-notSupported,admitted=sources.length,skipped=eligible-admitted;
      let failed=0,parsed=0,analyzed=0;
      for(const {path:file} of sources) {
        const status=statusByFile.get(file);
        const accounting=language==="node" ? nodeAccounting.get(file) : undefined;
        if(accounting?.failed || status==="parse-error" || status==="syntax-error") failed++;
        else if(accounting?.parsed || status==="parsed") {parsed++;if(inspected[language].has(file)) analyzed++;}
      }
      const notParsed=admitted-failed-parsed,notAnalyzed=parsed-analyzed;
      if (skipped && !reasons.size) reasons.add("input-omitted");
      if ((failed || notParsed || notAnalyzed) && !reasons.size) reasons.add("bounded-analysis");
      return {discovered:found,eligible,admitted,parsed,analyzed,unsupported:notSupported,skipped,failed,notParsed,notAnalyzed,
        reasons:[...reasons].sort()};
    };
    const admission=projectTls ? {version:"tls-admission-1" as const,python:ledger("python",pythonSources,pyReasons),
      node:ledger("node",javascriptSources,nodeReasons)} : undefined;
    sourceTls={version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
      coverage:{python:scope(pythonSources.length,pyReasons),node:scope(javascriptSources.length,nodeReasons)},
      boundaries:TLS_SOURCE_UNVERIFIED,observations,...(admission ? {admission} : {}),...(projectTls ? {projectGraph:{
        version:"tls-project-1" as const, inputs:opaquePaths.size,
        python:{members:projectMembers(pythonSources),reasons:[...projectReasons.python].sort()},
        node:{members:projectMembers(javascriptSources),reasons:[...projectReasons.node].sort()},
      }} : {})};
    if (!readTlsSourceReport(sourceTls)) throw new Error("Static TLS evidence contract failed.");
  }
  const historyNote = "Historical detail withheld";
  const reportReview = (record: Review | null) => record && protectSourceScope
    ? {...record, reviewer:historyNote, reason:historyNote} : record;
  const reportAction = (record: ActionRecord | null) => record && protectSourceScope
    ? {...record, owner:historyNote, reason:historyNote, updatedBy:historyNote, plan:record.plan ? {
      supportedVersions:[historyNote], prerequisites:[historyNote], proposedChange:historyNote,
      compatibilityTests:[historyNote], rollback:[historyNote], verificationCommands:[historyNote],
      dataSensitivity:historyNote, retentionAssumptions:historyNote,
    } : null} : record;
  if (protectSourceScope) {
    const disclosed = identifyPrivateFindings(findings, reportPath);
    for (let index = 0; index < findings.length; index++) findings[index] = disclosed[index];
  }
  const disclosedReferences = protectSourceScope ? [] : references;
  const disclosedPqc = protectSourceScope ? [] : pqc;
  const disclosedSources = protectSourceScope ? [] : sourceFiles;
  const privateCounters = (flow: Pick<PythonFlowSummary, "resolvedCalls" | "unresolvedCalls" | "interproceduralCalls" | "skippedCalls" | "limitReached">) => ({
    resolvedCalls: flow.resolvedCalls, unresolvedCalls: flow.unresolvedCalls,
    interproceduralCalls: flow.interproceduralCalls, skippedCalls: flow.skippedCalls, limitReached: flow.limitReached,
  });
  const reportedSyntax = protectSourceScope ? syntaxAnalysis.map(file => {
    if (!file.flow) return { ...file, path: reportPath(file.path) };
    const project = file.flow.project;
    return { ...file, path: reportPath(file.path), flow: { ...privateCounters(file.flow),
      dynamicImports: [], dynamicDispatch: [], classDefinitions: [], methodResolution: [], superResolution: [],
      ...(project ? {project:{ modules:project.modules, incomplete:project.incomplete, hash:null,
        countersScope:"Project source details withheld", issues:project.issues.map(issue => ({path:reportPath(issue.path),module:"",reason:"Source detail withheld"})),
        ...(project.aggregate ? {aggregate:privateCounters(project.aggregate)} : {}) }} : {}) } };
  }) : syntaxAnalysis;
  const reportedPythonProject = protectSourceScope && pythonProject
    ? { ...privateCounters(pythonProject), status:pythonProject.status, modules:pythonProject.modules,
        dynamicImports: [], dynamicDispatch: [], classDefinitions: [], methodResolution: [], superResolution: [],
        projectHash: null, imports: [], issues: pythonProject.issues.map(issue => ({ path: reportPath(issue.path), reason: "Source detail withheld" })) }
    : pythonProject;
  const tlsProbes: Awaited<ReturnType<typeof probeTLS>>[] = [];
  for (const target of [...new Set(values.tls!)]) {
    tlsProbes.push(await probeTLS(target, values.openssl!, values["ca-file"] ? path.resolve(values["ca-file"]) : undefined, tlsTimeout));
  }
  const tlsIncomplete = tlsProbes.some(probe => !["validated", "protocol-rejected"].includes(probe.baseline.outcome) ||
    !["validated", "protocol-rejected"].includes(probe.hybrid.outcome));
  const connectionMap = {
    references: disclosedReferences.map(reference => ({ ...reference, evidenceStatus: "source-declared", configurationOwner: "unknown",
      dataTypes: "requires application review", runtimeUse: "unverified" })),
    publicEndpoints: tlsProbes.map(probe => ({ origin: probe.target.origin, source: "explicit probe client",
      destination: probe.target.host, evidenceStatus: "observed", configurationOwner: !protectSourceScope && renderConfigs.length ? "hosting edge inferred from Render configuration" : "unknown",
      transport: probe.baseline.protocol, certificateValidation: probe.baseline.certificateValidation,
      verifiedHybridKeyExchange: isVerifiedHybridProbe(probe), dataTypes: "requires application review" })),
    providerHops: (protectSourceScope ? [] : renderConfigs).map(config => ({ source: "Render edge", destination: "application",
      transport: "HTTP per provider documentation", evidenceStatus: "inferred from configuration and provider documentation",
      configurationOwner: "hosting provider", dataTypes: "application requests", evidence: config,
      reference: "https://render.com/docs/web-services", runtimeUse: "deployment association requires confirmation" })),
    limitations: "URL references can be examples, tests, or disabled features. Relative requests, redirects, and dynamic destinations need review. No discovered endpoint is probed automatically.",
  };
  const pythonDependencies = scalePythonDependencies ?? await pythonDeclarations(root, manifests, maxMb * 1024 * 1024, excludedDeclaration);
  let pythonRuntime: { source: "imported" | "collected"; snapshot: PythonSnapshot } | null = null;
  let runtimeError: string | null = null;
  try {
    if (snapshotInput) pythonRuntime = { source: "imported" as const, snapshot: validateSnapshot(JSON.parse(await readFile(snapshotInput, "utf8"))) };
    if (values.python) pythonRuntime = { source: "collected" as const, snapshot: await collectPython(values.python, values["environment-id"]!, "local", null) };
  } catch {
    runtimeError = "Python runtime collection or snapshot validation failed. Check the executable or snapshot schema.";
  }
  const reportedDependencies = protectSourceScope ? {declarations:[],files:[],issues:[]} : pythonDependencies;
  const gitAfter = scaleProject ? {status:"unknown",commit:null,dirty:null} : gitProvenance(root);
  if (JSON.stringify(gitBefore) !== JSON.stringify(gitAfter)) errors.push({ path: ".", reason: "Git state changed during scan" });
  const records = new Map(reviews.records.map(record => [record.findingId, record]));
  const currentIds = new Set(findings.map(finding => finding.id));
  const reviewFor = (finding: typeof findings[number]) => resolveFindingReview(finding, records.get(finding.id));
  const actionRecords = new Map(actions.records.map(record => [record.actionId, record]));
  const sourceActions = findings.map(finding => sourceAction(finding, reviewFor(finding),
    actionRecords.get("qsa1-" + digest("source:" + finding.id))));
  const byFinding = new Map(sourceActions.map(action => [action.subject.findingId, action]));
  const migrationActions = [...sourceActions, ...tlsProbes.map(tlsAction)];
  const currentActionIds = new Set(sourceActions.map(action => action.id));
  const needsAction = (finding: typeof findings[number]) => byFinding.get(finding.id)?.state !== "inventory-observation";
  const inventory = [...new Set(findings.map(finding => finding.rule.name))].map(name => {
    const occurrences = findings.filter(finding => finding.rule.name === name);
    const rule = occurrences[0].rule;
    return {
      algorithm: name, category: rule.category, severity: rule.severity,
      occurrences: occurrences.length, files: [...new Set(occurrences.map(item => reportPath(item.file)))],
      reviewRequired: occurrences.some(needsAction),
      reason: rule.explanation, recommendedChange: groupedPurposeAdvice(occurrences),
      example: rule.fixedExample, confidence: rule.detectionConfidence,
      sourceReferences: rule.sourceReferences, contentProvenance: rule.contentProvenance,
      locations: occurrences.map(item => {
        const review = reviewFor(item);
        return { id: item.id, evidenceHash: item.evidenceHash, evidenceScope: item.evidenceScope,
          review:{...review,record:reportReview(review.record)}, path:reportPath(item.file), line:item.line,
          column:item.column, sourceContext:item.sourceContext, dataFlow:item.dataFlow, matchedText:item.matchedText,
          assessment:item.assessment, assessmentReason:item.assessmentReason };
      }),
    };
  }).sort((a, b) => {
    const order = { Critical: 0, High: 1, Medium: 2 };
    return order[a.severity] - order[b.severity] || a.algorithm.localeCompare(b.algorithm);
  });
  const pythonCoverageReasons = ["control-flow-binding-join", "control-flow-unmodeled-exit", "control-flow-loop-state", "control-flow-iterator-target", "control-flow-aes-state", "aes-reuse-budget", "aes-order-budget", "aes-evidence-invalid"].filter(reason =>
    Boolean(values["python-syntax"]) &&
    ((pythonProject?.skippedCalls[reason] ?? 0) > 0 ||
      syntaxAnalysis.some(file => /\.py$/i.test(file.path) &&
        (file.flow?.skippedCalls[reason] ?? 0) > 0)));
  const pythonFlowIncomplete = pythonCoverageReasons.length > 0;
  const jsAesCoverageReasons = ["aes-conflicting-contexts", "aes-unsupported-constructor-arguments",
    "aes-receiver-escape-or-mutation", "aes-unsupported-method-arguments", "aes-unsupported-context-method",
    "web-crypto-aes-limit", "web-crypto-aes-unsupported"].filter(reason => syntaxAnalysis.some(file =>
    /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file.path) &&
      ((file.flow?.skippedCalls[reason] ?? 0) > 0 ||
        (file.flow?.project?.aggregate?.skippedCalls[reason] ?? 0) > 0)));
  const jsAesIncomplete = jsAesCoverageReasons.length > 0;
  const sourceTlsIncomplete=sourceTls && Object.values(sourceTls.coverage).some(scope=>scope.mode === "partial");
  const semanticUnsupported = syntaxAnalysis.filter(file=>isUnsupportedSourceSyntax(file.path,file.status)).length;
  const incomplete = (scaleProject && (scaleUncertain||scaleCoverageIncomplete||scaleResultLimit||Boolean(scaleAdmission!.diagnostics.limited))) || semanticUnsupported > 0 || Boolean(sourceTlsIncomplete) || errors.length > 0 || scanned === 0 || longLines.length > 0 || pythonDependencies.issues.length > 0 ||
    pythonFlowIncomplete || jsAesIncomplete || runtimeError !== null || tlsIncomplete || (pythonRuntime?.snapshot.errors.length ?? 0) > 0 ||
    syntaxAnalysis.some(file => /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file.path) && file.status !== "parsed") ||
    (Boolean(values["python-syntax"]) && syntaxAnalysis.some(file => /\.py$/i.test(file.path) && file.status !== "parsed")) ||
    syntaxAnalysis.some(file => file.flow?.limitReached) ||
    syntaxAnalysis.some(file=>file.flow?.project?.incomplete) ||
    (pythonProject !== null && (pythonProject.status !== "parsed" || pythonProject.limitReached ||
      pythonProject.issues.some(issue => ["ambiguous-module", "ambiguous-export", "import-cycle", "parse-error",
        "import-depth-limit", "relative-import-outside-root", "module-mutation"].includes(issue.reason)))) ||
    skipped.some(file => ["File size limit", "Invalid UTF-8", "Binary or UTF-16 input"].includes(file.reason));
  if(scaleSummary){
    const aggregate=makeScaleSummary(scaleRecords.values(),{admission:scaleAdmission!.diagnostics,skippedDirectories:scaleSkippedDirectories,
      units:scaleUnits,workFiles:scaleWorkFiles,workBytes:scaleWorkBytes,incomplete,privacyWithheld:protectSourceScope,helperReasons:scaleHelperReasons,findings:findings.length});
    process.stdout.write(JSON.stringify(aggregate,null,2)+"\n");
    process.exitCode=incomplete?2:0;return;
  }
  if (lookup !== undefined) {
    // Resolve the original site before serialization. Never invert public file labels.
    // Filtering by ID first keeps duplicate matches visible to the terminal guard.
    const sites = findings.filter(site => site.id === lookup);
    if (scaleProject) {
      const file = sites.length === 1 ? sites[0].file : undefined;
      const record = file && scaleRecords.get(file);
      if (!protectSourceScope || !file || !record || !record.admitted || !record.read ||
          !record.parsed || !record.graphAdmitted || record.terminal !== "graphAnalyzed" ||
          scaleUncertain || scaleCoverageIncomplete || scaleResultLimit ||
          sourceFiles.filter(source => source.path === file).length !== 1) {
        throw new Error("No unique complete project site.");
      }
    }
    writePrivateSiteLookup(lookup,{...lookupGuards,scanComplete:!incomplete,sites,
      write:line=>process.stdout.write(line)});
    return;
  }
  if (pairLookup !== undefined) {
    writeTlsPairLookup(pairLookup,{...lookupGuards,scanComplete:!incomplete,
      rows:sourceTls?.observations ?? [],
      files:new Map([...opaquePaths].map(([file,label])=>[Number(label.slice(5)),file])),
      write:line=>process.stdout.write(line)});
    return;
  }
  const reportedCoverage = {
    skipped: skipped.map(item => ({ ...item, path: reportPath(item.path) })),
    longLines: longLines.map(item => ({ ...item, path: reportPath(item.path) })),
    errors: errors.map(item => ({ path: reportPath(item.path), reason: protectSourceScope ? "Input could not be inspected" : item.reason })),
  };
  const report = {
    schemaVersion: "1.13", tool: "QuantumSafe Scanner", generatedAt: new Date().toISOString(),
    syntaxAnalysis: { analyzerVersion: SOURCE_CONTEXT_VERSION,
      pythonAnalyzerVersion: values["python-syntax"] ? PYTHON_CONTEXT_VERSION : null, files: reportedSyntax, pythonProject: reportedPythonProject },
    tlsProbes, connectionMap, ...(sourceTls ? {sourceTls} : {}),
    migrationActions: migrationActions.map(action => ({...action,operatorRecord:reportAction(action.operatorRecord)})),
    actionRecords: { unmatched: actions.records.filter(record => !currentActionIds.has(record.actionId)).map(record => reportAction(record)!) },
    python: { dependencies: reportedDependencies, runtime: pythonRuntime, runtimeError,
      declaredImages: protectSourceScope ? [] : declaredImages, imageIdentityStatus: pythonRuntime?.snapshot.imageDigest ? "user-supplied snapshot digest" : "resolved image digest unknown",
      runtimeStatus: pythonRuntime ? "observed for labelled environment" : "unknown",
      deployedRuntimeStatus: pythonRuntime?.snapshot.origin === "deployed" ? "user-supplied deployed observation" : "unknown" },
    provenance: { toolVersion, ruleSetVersion, findingIdVersion: "qs1", projectIdentity,
      gitBefore: protectSourceScope ? {status:"unknown",commit:null,dirty:null} : gitBefore,
      gitAfter: protectSourceScope ? {status:"unknown",commit:null,dirty:null} : gitAfter,
      options: { exclusions: protectSourceScope ? [] : exclusions, defaultExclusions: [...EXCLUDED].sort(), extensions: [...EXTENSIONS].sort(),
        configNames: [...CONFIG_NAMES].sort(), lockfiles: [...LOCKFILES].sort(), maxLineLength: MAX_SCAN_LINE_LENGTH,
        maxFileMb: maxMb }, sourceFiles: disclosedSources },
    reviewRecords: { unmatched: reviews.records.filter(record => !currentIds.has(record.findingId)).map(record => reportReview(record)!) },
    scope: "Recognized source and configuration files using bundled detection rules",
    limitations: [
      "Pattern matches require review of actual cryptographic use and data flow.",
      ...(scaleProject ? ["Opt-in bounded scale analysis; graph context is limited to admitted dependency-closed units, not runtime execution. Use --scale-summary for aggregate coverage." ] : []),
      ...(scaleProject && (scaleUncertain||scaleCoverageIncomplete) ? ["Scalability scope incomplete; unconfirmed contexts may be absent."] : []),
      ...(scaleProject && scaleResultLimit ? ["Scalability result cap reached; evidence is incomplete."] : []),
      ...(regexOmitted.python || regexOmitted.node || regexOmitted.other
        ? ["Project lexical inventory reached its finding budget; reported findings are not exhaustive."] : []),
      ...(protectSourceScope ? ["Source privacy applies to this local scan, including unrelated and cross-language files: excerpts, filenames, source digests, Git revisions, dependency detail, connection references, and source-derived traces are withheld. File ordinals identify files only within this report. Site IDs and matching public metadata do not establish unchanged source; saved reviews and action declarations remain history, not active decisions. A scan that cannot evaluate an eligible source file also uses this scope."] : []),
      "Python declarations and supplied runtime evidence are inventoried. Deployed connections need separate inspection.",
      "Comments, imports, strings, and test fixtures can produce matches.",
      ...(values["python-syntax"] ? [] : ["Python files receive regex-only inventory unless --python-syntax is enabled."]),
      ...(jsAesIncomplete ? ["JS/TS AES coverage is incomplete: " + jsAesCoverageReasons.join(", ") + ". Affected operations may be absent."] : []),
      "JS/TS flow is bounded, source evidence with selected Node API calls and bounded helper and module linking. It is not runtime execution. Unsupported or ambiguous provider bindings are not proof of protection or absence of uses.",
      "Migration advice is a source-evidence verification question; confirm purpose, target library and protocol before proposing a change.",
      ...(semanticUnsupported ? ["Semantic syntax unavailable for " + semanticUnsupported + " scanned source file(s); text occurrences are not resolved operations."] : []),
      "Lines over 2000 UTF-16 units are omitted. When an input contains an omitted line or uses incompatible parser line breaks, requested syntax analysis falls back to regex-only coverage for that file.",
      ...(pythonFlowIncomplete ? ["Python control-flow coverage is incomplete; affected operations may be absent."] : []),
      "PQC text signals are unverified mentions, including comments and TODOs; they earn no readiness credit and require confirmation of active use.",
      "Default exclusions and --exclude are applied. Git ignore files are not interpreted.",
    ],
    summary: { totalFilesScanned: scanned, totalFindings: findings.length,
      reviewRequired: findings.filter(needsAction).length,
      staleReviews: findings.filter(item => reviewFor(item).status === "stale").length,
      metadataMatchedReviews: findings.filter(item => reviewFor(item).status === "metadata-match").length,
      scopeUnknownReviews: findings.filter(item => reviewFor(item).status === "scope-unknown").length,
      inventoryOnly: findings.filter(item => item.assessment === "inventory-only").length, bytesScanned, incomplete },
    inventory, pqcSignals: disclosedPqc, coverage: reportedCoverage,
  };
  assertContract("inventory", report);
  const dynamicImports = reportedPythonProject?.status === "parsed" ? reportedPythonProject.dynamicImports : reportedSyntax.flatMap(file => file.flow?.dynamicImports ?? []);
  const dynamicDispatch = reportedPythonProject?.status === "parsed" ? reportedPythonProject.dynamicDispatch : reportedSyntax.flatMap(file => file.flow?.dynamicDispatch ?? []);
  const methodResolution = reportedPythonProject?.status === "parsed" ? reportedPythonProject.methodResolution : reportedSyntax.flatMap(file => file.flow?.methodResolution ?? []);
  const superResolution = reportedPythonProject?.status === "parsed" ? reportedPythonProject.superResolution : reportedSyntax.flatMap(file => file.flow?.superResolution ?? []);
  const inheritedClasses = (reportedPythonProject?.status === "parsed" ? reportedPythonProject.classDefinitions : reportedSyntax.flatMap(file => file.flow?.classDefinitions ?? []))
    .filter(item => item.mro.length > 2 || item.bases.some(base => !base.builtin));
  const display = (value: string) => value.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, character =>
    "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
  const lines = [
    "QuantumSafe crypto inventory",
    "Tool " + toolVersion + "; rules " + ruleSetVersion + "; commit " + (report.provenance.gitBefore.commit ?? "unknown") + "; dirty " + report.provenance.gitBefore.dirty,
    "Scanned " + scanned + " files, " + findings.length + " matches, " + inventory.length + " algorithm rules.",
    "Coverage " + (incomplete ? "incomplete" : "complete within the declared scope") + ".",
    ...(semanticUnsupported ? ["Semantic syntax unavailable for " + semanticUnsupported + " scanned source file(s); text occurrences are not resolved operations."] : []),
    "",
    ...inventory.flatMap(item => [
      "[" + item.severity + "] " + item.algorithm + " — " + item.occurrences + " matches",
      "  Assessment: " + (item.reviewRequired ? "Review required" : "Inventory observation"),
      "  Why: " + item.reason,
      "  Change: " + item.recommendedChange,
      ...item.locations.map(location => "  " + location.path + ":" + location.line + "  " + location.matchedText), "",
      ...item.locations.map(location => "  " + location.id + " review " + location.review.status + " (" + location.evidenceScope + ")" +
        (location.review.record ? location.review.decisionApplied ? "; applied decision: " + location.review.record.decision
          : "; historical intent: " + location.review.record.decision + "; not applied" : "; no saved decision")),
      ...item.locations.filter(location => location.sourceContext).map(location => "  Source context " + location.sourceContext!.kind + " at " + location.path + ":" + location.line + ":" + location.column),
      ...item.locations.filter(location => location.dataFlow).map(location => "  Static flow " + location.dataFlow!.resolvedCallee + " -> " + location.dataFlow!.algorithm + " at " + location.path + ":" + location.line),
      ...item.locations.flatMap(location => {
        const aes = location.dataFlow?.aes;
        if (aes) return [(["cryptography", "pycryptodome"].includes(aes.provider) ? "  Python AES static evidence at " : "  JS/TS AES static evidence at ") + location.path + ":" + location.line + ":" +
          location.column + " " + JSON.stringify(aes)];
        const nacl = location.dataFlow?.nacl;
        if (nacl) {
          const site = location.path + ":" + location.line + ":" + location.column;
          return ["  PyNaCl at " + site + " key source " + nacl.keySource + ", nonce source " + nacl.nonceSource,
            ...nacl.warnings.map(code => "  PyNaCl warning [" + code + "] at " + site)];
        }
        const password = location.dataFlow?.password;
        if (password) {
          const site = location.path + ":" + location.line;
          return ["  Password API " + password.purpose + " at " + site + " " + JSON.stringify(password.parameters),
            ...password.warnings.map(w => "  Password warning [" + w.code + "] at " + site + " " + w.message)];
        }
        const jwt = location.dataFlow?.jwt;
        if (!jwt) return [];
        const {warnings, ...configuration} = jwt;
        return ["  JWT settings at " + location.path + ":" + location.line + " " + JSON.stringify(configuration),
          ...warnings.map(code => "  JWT warning [" + code + "] at " + location.path + ":" + location.line)];
      }),
      ...item.locations.flatMap(location => location.dataFlow?.kdf ? ["  KDF configured parameters: " + JSON.stringify(location.dataFlow.kdf.parameters), "  KDF purpose: " + location.dataFlow.kdf.purpose + "; password storage: " + location.dataFlow.kdf.passwordStorage + "; unknown parameters: " + location.dataFlow.kdf.unknownParameters.join(", "), ...location.dataFlow.kdf.warnings.map(warning => "  KDF warning [" + warning.code + "] at " + location.path + ":" + location.line + ": " + warning.message)] : []),
      ...item.locations.map(location => "  " + location.path + ":" + location.line + " — " + location.assessmentReason), "",
    ]),
    "Migration actions (declarations are not runtime verification):",
    ...migrationActions.map(action => "  " + action.id + " " + action.state + " / " + action.evidenceStatus + " / owner " + action.owner +
      (action.evidenceScope ? " / declaration " + action.recordStatus +
        (action.operatorRecord ? action.recordApplied ? " (applied)" : " (historical only; not applied)" : "") : "")),
    "Reviews: " + report.summary.staleReviews + " stale, " + report.summary.metadataMatchedReviews + " matching metadata only, " +
      report.summary.scopeUnknownReviews + " scope unknown.",
    "PQC text signals: " + disclosedPqc.length + " files.",
    ...tlsProbes.flatMap(probe => [
      "TLS " + probe.target.origin + ": baseline " + probe.baseline.outcome + " (" + probe.baseline.reason +
        "); hybrid " + probe.hybrid.outcome + " (" + probe.hybrid.reason + "); verified hybrid " + isVerifiedHybridProbe(probe),
      ...(["baseline", "hybrid"] as const).map(mode => {
        const e = probe[mode];
        const show = <K extends keyof typeof e.unknownReasons>(field: K) =>
          e.unknownReasons[field] ? "unknown (" + e.unknownReasons[field] + ")" : String(e[field]);
        return "  " + mode + ": group " + show("negotiatedGroup") + "; peer handshake signature scheme " +
          show("peerHandshakeSignatureScheme") + "; leaf public key " + show("leafCertificatePublicKeyType") +
          "; leaf issuer signature " + show("leafCertificateIssuerSignatureAlgorithm") +
          "; presented chain length " + show("presentedCertificateChainLength") + "; hostname validation " +
          show("hostnameValidation") + ". Post-quantum certificate authentication not established.";
      }),
    ]),
    "Connection references: " + disclosedReferences.length,
    ...disclosedReferences.map(reference => "  " + reference.source + " -> " + reference.url + " " + reference.path + ":" + reference.line),
    ...connectionMap.providerHops.map(hop => "  " + hop.source + " -> " + hop.destination + " " + hop.transport + " (inferred)"),
    "Python dependency declarations: " + reportedDependencies.declarations.length,
    ...(values["python-syntax"] ? ["Python dynamic imports: " + dynamicImports.length,
      ...dynamicImports.map(item => "  " + item.status + " " + item.importer + " " + (item.module || "unknown module") +
        " at " + item.path + ":" + item.line + (item.reason ? " — " + item.reason : ""))] : []),
    ...(values["python-syntax"] ? ["Python getattr dispatch: " + dynamicDispatch.length,
      ...dynamicDispatch.map(item => "  " + item.status + " " + (item.target || "unknown target") + "." + (item.attribute || "unknown attribute") +
        " at " + item.path + ":" + item.line + (item.reason ? " — " + item.reason : ""))] : []),
    ...(values["python-syntax"] ? ["Python class/member resolution: " + methodResolution.length,
      ...methodResolution.map(item => "  " + item.status + " " + item.className + "." + item.attribute + " [" + item.receiverKind + "]" +
        " at " + item.path + ":" + item.line + (item.reason ? " — " + item.reason : ""))] : []),
    ...(values["python-syntax"] ? ["Python super resolution: " + superResolution.length,
      ...superResolution.map(item => "  " + item.status + " " + (item.anchor?.name ?? "unknown anchor") + " on " + (item.receiver?.name ?? "unknown receiver") +
        " at " + item.path + ":" + item.line + (item.reason ? " — " + item.reason : ""))] : []),
    ...(values["python-syntax"] ? ["Python inherited hierarchies: " + inheritedClasses.length,
      ...inheritedClasses.map(item => "  " + item.path + ":" + item.line + " " + item.name + " -> " +
        (item.supported ? item.mro.slice(1).map(base => base.name).join(" -> ") : "unresolved — " + item.reason))] : []),
    ...reportedDependencies.declarations.map(item => "  " + item.name + " " + item.constraint + " (" + item.kind + ") " + item.manifest + ":" + item.line),
    ...reportedDependencies.issues.map(item => "  Dependency issue " + item.path + " — " + item.reason),
    "Python runtime: " + (pythonRuntime ? pythonRuntime.snapshot.environmentId + " [" + pythonRuntime.snapshot.origin + "] Python " + pythonRuntime.snapshot.pythonVersion + " / " + pythonRuntime.snapshot.opensslVersion + "; packages " + pythonRuntime.snapshot.packages.length : "unknown"),
    ...(runtimeError ? [runtimeError] : []),
    ...disclosedPqc.map(file => "  " + file.path + "  " + file.signals.join(", ")), "",
    "Coverage details",
    ...(jsAesIncomplete ? ["  JS/TS AES coverage is incomplete: " + jsAesCoverageReasons.join(", ") + ". Affected operations may be absent."] : []),
    ...(pythonFlowIncomplete ? ["  Python control-flow coverage is incomplete: " + pythonCoverageReasons.join(", ") + ". Affected operations may be absent."] : []),
    ...reportedCoverage.skipped.map(file => "  Skipped " + file.path + " — " + file.reason),
    ...reportedCoverage.longLines.map(file => "  Omitted " + file.count + " long lines in " + file.path),
    ...reportedCoverage.errors.map(file => "  Error " + file.path + " — " + file.reason), "",
    ...(sourceTls ? ["Static TLS configuration (not runtime evidence)",
      ...Object.entries(sourceTls.coverage).map(([language,scope])=>
        "  " + language + ": " + scope.mode + ", " + scope.inputs + " candidate inputs" +
        (scope.reasons.length ? " (" + scope.reasons.join(", ") + ")" : "")),
      ...(sourceTls.admission ? ["  Admission (counts refer only to enumerated local candidates):",
        ...(["python","node"] as const).map(language=>{
          const row=sourceTls.admission![language];
          return "  " + language + ": " + row.discovered + " discovered; " + row.admitted + " admitted; " +
            row.parsed + " parsed; " + row.analyzed + " confirmed analyzed; " + row.skipped + " skipped; " +
            row.failed + " failed; " + row.notParsed + " unconfirmed syntax; " + row.notAnalyzed +
            " syntax-only or unconfirmed TLS; " + row.unsupported + " unsupported.";
        }),
        "  If incomplete, narrow the scan to an intended source root with all required local providers."] : []),
      ...(sourceTls.projectGraph ? ["  Project graph: admitted local inputs only",
        ...Object.entries({python:sourceTls.projectGraph.python,node:sourceTls.projectGraph.node}).flatMap(([language,graph])=>
          graph.reasons.length ? ["  " + language + ": " + graph.reasons.join(", ")] : [])] : []),
      ...sourceTls.observations.flatMap(row=>[
        "  file-" + String(row.input).padStart(4,"0") + ":" + row.line + ":" + row.column + " " +
          row.consumer + " (" + row.role + ", " + row.confidence + ")" +
          (row.invocation ? " via local call at " +
            (row.invocation.input ? "file-" + String(row.invocation.input).padStart(4,"0") + ":" : "") +
            row.invocation.line + ":" + row.invocation.column : ""),
        "    " + row.settings.map(setting=>setting.name + "=" + setting.value).join(", "),
        "    " + tlsSourceGuidance(row),
      ]),
      "  Provider capability, negotiation, checked identity, certificate attribution and deployment remain unverified.", "",
    ] : []),
    ...report.limitations, "",
  ];
  const rendered = values.format === "json" ? JSON.stringify(values.redact ? redactReport(report) : report, null, 2) + "\n" : lines.map(display).join("\n");
  if(scaleProject&&Buffer.byteLength(rendered)>16*1024*1024)throw new Error("Scale output budget exceeded; narrow the project.");
  // Revalidate a same-root output that appeared or changed during analysis
  // before publishing any of the independently written artifacts. This is
  // not atomic CAS against an untrusted writer; the directory must be trusted.
  await validateProjectReportDestination();
  if (actionOutput) {
    const template = actionTemplate(projectIdentity, migrationActions, actions);
    assertContract("actions", template);
    await writePrivateArtifact(actionOutput, JSON.stringify(template, null, 2) + "\n", { policy: "create-only" });
  }
  if (snapshotOutput && pythonRuntime) await writePrivateArtifact(snapshotOutput, JSON.stringify(pythonRuntime.snapshot, null, 2) + "\n", { policy: "create-only" });
  if (reviewOutput) {
    const template = { schemaVersion: "1.0", projectIdentity, records: findings.map(finding => records.get(finding.id) ?? {
      findingId: finding.id, evidenceHash: finding.evidenceHash, evidenceScope: finding.evidenceScope, decision: "unreviewed", reviewer: "", reason: "", reviewedAt: null,
    }).concat(reviews.records.filter(record => !currentIds.has(record.findingId))) };
    assertContract("reviews", template);
    await writePrivateArtifact(reviewOutput, JSON.stringify(template, null, 2) + "\n", { policy: "create-only" });
  }
  if (output) {
    await writePrivateArtifact(output, rendered, { policy: "replace" });
    process.stderr.write(protectSourceScope || values.redact ? "Inventory saved.\n" : "Inventory saved to " + display(output) + "\n");
  } else {
    process.stdout.write(rendered);
  }
  const thresholdMet = values["fail-on"] && findings.some(finding =>
    needsAction(finding) &&
    (finding.rule.severity === "Critical" || (values["fail-on"] === "high" && finding.rule.severity === "High")));
  process.exitCode = incomplete ? 2 : thresholdMet ? 1 : 0;
}
void main().catch(error => {
  const privateInvocation=process.argv.slice(2).some(arg=>/^--(?:lookup-private-site|lookup-tls-pair|source-tls(?:-project)?|redact|scale-project|scale-summary)(?:=|$)/.test(arg));
  process.stderr.write("quantumsafe: " + (privateInvocation ? "Private scan or lookup refused or incomplete." :
    error instanceof Error ? error.message : String(error)) + "\n");
  process.exitCode = 2;
});
