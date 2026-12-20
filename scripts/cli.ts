import { loadActions, sourceAction, tlsAction, actionTemplate } from "../src/lib/migration-actions";
import { assertContract } from "../src/lib/report-contracts";
import { redactReport } from "../src/lib/redacted-report";
import { parseArgs } from "node:util";
import { readdir, lstat, readFile, realpath, writeFile, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { scanText } from "../src/lib/scanner";
import { detectPqcSignals } from "../src/lib/quantum-score";
import type { Finding } from "../src/lib/crypto-rules";
import { digest, gitProvenance, identifyFindings, loadReviews, ruleSetVersion, toolVersion } from "../src/lib/cli-evidence";
import { pythonDeclarations, collectPython, validateSnapshot, type PythonSnapshot } from "../src/lib/python-inventory";
import { probeTLS, parseTarget, connectionReferences, type ConnectionReference } from "../src/lib/tls-inventory";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "../src/lib/source-context";
import type { JavaScriptFlowSummary } from "../src/lib/javascript-flow";
import { annotateJavaScriptProject, type JavaScriptInput } from "../src/lib/javascript-project";
import { annotatePython, annotatePythonProject, PYTHON_CONTEXT_VERSION, type PythonFlowSummary, type PythonProjectSummary } from "../src/lib/python-source-context";

const HELP = [
  "Usage: npm run scan -- <project-folder> [options]",
  "--format text|json       Default text",
  "--output <file>          Save the inventory",
  "--exclude <name-or-path> Repeat to exclude a name or relative path",
  "--max-file-mb <number>   Default 2, maximum 32",
  "--fail-on high|critical Exit 1 when the threshold is met",
  "--help                  Show help",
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
  ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".cs",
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
  const { values, positionals } = parseArgs({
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
      tls: { type: "string", multiple: true, default: [] },
      openssl: { type: "string", default: "openssl" },
      "ca-file": { type: "string" },
      "tls-timeout-ms": { type: "string", default: "10000" },
      exclude: { type: "string", multiple: true, default: [] },
      "max-file-mb": { type: "string", default: "2" },
      "fail-on": { type: "string" },
    },
  });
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
  const writePaths = [output, reviewOutput, snapshotOutput, actionOutput].filter(Boolean);
  const inputPaths = [reviewInput, snapshotInput, actionInput].filter(Boolean);
  const pathKey = async (file: string | undefined) => {
    if (!file) return undefined;
    const resolved = await realpath(file).catch(async () => path.join(await realpath(path.dirname(file)), path.basename(file)));
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  const writeKeys = await Promise.all(writePaths.map(pathKey));
  const inputKeys = await Promise.all(inputPaths.map(pathKey));
  if (new Set(writeKeys).size !== writeKeys.length || writeKeys.some(file => inputKeys.includes(file))) throw new Error("Report, review, action, and snapshot paths must differ; exports cannot overwrite inputs.");
  const projectIdentity = digest(root);
  const reviews = await loadReviews(reviewInput, projectIdentity);
  assertContract("reviews", reviews);
  const actions = await loadActions(actionInput, projectIdentity);
  const gitBefore = gitProvenance(root);
  const sourceFiles: { path: string; sha256: string }[] = [];
  const exclusions = values.exclude!.map(item => item.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/$/, ""));
  if (exclusions.some(item => !item || item.startsWith("/") || item.split("/").includes(".."))) {
    throw new Error("--exclude accepts a name or a path relative to the project.");
  }
  const findings: (Finding & { evidenceHash: string })[] = [];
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
  const pythonSources: { path: string; source: string; findings: Finding[] }[] = [];
  let pythonProject: PythonProjectSummary | null = null;
  let pythonSourceBytes = 0;
  let pythonProjectSizeLimit = false;
  const javascriptSources:JavaScriptInput[]=[];
  let javascriptBytes=0, javascriptLimit=false;
  async function visit(directory: string): Promise<void> {
    let entries;
    try { entries = await readdir(directory, { withFileTypes: true }); }
    catch { errors.push({ path: normalized(path.relative(root, directory)) || ".", reason: "Directory could not be read" }); return; }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = normalized(path.relative(root, absolute));
      if (EXCLUDED.has(entry.name) || entry.name.startsWith(".env.") || exclusions.some(item =>
        item === entry.name || relative === item || relative.startsWith(item + "/"))) {
        skipped.push({ path: relative, reason: "Excluded" }); continue;
      }
      try {
        const stat = await lstat(absolute);
        if (stat.isSymbolicLink()) { skipped.push({ path: relative, reason: "Symbolic link" }); continue; }
        if (stat.isDirectory()) { await visit(absolute); continue; }
        if (!stat.isFile()) { skipped.push({ path: relative, reason: "Special file" }); continue; }
        if ([output, reviewInput, reviewOutput, snapshotInput, snapshotOutput, actionInput, actionOutput].includes(absolute)) { skipped.push({ path: relative, reason: "Report, review, or snapshot file" }); continue; }
        if (/^requirements(?:[-_.].*)?\.txt$/i.test(entry.name)) {
          manifests.push(relative);
          skipped.push({ path: relative, reason: "Handled by Python dependency collector" }); continue;
        }
        if (LOCKFILES.has(entry.name) || (!EXTENSIONS.has(path.extname(entry.name).toLowerCase()) && !CONFIG_NAMES.has(entry.name))) {
          skipped.push({ path: relative, reason: "Unsupported file or lockfile" }); continue;
        }
        if (stat.size > maxMb * 1024 * 1024) { skipped.push({ path: relative, reason: "File size limit" }); continue; }
        const bytes = await readFile(absolute);
        if (bytes.length > maxMb * 1024 * 1024) { skipped.push({ path: relative, reason: "File size limit" }); continue; }
        if (bytes.includes(0)) { skipped.push({ path: relative, reason: "Binary or UTF-16 input" }); continue; }
        let content;
        try { content = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
        catch { skipped.push({ path: relative, reason: "Invalid UTF-8" }); continue; }
        const omitted = content.split("\n").filter(line => line.length > 2000).length;
        references.push(...connectionReferences(content, relative));
        if (entry.name === "render.yaml" && /^\s*services:/m.test(content)) renderConfigs.push(relative);
        if (entry.name === "Dockerfile") content.split("\n").forEach((line, index) => {
          const from = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i);
          if (from) declaredImages.push({ path: relative, line: index + 1, reference: from[1] });
        });
        if (omitted) longLines.push({ path: relative, count: omitted });
        const rawFindings = scanText(content, relative);
        if (values["python-syntax"] && /\.py$/i.test(relative)) {
          const size = Buffer.byteLength(content);
          if (pythonProjectSizeLimit || pythonSources.length >= 128 || size > 1024 * 1024 || pythonSourceBytes + size > 4 * 1024 * 1024) {
            pythonProjectSizeLimit = true;
            const annotated = await annotatePython(content, values["python-syntax"], rawFindings, relative);
            syntaxAnalysis.push({ path: relative, status: annotated.status, flow: annotated.flowSummary });
            findings.push(...identifyFindings(annotated.findings, content));
          } else {
            pythonSources.push({ path: relative, source: content, findings: rawFindings });
            pythonSourceBytes += size;
          }
        } else if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(relative)) {
          const size=Buffer.byteLength(content);
          if(javascriptSources.length>=64 || size>1024*1024 || javascriptBytes+size>4*1024*1024) {
            javascriptLimit=true;
            const annotated=annotateSource(content,relative,rawFindings);
            syntaxAnalysis.push({path:relative,status:"project-limit",flow:annotated.flowSummary});
            findings.push(...identifyFindings(annotated.findings,content));
          } else {
            javascriptSources.push({path:relative,source:content,findings:rawFindings});javascriptBytes+=size;
          }
        } else {
          const annotated = annotateSource(content, relative, rawFindings);
          syntaxAnalysis.push({ path: relative, status: annotated.status, flow: annotated.flowSummary });
          findings.push(...identifyFindings(annotated.findings, content));
        }
        sourceFiles.push({ path: relative, sha256: digest(content.replace(/\r\n/g, "\n")) });
        const signals = detectPqcSignals(content);
        if (signals.length) pqc.push({ path: relative, signals });
        scanned++;
        bytesScanned += bytes.length;
      } catch {
        errors.push({ path: relative, reason: "File could not be inspected or read" });
      }
    }
  }
  await visit(root);
  if(javascriptSources.length) {
    const project=annotateJavaScriptProject(javascriptSources,javascriptLimit);
    for(const file of project.files) {
      syntaxAnalysis.push({path:file.path,status:file.status,flow:file.flowSummary});
      findings.push(...identifyFindings(file.findings,javascriptSources.find(source=>source.path===file.path)!.source));
    }
    syntaxAnalysis.sort((a,b)=>a.path.localeCompare(b.path,"en"));
  }
  if (values["python-syntax"]) {
    const project = await annotatePythonProject(pythonSources, values["python-syntax"], pythonProjectSizeLimit);
    pythonProject = project.summary;
    for (const file of project.files) {
      syntaxAnalysis.push({ path: file.path, status: file.status, flow: file.flowSummary });
      findings.push(...identifyFindings(file.findings, file.source));
    }
    syntaxAnalysis.sort((a, b) => a.path.localeCompare(b.path, "en"));
  }
  const tlsProbes: Awaited<ReturnType<typeof probeTLS>>[] = [];
  for (const target of [...new Set(values.tls!)]) {
    tlsProbes.push(await probeTLS(target, values.openssl!, values["ca-file"] ? path.resolve(values["ca-file"]) : undefined, tlsTimeout));
  }
  const tlsIncomplete = tlsProbes.some(probe => !["validated", "protocol-rejected"].includes(probe.baseline.outcome) ||
    !["validated", "protocol-rejected"].includes(probe.hybrid.outcome));
  const connectionMap = {
    references: references.map(reference => ({ ...reference, evidenceStatus: "source-declared", configurationOwner: "unknown",
      dataTypes: "requires application review", runtimeUse: "unverified" })),
    publicEndpoints: tlsProbes.map(probe => ({ origin: probe.target.origin, source: "explicit probe client",
      destination: probe.target.host, evidenceStatus: "observed", configurationOwner: renderConfigs.length ? "hosting edge inferred from Render configuration" : "unknown",
      transport: probe.baseline.protocol, certificateValidation: probe.baseline.certificateValidation,
      verifiedHybridKeyExchange: probe.hybrid.verifiedHybridKeyExchange, dataTypes: "requires application review" })),
    providerHops: renderConfigs.map(config => ({ source: "Render edge", destination: "application",
      transport: "HTTP per provider documentation", evidenceStatus: "inferred from configuration and provider documentation",
      configurationOwner: "hosting provider", dataTypes: "application requests", evidence: config,
      reference: "https://render.com/docs/web-services", runtimeUse: "deployment association requires confirmation" })),
    limitations: "URL references can be examples, tests, or disabled features. Relative requests, redirects, and dynamic destinations need review. No discovered endpoint is probed automatically.",
  };
  const pythonDependencies = await pythonDeclarations(root, manifests, maxMb * 1024 * 1024,
    relative => relative.split("/").some(part => EXCLUDED.has(part) || part.startsWith(".env.")) ||
      exclusions.some(item => relative === item || relative.startsWith(item + "/") || relative.split("/").includes(item)));
  let pythonRuntime: { source: "imported" | "collected"; snapshot: PythonSnapshot } | null = null;
  let runtimeError: string | null = null;
  try {
    if (snapshotInput) pythonRuntime = { source: "imported" as const, snapshot: validateSnapshot(JSON.parse(await readFile(snapshotInput, "utf8"))) };
    if (values.python) pythonRuntime = { source: "collected" as const, snapshot: await collectPython(values.python, values["environment-id"]!, "local", null) };
  } catch {
    runtimeError = "Python runtime collection or snapshot validation failed. Check the executable or snapshot schema.";
  }
  const gitAfter = gitProvenance(root);
  if (JSON.stringify(gitBefore) !== JSON.stringify(gitAfter)) errors.push({ path: ".", reason: "Git state changed during scan" });
  const records = new Map(reviews.records.map(record => [record.findingId, record]));
  const currentIds = new Set(findings.map(finding => finding.id));
  const reviewFor = (finding: typeof findings[number]) => {
    const record = records.get(finding.id);
    return { status: record ? (record.evidenceHash === finding.evidenceHash ? "current" : "stale") : "unreviewed", record: record ?? null };
  };
  const actionRecords = new Map(actions.records.map(record => [record.actionId, record]));
  const sourceActions = findings.map(finding => sourceAction(finding, reviewFor(finding), actionRecords.get("qsa1-" + digest("source:" + finding.id))));
  const byFinding = new Map(sourceActions.map(action => [action.subject.findingId, action]));
  const migrationActions = [...sourceActions, ...tlsProbes.map(tlsAction)];
  const currentActionIds = new Set(sourceActions.map(action => action.id));
  const needsAction = (finding: typeof findings[number]) => byFinding.get(finding.id)?.state !== "inventory-observation";
  const inventory = [...new Set(findings.map(finding => finding.rule.name))].map(name => {
    const occurrences = findings.filter(finding => finding.rule.name === name);
    const rule = occurrences[0].rule;
    return {
      algorithm: name, category: rule.category, severity: rule.severity,
      occurrences: occurrences.length, files: [...new Set(occurrences.map(item => item.file))],
      reviewRequired: occurrences.some(needsAction),
      reason: rule.explanation, recommendedChange: rule.recommendation,
      example: rule.fixedExample, confidence: rule.detectionConfidence,
      sourceReferences: rule.sourceReferences, contentProvenance: rule.contentProvenance,
      locations: occurrences.map(item => ({ id: item.id, evidenceHash: item.evidenceHash, review: reviewFor(item), path: item.file, line: item.line, column: item.column, sourceContext: item.sourceContext, dataFlow: item.dataFlow, matchedText: item.matchedText,
        assessment: item.assessment, assessmentReason: item.assessmentReason })),
    };
  }).sort((a, b) => {
    const order = { Critical: 0, High: 1, Medium: 2 };
    return order[a.severity] - order[b.severity] || a.algorithm.localeCompare(b.algorithm);
  });
  const incomplete = errors.length > 0 || scanned === 0 || longLines.length > 0 || pythonDependencies.issues.length > 0 ||
    runtimeError !== null || tlsIncomplete || (pythonRuntime?.snapshot.errors.length ?? 0) > 0 ||
    syntaxAnalysis.some(file => /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file.path) && file.status !== "parsed") ||
    (Boolean(values["python-syntax"]) && syntaxAnalysis.some(file => /\.py$/i.test(file.path) && file.status !== "parsed")) ||
    syntaxAnalysis.some(file => file.flow?.limitReached) ||
    syntaxAnalysis.some(file=>file.flow?.project?.incomplete) ||
    (pythonProject !== null && (pythonProject.status !== "parsed" || pythonProject.limitReached ||
      pythonProject.issues.some(issue => ["ambiguous-module", "ambiguous-export", "import-cycle", "parse-error",
        "import-depth-limit", "relative-import-outside-root", "module-mutation"].includes(issue.reason)))) ||
    skipped.some(file => ["File size limit", "Invalid UTF-8", "Binary or UTF-16 input"].includes(file.reason));
  const report = {
    schemaVersion: "1.13", tool: "QuantumSafe Scanner", generatedAt: new Date().toISOString(),
    syntaxAnalysis: { analyzerVersion: SOURCE_CONTEXT_VERSION,
      pythonAnalyzerVersion: values["python-syntax"] ? PYTHON_CONTEXT_VERSION : null, files: syntaxAnalysis, pythonProject },
    tlsProbes, connectionMap, migrationActions,
    actionRecords: { unmatched: actions.records.filter(record => !currentActionIds.has(record.actionId)) },
    python: { dependencies: pythonDependencies, runtime: pythonRuntime, runtimeError,
      declaredImages, imageIdentityStatus: pythonRuntime?.snapshot.imageDigest ? "user-supplied snapshot digest" : "resolved image digest unknown",
      runtimeStatus: pythonRuntime ? "observed for labelled environment" : "unknown",
      deployedRuntimeStatus: pythonRuntime?.snapshot.origin === "deployed" ? "user-supplied deployed observation" : "unknown" },
    provenance: { toolVersion, ruleSetVersion, findingIdVersion: "qs1", projectIdentity, gitBefore, gitAfter,
      options: { exclusions, defaultExclusions: [...EXCLUDED].sort(), extensions: [...EXTENSIONS].sort(),
        configNames: [...CONFIG_NAMES].sort(), lockfiles: [...LOCKFILES].sort(), maxLineLength: 2000,
        maxFileMb: maxMb }, sourceFiles },
    reviewRecords: { unmatched: reviews.records.filter(record => !currentIds.has(record.findingId)) },
    scope: "Recognized source and configuration files using bundled detection rules",
    limitations: [
      "Pattern matches require review of actual cryptographic use and data flow.",
      "Python declarations and supplied runtime evidence are inventoried. Deployed connections need separate inspection.",
      "Comments, imports, strings, and test fixtures can produce matches.",
      "JS/TS flow is bounded, single-file Node digest evidence with supported local helper arguments/returns. It is not runtime execution. Reassignment, provider mutation/escape and ambiguous helpers remain unresolved; cross-module resolution, methods and Web Crypto are unsupported.",
      "Migration advice comes from bundled rule metadata and requires verification for the target library and protocol.",
      "Lines over 2000 characters are omitted by the scanner.",
      "PQC text signals are unverified mentions, including comments and TODOs; they earn no readiness credit and require confirmation of active use.",
      "Default exclusions and --exclude are applied. Git ignore files are not interpreted.",
    ],
    summary: { totalFilesScanned: scanned, totalFindings: findings.length,
      reviewRequired: findings.filter(needsAction).length,
      staleReviews: findings.filter(item => reviewFor(item).status === "stale").length,
      inventoryOnly: findings.filter(item => item.assessment === "inventory-only").length, bytesScanned, incomplete },
    inventory, pqcSignals: pqc, coverage: { skipped, longLines, errors },
  };
  assertContract("inventory", report);
  const dynamicImports = pythonProject?.status === "parsed" ? pythonProject.dynamicImports : syntaxAnalysis.flatMap(file => file.flow?.dynamicImports ?? []);
  const dynamicDispatch = pythonProject?.status === "parsed" ? pythonProject.dynamicDispatch : syntaxAnalysis.flatMap(file => file.flow?.dynamicDispatch ?? []);
  const methodResolution = pythonProject?.status === "parsed" ? pythonProject.methodResolution : syntaxAnalysis.flatMap(file => file.flow?.methodResolution ?? []);
  const superResolution = pythonProject?.status === "parsed" ? pythonProject.superResolution : syntaxAnalysis.flatMap(file => file.flow?.superResolution ?? []);
  const inheritedClasses = (pythonProject?.status === "parsed" ? pythonProject.classDefinitions : syntaxAnalysis.flatMap(file => file.flow?.classDefinitions ?? []))
    .filter(item => item.mro.length > 2 || item.bases.some(base => !base.builtin));
  const lines = [
    "QuantumSafe crypto inventory",
    "Tool " + toolVersion + "; rules " + ruleSetVersion + "; commit " + (gitBefore.commit ?? "unknown") + "; dirty " + gitBefore.dirty,
    "Scanned " + scanned + " files, " + findings.length + " matches, " + inventory.length + " algorithm rules.",
    "Coverage " + (incomplete ? "incomplete" : "complete within the declared scope") + ".",
    "",
    ...inventory.flatMap(item => [
      "[" + item.severity + "] " + item.algorithm + " — " + item.occurrences + " matches",
      "  Assessment: " + (item.reviewRequired ? "Review required" : "Inventory observation"),
      "  Why: " + item.reason,
      "  Change: " + item.recommendedChange,
      ...item.locations.map(location => "  " + location.path + ":" + location.line + "  " + location.matchedText), "",
      ...item.locations.map(location => "  " + location.id + " review " + location.review.status + " " + (location.review.record?.decision ?? "unreviewed")),
      ...item.locations.filter(location => location.sourceContext).map(location => "  Source context " + location.sourceContext!.kind + " at " + location.path + ":" + location.line + ":" + location.column),
      ...item.locations.filter(location => location.dataFlow).map(location => "  Static flow " + location.dataFlow!.resolvedCallee + " -> " + location.dataFlow!.algorithm + " at " + location.path + ":" + location.line),
      ...item.locations.flatMap(location => {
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
    ...migrationActions.map(action => "  " + action.id + " " + action.state + " / " + action.evidenceStatus + " / owner " + action.owner),
    "PQC text signals: " + pqc.length + " files.",
    ...tlsProbes.map(probe => "TLS " + probe.target.origin + ": baseline " + probe.baseline.outcome + "; hybrid " + probe.hybrid.outcome + "; verified hybrid " + probe.hybrid.verifiedHybridKeyExchange),
    "Connection references: " + references.length,
    ...references.map(reference => "  " + reference.source + " -> " + reference.url + " " + reference.path + ":" + reference.line),
    ...connectionMap.providerHops.map(hop => "  " + hop.source + " -> " + hop.destination + " " + hop.transport + " (inferred)"),
    "Python dependency declarations: " + pythonDependencies.declarations.length,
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
    ...pythonDependencies.declarations.map(item => "  " + item.name + " " + item.constraint + " (" + item.kind + ") " + item.manifest + ":" + item.line),
    ...pythonDependencies.issues.map(item => "  Dependency issue " + item.path + " — " + item.reason),
    "Python runtime: " + (pythonRuntime ? pythonRuntime.snapshot.environmentId + " [" + pythonRuntime.snapshot.origin + "] Python " + pythonRuntime.snapshot.pythonVersion + " / " + pythonRuntime.snapshot.opensslVersion + "; packages " + pythonRuntime.snapshot.packages.length : "unknown"),
    ...(runtimeError ? [runtimeError] : []),
    ...pqc.map(file => "  " + file.path + "  " + file.signals.join(", ")), "",
    "Coverage details",
    ...skipped.map(file => "  Skipped " + file.path + " — " + file.reason),
    ...longLines.map(file => "  Omitted " + file.count + " long lines in " + file.path),
    ...errors.map(file => "  Error " + file.path + " — " + file.reason), "",
    ...report.limitations, "",
  ];
  const rendered = values.format === "json" ? JSON.stringify(values.redact ? redactReport(report) : report, null, 2) + "\n" : lines.join("\n");
  if (actionOutput) {
    const template = actionTemplate(projectIdentity, migrationActions, actions);
    assertContract("actions", template);
    await writeFile(actionOutput, JSON.stringify(template, null, 2) + "\n", { flag: "wx" });
  }
  if (snapshotOutput && pythonRuntime) await writeFile(snapshotOutput, JSON.stringify(pythonRuntime.snapshot, null, 2) + "\n", { flag: "wx" });
  if (reviewOutput) {
    const template = { schemaVersion: "1.0", projectIdentity, records: findings.map(finding => records.get(finding.id) ?? {
      findingId: finding.id, evidenceHash: finding.evidenceHash, decision: "unreviewed", reviewer: "", reason: "", reviewedAt: null,
    }).concat(reviews.records.filter(record => !currentIds.has(record.findingId))) };
    assertContract("reviews", template);
    await writeFile(reviewOutput, JSON.stringify(template, null, 2) + "\n", { flag: "wx" });
  }
  if (output) {
    const temporary = output + "." + process.pid + ".tmp";
    try { await writeFile(temporary, rendered, { flag: "wx" }); await rename(temporary, output); }
    finally { await unlink(temporary).catch(() => {}); }
    process.stderr.write("Inventory saved to " + output + "\n");
  } else {
    process.stdout.write(rendered);
  }
  const thresholdMet = values["fail-on"] && findings.some(finding =>
    needsAction(finding) &&
    (finding.rule.severity === "Critical" || (values["fail-on"] === "high" && finding.rule.severity === "High")));
  process.exitCode = incomplete ? 2 : thresholdMet ? 1 : 0;
}
void main().catch(error => {
  process.stderr.write("quantumsafe: " + (error instanceof Error ? error.message : String(error)) + "\n");
  process.exitCode = 2;
});
