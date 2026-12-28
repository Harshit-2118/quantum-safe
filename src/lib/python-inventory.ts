import { readFile, realpath } from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { digest } from "./cli-evidence";
import { assertContract } from "./report-contracts";

type Declaration = { name: string; extras: string | null; constraint: string; marker: string | null;
  manifest: string; line: number; kind: "requirement" | "constraint"; responsibility: string };
export type PythonSnapshot = {
  schemaVersion: "1.0"; collectedAt: string; environmentId: string;
  origin: "local" | "image-build" | "deployed"; imageDigest: string | null;
  pythonVersion: string; opensslVersion: string | null;
  packages: { name: string; version: string }[]; errors: string[];
};
const responsibility = (name: string) => {
  if (["flask", "gunicorn", "pyyaml"].includes(name)) return "Application framework, HTTP serving, or configuration; presence alone establishes no PQC replacement.";
  if (["cryptography", "pyopenssl", "pycryptodome", "pynacl"].includes(name)) return "Cryptographic capability provider; inspect actual use, supported algorithms, and linked runtime.";
  if (["requests", "urllib3", "httpx", "aiohttp"].includes(name)) return "HTTP client; inspect TLS backend and actual negotiated connections.";
  return "Purpose requires application review.";
};

export async function pythonDeclarations(root: string, manifests: string[], maxBytes: number, excluded: (relative: string) => boolean,
  bounded?: {allowed:(file:string)=>boolean;read:(file:string,maxBytes:number)=>Promise<Buffer|null>;maxRecords:number}) {
  const declarations: Declaration[] = [];
  const files: { path: string; sha256: string }[] = [];
  const issues: { path: string; line?: number; reason: string }[] = [];
  const visited = new Set<string>();
  let boundedExhausted=false;
  const relative = (file: string) => path.relative(root, file).split(path.sep).join("/");
  const budgetReached=(file:string)=>{
    if(!bounded)return false;
    if(boundedExhausted)return true;
    if(declarations.length+issues.length<bounded.maxRecords)return false;
    boundedExhausted=true;
    issues.push({path:relative(file),reason:"Requirements result budget"});
    return true;
  };
  async function parse(file: string, kind: Declaration["kind"], stack: string[]) {
    if(budgetReached(file))return;
    let resolved;
    if(bounded && !bounded.allowed(file)){issues.push({path:relative(file),reason:"Requirements include not admitted in bounded scan"});return;}
    try { resolved = bounded ? path.resolve(file) : await realpath(file); }
    catch { issues.push({ path: relative(file), reason: "Requirements file could not be read" }); return; }
    const rel = relative(resolved);
    if (rel.startsWith("../") || path.isAbsolute(rel) || excluded(rel)) {
      issues.push({ path: relative(file), reason: "Requirements include outside project or excluded scope" }); return;
    }
    if (stack.includes(resolved)) { issues.push({ path: rel, reason: "Requirements include cycle" }); return; }
    const key = resolved + ":" + kind;
    if (visited.has(key)) return;
    if (stack.length >= 32 || visited.size >= 256) { issues.push({ path: rel, reason: "Requirements recursion limit" }); return; }
    visited.add(key);
    let text;
    try {
      const data = bounded ? await bounded.read(file,maxBytes) : await readFile(resolved);
      if (!data || data.length > maxBytes || data.includes(0)) throw new Error();
      text = new TextDecoder("utf-8", { fatal: true }).decode(data).replace(/\r\n/g, "\n");
    } catch { issues.push({ path: rel, reason: "Requirements file unreadable, oversized, or invalid UTF-8" }); return; }
    if (!files.some(item => item.path === rel)) files.push({ path: rel, sha256: digest(text) });
    const lines = text.split("\n");
    for (let index = 0; index < lines.length; index++) {
      if(budgetReached(resolved))return;
      const start = index + 1;
      let line = lines[index].trim(),continued=0;
      while (line.endsWith("\\") && index + 1 < lines.length) {
        if(bounded && (++continued>32 || line.length+lines[index+1].length>8192)){
          issues.push({path:rel,line:start,reason:"Requirements logical line budget"});return;
        }
        line = line.slice(0, -1) + lines[++index].trim();
      }
      if(bounded&&line.length>8192){issues.push({path:rel,line:start,reason:"Requirements logical line budget"});return;}
      line = line.replace(/\s+#.*$/, "").trim();
      if (!line || line.startsWith("#")) continue;
      const include = line.match(/^(?:-r\s*|--requirement(?:=|\s+))(.+)$/);
      const constraint = line.match(/^(?:-c\s*|--constraint(?:=|\s+))(.+)$/);
      if (include || constraint) {
        const target = (include ?? constraint)![1].replace(/^["']|["']$/g, "");
        if (/[:$]/.test(target)) { issues.push({ path: rel, line: start, reason: "Remote or variable requirements include unsupported" }); continue; }
        await parse(path.resolve(path.dirname(resolved), target), constraint ? "constraint" : kind, [...stack, resolved]);
        continue;
      }
      const match = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9_, .-]+\])?\s*((?:(?:===|~=|==|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+\s*,?\s*)*)(?:;\s*(.+))?$/);
      if (!match) { issues.push({ path: rel, line: start, reason: "Unsupported requirements syntax; line content omitted" }); continue; }
      const name = match[1].toLowerCase().replace(/[-_.]+/g, "-");
      declarations.push({ name, extras: match[2] ?? null, constraint: match[3].trim(), marker: match[4] ?? null,
        manifest: rel, line: start, kind, responsibility: responsibility(name) });
    }
  }
  for (const manifest of [...manifests].sort()) await parse(path.join(root, manifest), "requirement", []);
  return { declarations, files, issues, installedVersions: "unknown until supplied by an environment snapshot",
    markerPolicy: "Markers and extras are recorded without resolution. Constraints do not establish installation." };
}

export function validateSnapshot(value: unknown): PythonSnapshot {
  assertContract("snapshot", value);
  const data = value as PythonSnapshot;
  if (!data || data.schemaVersion !== "1.0" || typeof data.environmentId !== "string" || !data.environmentId.trim() ||
      !["local", "image-build", "deployed"].includes(data.origin) || typeof data.pythonVersion !== "string" ||
      !data.pythonVersion || typeof data.collectedAt !== "string" || !Number.isFinite(Date.parse(data.collectedAt)) ||
      (data.opensslVersion !== null && typeof data.opensslVersion !== "string") ||
      (data.imageDigest !== null && (typeof data.imageDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(data.imageDigest))) ||
      !Array.isArray(data.errors) || data.errors.some(item => typeof item !== "string") ||
      !Array.isArray(data.packages) || data.packages.some(item => !item || typeof item.name !== "string" || !item.name ||
        typeof item.version !== "string" || !item.version)) throw new Error("Invalid Python snapshot schema or provenance.");
  return data;
}

const COLLECTOR = [
  "import sys, sysconfig, json, datetime, pathlib",
  "from importlib.metadata import distributions",
  "result = dict(pythonVersion=sys.version.split()[0], opensslVersion=None, packages=[], errors=[])",
  "try:",
  " import ssl",
  " result['opensslVersion'] = ssl.OPENSSL_VERSION",
  "except Exception:",
  " result['errors'].append('Python ssl capability unavailable')",
  "try:",
  " paths = sorted(set([sysconfig.get_path('purelib'), sysconfig.get_path('platlib')]))",
  " executable = pathlib.Path(sys.executable)",
  " environment = executable.parent if sys.platform == 'win32' and executable.parent.name.lower() != 'scripts' else executable.parent.parent",
  " config = environment / 'pyvenv.cfg'",
  " if config.exists():",
  "  local = environment / ('Lib/site-packages' if sys.platform == 'win32' else 'lib/python' + str(sys.version_info.major) + '.' + str(sys.version_info.minor) + '/site-packages')",
  "  include_base = any(line.strip().lower() == 'include-system-site-packages = true' for line in config.read_text().splitlines())",
  "  paths = sorted(set(([str(local)] + paths) if include_base else [str(local)]))",
  " result['packages'] = sorted([dict(name=d.metadata['Name'], version=d.version) for d in distributions(path=paths) if d.metadata['Name']], key=lambda p: (p['name'].lower(), p['version']))",
  "except Exception:",
  " result['errors'].append('Installed package metadata collection failed')",
  "result['collectedAt'] = datetime.datetime.now(datetime.timezone.utc).isoformat()",
  "print(json.dumps(result))",
].join("\n");

export async function collectPython(executable: string, environmentId: string, origin: PythonSnapshot["origin"], imageDigest: string | null) {
  const command = /[\\/]/.test(executable) ? path.resolve(executable) : executable;
  const { stdout } = await promisify(execFile)(command, ["-I", "-S", "-c", COLLECTOR], {
    cwd: tmpdir(), timeout: 15000, maxBuffer: 8 * 1024 * 1024, windowsHide: true,
  });
  return validateSnapshot({ ...JSON.parse(stdout), schemaVersion: "1.0", environmentId, origin, imageDigest });
}
