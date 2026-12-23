import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { readTlsSourceObservation, TLS_SOURCE_RAW_LIMIT, type TlsSourceObservation } from "./source-tls-report";

type WorkerInput = {path:string;source:string};
type WorkerResult = {file:string;result?:unknown;limited:boolean;projectReasons?:unknown};
export const TLS_PROJECT_FAILURES = ["local-missing","local-ambiguous","local-unsupported","parse-failure","graph-budget","cycle"] as const;
export type TlsProjectFailure = typeof TLS_PROJECT_FAILURES[number];
export function checkedProjectReasons(value:unknown):TlsProjectFailure[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > TLS_PROJECT_FAILURES.length ||
      !value.every(reason=>TLS_PROJECT_FAILURES.some(allowed=>allowed===reason)))
    throw new Error("Project TLS analysis returned invalid coverage.");
  return TLS_PROJECT_FAILURES.filter(reason=>value.includes(reason));
}
export type PrivateTlsObservation = TlsSourceObservation & {file:string;callerFile?:string};
export const PYTHON_TLS_TRANSPORT_REASONS = [
  "invalid-json","invalid-envelope","unsupported-version","input-count","input-bytes","worker-error",
] as const;

export function readPythonTlsBatch(raw:unknown, expected:number, versioned:boolean) {
  if (!versioned && Array.isArray(raw) && raw.length===expected)
    return {rows:raw as WorkerResult[],rejected:false};
  if (!versioned || !raw || typeof raw!=="object" || Array.isArray(raw)) throw new Error("Python TLS response invalid.");
  const wire=raw as Record<string,unknown>;
  const exact=(value:object,keys:string[])=>Object.keys(value).length===keys.length && keys.every(key=>Object.hasOwn(value,key));
  if (wire.version!==1 || !exact(wire,["version","status","reasons","counts","results"]) ||
      !Array.isArray(wire.reasons) || !Array.isArray(wire.results) ||
      !wire.counts || typeof wire.counts!=="object" || Array.isArray(wire.counts))
    throw new Error("Python TLS response invalid.");
  const counts=wire.counts as Record<string,unknown>;
  if (!exact(counts,["received","returned","limited"])) throw new Error("Python TLS response invalid.");
  const reasons=wire.reasons;
  if (wire.status==="rejected") {
    if ((counts.received!==null && counts.received!==expected) || counts.returned!==0 || counts.limited!==0 ||
        wire.results.length || wire.reasons.length!==1 ||
        !PYTHON_TLS_TRANSPORT_REASONS.some(reason=>reason===reasons[0]))
      throw new Error("Python TLS response invalid.");
    return {rows:[] as WorkerResult[],rejected:true,reason:reasons[0] as typeof PYTHON_TLS_TRANSPORT_REASONS[number]};
  }
  if (counts.received!==expected || counts.returned!==expected || wire.results.length!==expected || wire.reasons.length ||
      counts.limited!==wire.results.filter(row=>row && typeof row==="object" && row.limited===true).length ||
      wire.status!==(counts.limited===0 ? "ok" : "partial"))
    throw new Error("Python TLS response invalid.");
  return {rows:wire.results as WorkerResult[],rejected:false};
}
const workerPath = path.join(__dirname,"python-tls-flow.py");

// Internal child adapter: execFile takes argument vectors; no shell or
// input-derived program is constructed. Timeout always terminates the child.
export type PythonTlsExecutor = (executable:string, argv:readonly string[], input:string)=>Promise<Buffer>;

export function runPythonTlsChild(executable:string,argv:readonly string[],input:string,timeout=15000):Promise<Buffer> {
  return new Promise<Buffer>((resolve,reject)=>{
    const child=execFile(executable,[...argv],{
      encoding:"buffer",maxBuffer:4*1024*1024,timeout,killSignal:"SIGKILL",windowsHide:true,cwd:tmpdir(),
    },(error,stdout)=>error ? reject(new Error("Python TLS analysis unavailable.")) : resolve(stdout));
    child.stdin?.on("error",()=>{});
    child.stdin?.end(input);
  });
}

// The scanner owns the production entry point and its fixed arguments. The
// injected executor is used only by scanner-owned transport tests.
export function createPythonTlsAnalyzer(execute:PythonTlsExecutor) {
  return async function analyzePythonTls(
    inputs:readonly WorkerInput[], localModules:readonly string[], executable:string,
    project=false, skippedPaths:readonly string[]=[], versioned=project,
  ) {
    let run:Buffer;
    try {
      // As with general Python syntax annotation, resolve an explicit relative
      // interpreter from the caller's working directory, not the worker's tmp.
      const command=/[\\/]/.test(executable) ? path.resolve(executable) : executable;
      run=await execute(command,["-I","-S","-B",workerPath,versioned ? "--batch-v1" : "--batch"],
        JSON.stringify({inputs,localModules,...(versioned ? {version:1,project} : {}),...(project ? {project:true,skippedPaths} : {})}));
    } catch {
      throw new Error("Python TLS analysis unavailable.");
    }
    let parsed:unknown;
    try {
      parsed=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(run));
    } catch {
      // JSON.parse and child errors may quote response text or private paths.
      throw new Error("Python TLS response invalid.");
    }
    const batch=readPythonTlsBatch(parsed,inputs.length,versioned);
    if (batch.rejected && "reason" in batch && (batch.reason==="input-count" || batch.reason==="input-bytes"))
      return {observations:[],limited:true,inputBudget:true,projectReasons:[] as TlsProjectFailure[],inspected:[]};
    if (batch.rejected) throw new Error("Python TLS worker rejected its bounded request.");
    const parsedRows=batch.rows;
    const observations:PrivateTlsObservation[]=[];
    const paths=new Map<string,string|null>();
    for (const input of inputs) {
      const key=project ? input.path.replace(/\\/g,"/") : input.path;
      paths.set(key,paths.has(key) ? null : input.path);
    }
    const projectReasons=new Set<TlsProjectFailure>();
    let limited=false;
    for (const [i,raw] of parsedRows.entries()) {
      const result=raw?.result as {observations?:unknown; limited?:unknown}|undefined;
      if (raw?.file!==inputs[i].path || typeof raw.limited !== "boolean" || !result ||
          result.limited !== raw.limited || !Array.isArray(result.observations)) throw new Error("Python TLS response invalid.");
      if (versioned && (Object.keys(raw).some(key=>key!=="file" && key!=="result" && key!=="limited" &&
          !(project && key==="projectReasons")) ||
          Object.keys(result).some(key=>key!=="observations" && key!=="limited")))
        throw new Error("Python TLS response invalid.");
      limited ||= raw.limited;
      if (project) for (const reason of checkedProjectReasons(raw.projectReasons ??
          (result as {projectReasons?:unknown}).projectReasons)) projectReasons.add(reason);
      else if (Object.hasOwn(raw,"projectReasons") || Object.hasOwn(result,"projectReasons"))
        throw new Error("Unexpected Python project TLS coverage.");
      if (observations.length + result.observations.length > TLS_SOURCE_RAW_LIMIT)
        return {observations:[],limited:true,inputBudget:true,projectReasons:[...projectReasons],inspected:[]};
      for (const value of result.observations) {
        if (!value || typeof value!=="object" || Array.isArray(value)) throw new Error("Python TLS response invalid.");
        const {callerFile,...wire}=value as Record<string,unknown>;
        const originalCaller=typeof callerFile==="string" ? paths.get(callerFile) : undefined;
        if (Object.hasOwn(value,"callerFile") && (!project || !originalCaller ||
            originalCaller===raw.file)) throw new Error("Python TLS caller outside the project.");
        // Consumer and caller may have the same coordinates in different files.
        // Temporarily validate cross-file shape via a dummy numeric ordinal; the
        // CLI then supplies the actual scoped ordinal and validates it again.
        const rawPoint=wire.invocation;
        if (rawPoint && typeof rawPoint==="object" && (Array.isArray(rawPoint) || Object.hasOwn(rawPoint,"input")))
          throw new Error("Unexpected private TLS ordinal.");
        const testWire=typeof callerFile==="string" && rawPoint && typeof rawPoint==="object"
          ? {...wire,invocation:{...rawPoint,input:1}} : wire;
        const row=readTlsSourceObservation(testWire);
        if (!row || !row.consumer.startsWith("python.") || (typeof callerFile==="string" && !row.invocation))
          throw new Error("Python TLS response invalid.");
        const {invocation,...closed}=row;
        observations.push({...closed,file:raw.file,
          ...(invocation ? {invocation:{line:invocation.line,column:invocation.column}} : {}),
          ...(originalCaller ? {callerFile:originalCaller} : {})});
      }
    }
    return {observations,limited,inputBudget:false,projectReasons:[...projectReasons],inspected:parsedRows.filter(row=>!row.limited).map(row=>row.file)};
  };
}

export const pythonTlsObservations=createPythonTlsAnalyzer(runPythonTlsChild);
