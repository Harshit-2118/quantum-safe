/** Local aggregate explanation of a previously produced scanner report; never reads source paths. */
import {resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {readBounded} from "./explain-review-pair";
import {parseComparisonInput} from "../src/lib/comparison-input";
import {readTlsSourceReport,readTlsSourceRestricted,TLS_ADMISSION_COUNTS,TLS_SOURCE_REASONS} from "../src/lib/source-tls-report";
const knownStatuses=["parsed","parse-error","syntax-error","parser-unavailable","annotation-error","unsupported-language","size-limit","project-limit","project-invalid-virtual-path","project-declaration-only","line-length-limit","syntax-line-break-mismatch"] as const;
type ParserStatus=typeof knownStatuses[number]|"other";
type Row={path:string;status:string;flow?:{limitReached?:boolean;project?:{incomplete?:boolean}}};
type Receipt={schemaVersion:string;format?:string;summary:{totalFilesScanned:number;totalFindings:number;incomplete:boolean};
 sourceTls?:unknown;syntaxAnalysis?:{pythonAnalyzerVersion:string|null;files:Row[]};coverage?:{skipped:unknown[];errors:unknown[];longLines:unknown[]};provenance?:{sourceFiles?:unknown[];options?:{exclusions:string[]}}};
const count=(v:unknown):v is number=>Number.isSafeInteger(v)&&Number(v)>=0;
/** Only after actual inventory or restricted report validation, or explicit synthetic receipt tests. */
export function projectCoverage(report:Receipt) {
 const restricted=report.format==="quantumsafe-redacted";
 const tls=restricted?readTlsSourceRestricted(report.sourceTls):readTlsSourceReport(report.sourceTls);
 if(!report.summary||!count(report.summary.totalFilesScanned)||!count(report.summary.totalFindings)||typeof report.summary.incomplete!=="boolean")throw Error("invalid receipt");
 const language=(key:"python"|"node")=>{
  const a=tls?.admission?.[key];const s=tls?.coverage[key];
  return {scope:"bounded-static-TLS-project",mode:s?.mode??"unavailable",
   counts:a?Object.fromEntries(TLS_ADMISSION_COUNTS.map(k=>[k,a[k]])):null,
   reasons:s?.reasons.filter(r=>TLS_SOURCE_REASONS.includes(r))??[],
   note:"Language groups are a scoped scanner census, not all repository files."};
 };
 const syntax=report.syntaxAnalysis?.files;
 let parserCounts:Record<string,number>|null=null,partialParsed:number|null=null;
 if(!restricted&&Array.isArray(syntax)){
  parserCounts=Object.fromEntries([...knownStatuses,"other"].map(s=>[s,0]));partialParsed=0;
  const paths=new Set<string>();for(const f of syntax){
   if(paths.has(f.path))throw Error("duplicate syntax receipt");paths.add(f.path);
   const s:ParserStatus=knownStatuses.includes(f.status as typeof knownStatuses[number])?f.status as ParserStatus:"other";
   parserCounts[s]++;
   if(s==="parsed"&&(f.flow?.limitReached||f.flow?.project?.incomplete))partialParsed++;
  }
 }
 const cov=report.coverage;
 return {format:"quantumsafe-coverage-explanation",version:1,restricted,
  inventory:{scanned:report.summary.totalFilesScanned,observations:report.summary.totalFindings,incomplete:report.summary.incomplete},
  languages:{python:language("python"),node:language("node")},pythonParserRequested:restricted?null:report.syntaxAnalysis?report.syntaxAnalysis.pythonAnalyzerVersion!==null:null,parserStatuses:parserCounts,parsedWithFlowLimits:partialParsed,
  // These are overlapping entry counts, not categories to sum.
  reportedSkippedEntries:cov?.skipped?.length??null,reportedErrorEntries:cov?.errors?.length??null,
  reportedLongLineEntries:cov?.longLines?.length??null,
  configuredExclusionRules:!restricted&&report.provenance?.sourceFiles?.length&&report.provenance?.options?.exclusions?report.provenance.options.exclusions.length:null,
  excludedFileCount:null,unsupportedOutsideCensus:null,
  next:"Use explicit Python syntax support and the installed JS/TS parser; enable source-tls-project for bounded admission counts. Excluded paths are never walked for this diagnostic."};
}
async function main(args:string[]){
 if(args.length===1&&args[0]==="--help"){console.log("Usage: explain-coverage INVENTORY_REPORT [--json]");return 0;}
 if(!(args.length===1||args.length===2&&args[1]==="--json")||args[0].startsWith("-")){console.log(JSON.stringify({status:"invalid-arguments",exit:3}));return 3;}
 try{
  const raw=parseComparisonInput(readBounded(args[0])) as Receipt;
  const {assertContract}=await import("../src/lib/report-contracts");
  assertContract(raw.format==="quantumsafe-redacted"?"redacted":"inventory",raw);
  const view=projectCoverage(raw);
  if(args.includes("--json"))console.log(JSON.stringify(view));
  else {
   console.log("File coverage (static scanner receipts only)");
   console.log("Scanned "+view.inventory.scanned+"; observations "+view.inventory.observations+"; incomplete "+view.inventory.incomplete);
   for(const key of ["python","node"] as const){const x=view.languages[key];console.log(key+": "+x.mode+"; "+(x.counts?Object.entries(x.counts).map(([k,v])=>k+" "+v).join(", "):"admission census unavailable"));}
   console.log("Parser status counts: "+(view.parserStatuses?Object.entries(view.parserStatuses).filter(([,v])=>v).map(([k,v])=>k+" "+v).join(", "):"unavailable"));
   console.log("Excluded file count unavailable. "+view.next);
  }
  return 0;
 }catch{console.log(JSON.stringify({status:"coverage-unavailable",exit:5}));return 5;}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))void main(process.argv.slice(2)).then(x=>process.exitCode=x);
