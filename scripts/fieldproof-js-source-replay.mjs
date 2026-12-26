// Trusted actual JS/TS source replay using exact supplied inert bytes on stdin.
// No target source imports, evaluation, filesystem resolution or runtime calls.
import {resolve,join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
import {createRequire} from "node:module";
import {createHash} from "node:crypto";
const [checkout]=process.argv.slice(2);
if(!checkout||!isAbsolute(checkout))throw Error("invalid trusted scanner argument");
const root=resolve(checkout),uri=p=>pathToFileURL(join(root,p)).href;
globalThis.__dirname=join(root,"src/lib");
const {scanTextWithCoverage}=await import(uri("src/lib/scanner.ts"));
const {auditFieldFinding}=await import(uri("src/lib/field-purpose.ts"));
const {readCanonicalJavascriptHmac}=await import(uri("src/lib/hmac-source-evidence.ts"));
let annotateSource=null,parserVersion=null;
try {
 const req=createRequire(uri("package.json"));req.resolve("typescript");parserVersion=req("typescript").version;
 ({annotateSource}=await import(uri("src/lib/source-context.ts")));
}catch(e){if(e.code!=="MODULE_NOT_FOUND"&&e.code!=="ERR_MODULE_NOT_FOUND")throw e;}
let raw="";for await(const chunk of process.stdin){raw+=chunk;if(raw.length>4*1024*1024)throw Error("input limit");}
const inputs=JSON.parse(raw);if(!Array.isArray(inputs)||inputs.length>32)throw Error("invalid input");
const ids=new Set(),hashes=new Set(),output=[];
const safeCallee=s=>typeof s==="string"&&s.length<180&&/^[a-zA-Z0-9_:.$-]+$/.test(s)&&/^(?:node:crypto\.|crypto\.|webcrypto\.|jose\.)/.test(s)?s:null;
for(const f of inputs){
 if(!f||typeof f.id!=="string"||!/^[A-Za-z0-9_-]+$/.test(f.id)||ids.has(f.id)||hashes.has(f.sha256)||
    typeof f.source!=="string"||![".js",".ts",".mjs",".mts",".cjs",".cts",".jsx",".tsx"].includes(f.extension)||
    f.sha256!==createHash("sha256").update(f.source,"utf8").digest("hex"))throw Error("invalid source identity");
 ids.add(f.id);hashes.add(f.sha256);
 const name="field-"+f.id+f.extension,scan=scanTextWithCoverage(f.source,name,4096);
 const result=annotateSource?annotateSource(f.source,name,scan.findings):{status:"parser-unavailable",findings:scan.findings};
 const sites=new Map((result.boundSourceSites??[]).map(x=>[x.ordinal,x]));
 const callers=new Map((result.boundCallerSites??[]).map(x=>[x.ordinal,x.callers]));
 const rows=result.findings.map((q,i)=>{
  const flow=q.dataFlow,callee=safeCallee(flow?.resolvedCallee),operation=flow?.operation??null;
  const kinds=new Set(flow?.evidence?.map(e=>e.kind)??[]);
  const hmacRoles={"webcrypto.subtle.generateKey":"symmetric-key-generation","webcrypto.subtle.sign":"signing","webcrypto.subtle.verify":"verification"};
  const typedMac=readCanonicalJavascriptHmac(q);
  const webcryptoHmac=(!!typedMac&&typedMac.role!=="mac")||Boolean(callee&&Object.hasOwn(hmacRoles,callee)&&operation===hmacRoles[callee]&&
    ["SHA-256","SHA-512"].includes(q.rule.name)&&flow?.algorithmStatus==="known-family"&&kinds.has("webcrypto-hmac-algorithm")&&
    (callee==="webcrypto.subtle.generateKey"||kinds.has("webcrypto-hmac-key-provenance")));
  return {ordinal:i+1,line:q.line,column:q.column??1,rule:q.rule.name,assessment:q.assessment??null,context:q.sourceContext?.kind??"unparsed",
   evidence:flow?"bound":"text",operation,algorithmStatus:flow?.algorithmStatus??null,callee,method:flow?.method??null,
   recommendation:q.rule.recommendation,declaredBody:false,fieldAdvice:auditFieldFinding(q),
   sourceAnchor:sites.has(i+1)?{line:sites.get(i+1).line,column:sites.get(i+1).column}:null,
   ...(flow?{conditional:flow.conditional===true}:{}),...(callers.has(i+1)?{callerSites:callers.get(i+1).map(({line,column})=>({line,column}))}:{}),
   ...(webcryptoHmac?{webcryptoHmac:true}:{})};
 });
 const fs=result.flowSummary;output.push({id:f.id,sha256:f.sha256,language:"javascript-typescript",
 syntaxLanguage:/\.[cm]?tsx?$/.test(f.extension)?"typescript":"javascript",status:result.status,discoveredLines:scan.inspectedLines+scan.omittedLines,
 omittedLines:scan.omittedLines,regexErrors:scan.regexErrors,findingLimitReached:!!scan.findingLimitReached,
 flow:fs?{resolvedCalls:fs.resolvedCalls,unresolvedCalls:fs.unresolvedCalls,limitReached:fs.limitReached,skippedCalls:fs.skippedCalls}:null,rows});
}
console.log(JSON.stringify({version:1,runtime:process.version,nodeParser:!!annotateSource,parserVersion,files:output}));
