// Trusted scanner driver. Receives only inert validated source text on stdin;
// imports scanner-owned modules from the explicit approved checkout, never corpus code.
import {resolve,join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
import {createRequire} from "node:module";
import {createHash} from "node:crypto";
const [checkout,python]=process.argv.slice(2);
if(!checkout||!python||!isAbsolute(checkout)||!isAbsolute(python))throw Error("invalid trusted execution arguments");
const root=resolve(checkout),uri=p=>pathToFileURL(join(root,p)).href;
globalThis.__dirname=join(root,"src/lib"); // native Node ESM compatibility for trusted legacy worker loader
const {scanTextWithCoverage}=await import(uri("src/lib/scanner.ts"));
const {readCanonicalJavascriptHmac,isCanonicalHmacFamily}=await import(uri("src/lib/hmac-source-evidence.ts"));
const {annotatePython}=await import(uri("src/lib/python-source-context.ts"));
let annotateSource=null,auditFieldFinding=null;
try{({auditFieldFinding}=await import(uri("src/lib/field-purpose.ts")));}catch{/* baseline has no field advice */}
try{createRequire(uri("package.json")).resolve("typescript");({annotateSource}=await import(uri("src/lib/source-context.ts")));}
catch{/* missing parser is unavailable, never a negative case */}
let raw="";for await(const chunk of process.stdin){raw+=chunk;if(raw.length>5*1024*1024)throw Error("input limit");}
const inputs=JSON.parse(raw);
if(!Array.isArray(inputs)||inputs.length>32)throw Error("invalid input");
const knownPrefix=["hashlib.","hmac.","cryptography.","Crypto.","Cryptodome.","nacl.","bcrypt.","argon2.","jwt.","node:crypto.","crypto.","webcrypto.","jose.","ssl."];
const safeCallee=s=>typeof s==="string"&&s.length<180&&/^[a-zA-Z0-9_:.$-]+$/.test(s)&&knownPrefix.some(p=>s.startsWith(p))?s:null;
const output=[];
for(const f of inputs){
 if(typeof f.id!=="string"||!/^[A-Za-z0-9_-]+$/.test(f.id)||typeof f.source!=="string"||!["python","javascript-typescript"].includes(f.language)||
   f.sha256!==createHash("sha256").update(f.source,"utf8").digest("hex"))throw Error("invalid source identity");
 const suffix=f.sourceSuffix??(f.language==="python"?".py":".js");
 if(f.language==="python"?suffix!==".py":![".js",".jsx",".mjs",".cjs",".ts",".tsx",".mts",".cts"].includes(suffix))throw Error("invalid source suffix");
 const name="field-"+f.id+suffix;
 const scan=scanTextWithCoverage(f.source,name,4096);
 let result;
 if(f.language==="python")result=await annotatePython(f.source,python,scan.findings,name);
 else if(annotateSource)result=annotateSource(f.source,name,scan.findings);
 else result={status:"parser-unavailable",findings:scan.findings};
 const sites=new Map((result.boundSourceSites??[]).map(x=>[x.ordinal,x]));
 const callerSites=new Map((result.boundCallerSites??[]).map(x=>[x.ordinal,x.callers]));
 const hmacMarker=q=>{if(isCanonicalHmacFamily(q.rule.name)){const mac=readCanonicalJavascriptHmac(q);return !!mac&&mac.role!=="mac";}const d=q.dataFlow;if(!d||d.algorithmStatus!=="known-family"||!["SHA-256","SHA-512"].includes(q.rule.name)||d.algorithm!==q.rule.name)return false;const method=d.resolvedCallee,role=d.operation;const expected=method==="webcrypto.subtle.generateKey"?"symmetric-key-generation":method==="webcrypto.subtle.sign"?"signing":method==="webcrypto.subtle.verify"?"verification":null;if(!expected||role!==expected)return false;const has=kind=>Array.isArray(d.evidence)&&d.evidence.some(e=>e.kind===kind);return has("webcrypto-hmac-algorithm")&&(method==="webcrypto.subtle.generateKey"||has("webcrypto-hmac-key-provenance"));};
 const rows=result.findings.map((q,ordinal)=>({ordinal:ordinal+1,line:q.line,column:q.column??1,rule:q.rule.name,
  assessment:q.assessment??null,context:q.sourceContext?.kind??"unparsed",
  evidence:q.dataFlow?"bound":"text",operation:q.dataFlow?.operation??null,
  algorithmStatus:q.dataFlow?.algorithmStatus??null,callee:safeCallee(q.dataFlow?.resolvedCallee),
  method:q.dataFlow?.method??null,recommendation:q.rule.recommendation, // scanner-owned authored prose, not source
  declaredBody:q.dataFlow?.method==="python-declared-body-inventory",fieldAdvice:auditFieldFinding?auditFieldFinding(q):null,sourceAnchor:sites.has(ordinal+1)?{line:sites.get(ordinal+1).line,column:sites.get(ordinal+1).column}:null,
  ...(f.language==="javascript-typescript"&&q.dataFlow?{conditional:q.dataFlow.conditional===true}:{}),
  ...(hmacMarker(q)?{webcryptoHmac:true}:{}),
  ...(callerSites.has(ordinal+1)?{callerSites:callerSites.get(ordinal+1).map(({line,column})=>({line,column}))}:{})}));
 const flow=result.flowSummary;
 output.push({id:f.id,sha256:f.sha256,language:f.language,status:result.status,discoveredLines:scan.inspectedLines+scan.omittedLines,
  omittedLines:scan.omittedLines,regexErrors:scan.regexErrors,findingLimitReached:!!scan.findingLimitReached,
  flow:flow?{resolvedCalls:flow.resolvedCalls,unresolvedCalls:flow.unresolvedCalls,limitReached:flow.limitReached,skippedCalls:flow.skippedCalls}:null,rows});
}
console.log(JSON.stringify({version:1,runtime:process.version,python:"explicit",nodeParser:!!annotateSource,files:output}));
