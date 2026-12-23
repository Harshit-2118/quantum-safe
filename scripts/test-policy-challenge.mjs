/* Scanner-owned deterministic compare test. All test inputs are synthetic report objects, never executable project source. */
import {readFileSync,writeFileSync,existsSync} from "node:fs";
import {resolve,dirname} from "node:path";
import {pathToFileURL,fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
const base=resolve("."), self=dirname(fileURLToPath(import.meta.url));
const locate=(p)=>pathToFileURL(resolve(base,p)).href;
const hash=(text)=>createHash("sha256").update(text).digest("hex");
const fixtures=["policy-semantic-matrix.json","policy-independent-matrix.json"].map(f=>readFileSync(self+"/fixtures/"+f,"utf8"));
const marker="UNSHAREABLE_POLICY_CANARY_9e441";
const {compareReports}=await import(locate("src/lib/report-comparison.ts"));
const {readTlsSourceReport,TLS_SOURCE_UNVERIFIED}=await import(locate("src/lib/source-tls-report.ts"));
const {analyzeKdf}=await import(locate("src/lib/kdf-parameters.ts"));
const {parseComparisonInput}=await import(locate("src/lib/comparison-input.ts"));
const hasCandidate=existsSync(resolve("src/lib/policy-diff.ts"));
const candidate=hasCandidate?await import(locate("src/lib/policy-diff.ts")):null;
const contract=hasCandidate?await import(locate("src/lib/policy-diff-contract.ts")):null;
const familyList=["python-tls","node-tls","python-jwt","python-kdf","node-kdf","python-password","python-aes","node-aes","python-nacl"];
function groupBy(items,key){const out=Object.create(null);for(const x of items)(out[key(x)]??=[]).push(x);return out;}
const isSource=(s)=>Object.hasOwn(s,"tls");
const sourcePath=(i)=>i===1?"shared/a.py":"shared/a.ts";
const claims=["exp","nbf","iat","aud","iss","sub","jti"];
function tlsOf(side,other){
 if(!isSource(side))return undefined;
 const present=new Set([...side.tls,...(other.tls??[])].map(r=>r[0]));
 if(present.size===0)present.add("python");
 const priorCount={python:0,node:0};
 const observations=[];
 function location(lang){return lang==="python"?1:2;}
 for(const [lang,kind,setting,value] of side.tls){
   if(side.missing===lang||side.scope==="web"&&lang==="python")continue;
   const pos=++priorCount[lang],input=location(lang);
   const config=kind==="configuration";
   const row={input,line:9+pos,column:1+pos,consumer:lang==="python"?(config?"python.requests.session":"python.requests.request"):(config?"node.https.agent":"node.https.get"),role:config?"configuration-only":"client",confidence:kind==="declaration"?"conditional":"high",settings:setting==="other"?[]:[{name:setting,value}]};
   if(kind==="declaration"&&side.tls.some(r=>r[0]===lang&&r[1]==="wrapper")){row.line=2;row.column=2;}
   if(kind==="wrapper"){row.line=2;row.column=2;row.invocation={line:20+pos,column:1};}
   if(kind==="same-client"&&observations.length){observations.at(-1).settings.push({name:setting,value});continue;}
   observations.push(row);
 }
 const coverage={};
 const census={};
 for(const lang of ["python","node"]){
   const absent=!present.has(lang)||side.missing===lang||side.scope==="web"&&lang==="python";
   const limited=!absent&&side.partial;
   const reasons=limited?[side.partial==="parse-error"?"analysis-failed":"input-budget"]:[];
   coverage[lang]={mode:absent?"not-inspected":limited?"partial":"bounded",inputs:absent?0:1,reasons};
   const skipped=limited&&side.partial!=="parse-error"?1:0,failed=limited&&side.partial==="parse-error"?1:0;
   const admitted=absent?0:1,parsed=admitted-failed;
   census[lang]={discovered:admitted+skipped,eligible:admitted+skipped,admitted,parsed,analyzed:parsed,unsupported:0,skipped,failed,notParsed:0,notAnalyzed:0,reasons};
 }
 const o={version:"tls-source-1",evidenceKind:"static-configuration",scope:side.scope==="web"?"web-upload":"local-project",coverage,boundaries:TLS_SOURCE_UNVERIFIED,observations};
 if(side.scope!=="web"){
   o.projectGraph={version:"tls-project-1",inputs:2,python:{members:coverage.python.inputs?[1]:[],reasons:[]},node:{members:coverage.node.inputs?[2]:[],reasons:[]}};
   o.admission={version:"tls-admission-1",...census};
 }
 if(side.corrupt==="caller-member"&&observations[0])observations[0].invocation={input:3,line:92,column:7};
 if(side.corrupt==="line-zero"&&observations[0])observations[0].line=0;
 if(side.corrupt==="same-row-conflict"&&observations[0])observations[0].settings.push({name:"trust-chain",value:"disabled"});
 return o;
}
function factInventory(side,togetherTLS){
 const grouped=groupBy(side.facts??[],t=>t[0]);
 const inventory=[];
 const opaque=side.opaque||togetherTLS;
 for(const [kind,entries] of Object.entries(grouped)){
   if(kind==="unsupported")continue;
   const values=Object.fromEntries(entries.map(([_,setting,v])=>[setting,v]));
   let algorithm,flow;
   const common={conditional:false,evidence:[],keySizeStatus:"unverified",method:"bounded-private-static-flow"};
   if(kind==="jwt"){
     algorithm="PyJWT API";
     const signature=values.signature??"omitted";
     const checks=Object.fromEntries(claims.map(c=>[c,values[c]??"omitted"]));
     flow={...common,algorithm,resolvedCallee:"jwt.decode",operation:"token-decoding",algorithmStatus:"unresolved-key-type",jwt:{algorithmSelection:"omitted",algorithms:[],warnings:[...(signature==="disabled"?["signature-verification-disabled"]:[]),...claims.filter(c=>checks[c]==="disabled").map(c=>"claim-check-disabled-"+c)],verifySignature:signature,strictAudience:"omitted",claimChecks:checks,claimArguments:{issuer:"omitted",audience:"omitted",subject:"omitted"},requiredClaims:[],requiredClaimsStatus:"omitted"}};
   } else if(kind==="kdf"){
     const pbkdf2=Object.hasOwn(values,"iterations");
     algorithm=pbkdf2?"PBKDF2 API":"scrypt API";
     flow={...common,algorithm,resolvedCallee:pbkdf2?"hashlib.pbkdf2_hmac":"hashlib.scrypt",operation:"key-derivation",algorithmStatus:"known-family",kdf:analyzeKdf(algorithm,Object.fromEntries(Object.entries(values).filter(([,v])=>typeof v==="number")))};
   } else {
     algorithm="AES-GCM";
     const keySource=values["key-source"]??"unknown";
     flow={...common,algorithm,resolvedCallee:"cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt",operation:"encryption",algorithmStatus:"known-family",method:"bounded-private-aes",aes:{version:"aes-static-1",provider:"cryptography",mode:"GCM",role:"encrypt",direction:"encrypt",keySource,ivSource:"unknown",nonceSource:"caller-supplied",counterSource:"unknown",authentication:"appended-tag",tagFormat:"appended",nonceArgument:"supplied",reasons:keySource==="literal"?["literal-key"]:[],...(keySource==="literal"?{keyBytes:16}:{})}};
   }
   const row={id:"synthetic-"+kind,path:opaque?"file-0001":side.rename?"moved/a.py":sourcePath(1),line:5,column:2,assessment:"needs-review",evidenceScope:opaque?"metadata-only":"source-bound",dataFlow:flow};
   if(side.review)row.review={decisionApplied:false,privateNarrative:marker+side.review};
   if(side.canary){row.note=marker;row.dataFlow.evidence=[{kind:"call",line:5,path:marker}];}
   if(side.corrupt==="invented-provider")flow.resolvedCallee="unapproved."+marker;
   const locations=side.duplicate?[row,{...row}]:[row];
   inventory.push({algorithm,occurrences:locations.length,locations});
 }
 return inventory;
}
function render(side,other){
 if(side.restricted){
    const r={schemaVersion:"1.0",format:"quantumsafe-redacted",toolVersion:"tool",summary:{incomplete:false,totalFilesScanned:1,totalFindings:1},inventory:[{algorithm:"MD5",occurrences:1,findings:[{ordinal:1}]}]};
    if(side.corrupt==="extra-projection")r.sourceTls={observations:[{fakePolicy:marker}]};
    return r;
 }
 const togetherTLS=isSource(side)||isSource(other);
 const tls=tlsOf(side,other);
 const paths=[side.rename?"moved/a.py":sourcePath(1),sourcePath(2)];
 if(side.order==="reverse")paths.reverse();
 const inventory=factInventory(side,togetherTLS);
 const out={schemaVersion:"1.13",summary:{totalFilesScanned:2,totalFindings:inventory.reduce((a,r)=>a+r.occurrences,0)+(side.corrupt==="summary"?1:0),incomplete:!!(side.partial||side.missing)},inventory,
 provenance:{ruleSetVersion:side.rules??"rules",toolVersion:side.tool??"tool",projectIdentity:side.identity??"synthetic-root",findingIdVersion:side.idVersion??"qs1",sourceFiles:(side.opaque||togetherTLS)?[]:paths.map(path=>({path})),options:{exclusions:side.excluded??[]}},
 syntaxAnalysis:{analyzerVersion:side.missing==="node"?"unavailable":"node",pythonAnalyzerVersion:side.missing==="python"?null:"py",files:paths.map(path=>({path:(side.opaque||togetherTLS)?(path.endsWith(".py")?"file-0001":"file-0002"):path,status:side.missing===(path.endsWith(".py")?"python":"node")?"parser-unavailable":"parsed",flow:{limitReached:false}}))},
 coverage:{skipped:side.partial?[{path:sourcePath(1),reason:side.partial}]:[],errors:[],longLines:[]},
 ...(tls?{sourceTls:tls}:{}),...(side.runtime?{python:{runtime:{note:marker}}}:{}),};
 if(side.canary)out.provenance.narrative=marker;
 return out;
}
const raw=(side,other)=> side.corrupt==="utf8"?new Uint8Array([0xff]):side.corrupt==="duplicate-json"?
 new TextEncoder().encode('{"inventory":[],"inventory":[]}'):new TextEncoder().encode(JSON.stringify(render(side,other)));
const checked=(doc)=>{
 if(doc.sourceTls&&doc.schemaVersion==="1.13"&&!readTlsSourceReport(doc.sourceTls))throw Error("invalid TLS input");
 return doc;
};
const mixedFamily=(f)=>f==="combined"?familyList: f==="tls"?familyList.slice(0,2): f==="facts"?familyList.slice(2):familyList;
const aggregateRows=(xs,side,setting)=>Object.fromEntries([...new Set(xs.filter(x=>x[side]&&(!setting||x.setting===setting)).map(x=>String(x.value)))].map(v=>[v,xs.filter(x=>String(x.value)===v&&(!setting||x.setting===setting)).reduce((a,x)=>a+x[side],0)]));
const same=(a,b)=>JSON.stringify(Object.entries(a).sort())===JSON.stringify(Object.entries(b).sort());
function assess(c,doc){
 const sections=doc.sections.filter(s=>mixedFamily(c.family).includes(s.family));
 const rows=sections.flatMap(s=>s.rows).filter(r=>c.family!=="tls"||(
   r.operation==="client"&&!r.context.startsWith("lexical-with-invocations:")&&
   r.context!=="direct-or-uncalled:conditional"));
 const states=new Set(sections.map(s=>s.status));
 const e=c.expect.state, ck=c.expect.checks, bad=[];
 const fail=(ok,label)=>{if(!ok)bad.push(label);};
 const noSites=sections.every(s=>s.siteChanges.length===0);
 const opaque=c.before.opaque||c.after.opaque||c.family==="tls"||c.family==="privacy";
 if(opaque)fail(noSites,"unsafe site attribution");
 if(e==="changed"||e==="changed-no-sites")fail(states.has("observed-distribution-changed"),"missed policy change");
 if(e==="unchanged"||e==="unchanged-no-sites")fail(!states.has("observed-distribution-changed"),"false policy change");
 if(e==="unchanged-client")fail(!rows.length,"non-client counted as client");
 if(e==="coverage"){
   fail(states.has("coverage-changed")||states.has("insufficient-evidence"),"coverage loss or absence hidden");
   fail(rows.every(r=>r.delta===null||sections.some(s=>s.status==="observed-distribution-changed"&&s.rows.includes(r))),"unsupported direction under coverage loss");
 }
 if(e==="blocked")fail(doc.inventory.reasons.includes(ck.reason)&&!states.has("observed-distribution-changed"),"provenance mismatch promoted");
 if(e==="blocked-sites"||e==="changed-no-sites"||e==="unchanged-no-sites")fail(noSites,"unsafe continuity");
 if(e==="unavailable")fail(rows.length===0&&noSites,"unavailable data promoted");
 if(e==="reject")fail(false,"invalid input accepted");
 const setting=c.name.toLowerCase().includes("hostname")?"hostname-check":c.family==="tls"?"trust-chain":
  c.family==="facts"&&[...(c.before.facts??[]),...(c.after.facts??[])].some(t=>t[0]==="jwt")?"verify-signature":null;
 if(ck.before)fail(same(aggregateRows(rows,"before",setting),ck.before),"wrong before distribution");
 if(ck.after)fail(same(aggregateRows(rows,"after",setting),ck.after),"wrong after distribution");
 if(ck.total!==undefined)fail(aggregateRows(rows,"before","trust-chain").disabled+aggregateRows(rows,"before","trust-chain").enabled===ck.total,"wrong population size");
 if(ck.unchangedHostname)fail(!rows.some(r=>r.setting==="hostname-check"&&r.delta!==0),"unchanged hostname misreported");
 fail(!JSON.stringify(doc).includes(marker),"privacy canary disclosed");
 return bad;
}
function run(c){
 let before,after;
 try{before=checked(parseComparisonInput(raw(c.before,c.after)));after=checked(parseComparisonInput(raw(c.after,c.before)));}
 catch{return {id:c.id,baseline:"rejected-preflight",candidate:hasCandidate?(c.expect.state==="reject"?"pass":"unusable-fixture"):"not-installed",checks:c.expect.state==="reject"?[]:["fixture preflight"]};}
 let baseline;
 try{
   const v=compareReports(before,after);
   baseline={mode:v.mode,delta:v.observationDelta,changedEvidence:v.counts.changedEvidence,reasons:v.reasons,detail:"not-supported"};
 }catch{baseline="rejected";}
 if(!hasCandidate)return {id:c.id,baseline,candidate:"not-installed",checks:[]};
 // The inputs below require the real report validator dispatch (and per-report
 // cross-record integrity). The pure adapter intentionally does not substitute it.
 if(c.id==="PD-A22"||c.id==="PD-H07")return {id:c.id,baseline,candidate:"blocked-native-input",checks:[]};
 try{
   const got=candidate.comparePolicyDiff(before,after);
   if(!contract.readPolicyDiff(JSON.parse(JSON.stringify(got))))return {id:c.id,baseline,candidate:"fail",checks:["candidate rejected by own reader"]};
   const checks=assess(c,got);
   const text=candidate.policyDiffText(got);
   if(text.includes(marker)||JSON.stringify(got).includes(marker))checks.push("protected output privacy");
   const reversed=candidate.comparePolicyDiff(after,before);
   const swapped=(rows)=>rows.map(({before:b,after:a,delta,...fact})=>({...fact,before:a,after:b,delta:delta===null?null:-delta}));
   const normalized=(x)=>JSON.stringify(x,Object.keys(x).sort());
   for(const section of got.sections){
     const other=reversed.sections.find(s=>s.family===section.family);
     if(!other || section.beforeCoverage!==other.afterCoverage || section.afterCoverage!==other.beforeCoverage ||
        section.status!==other.status || JSON.stringify(swapped(section.rows).map(normalized))!==JSON.stringify(other.rows.map(normalized)))
       checks.push("reversal changed supported facts or limits");
   }
   const selfResult=candidate.comparePolicyDiff(before,before);
   if(selfResult.sections.some(s=>s.rows.some(r=>r.delta!==0&&r.delta!==null)||s.siteChanges.length))checks.push("self comparison reported change");
   const missed=checks.some(x=>x.startsWith("missed")||x.startsWith("wrong "));
   const falsePositive=checks.some(x=>x.startsWith("false policy")||x.startsWith("unsafe")||x.includes("promoted"));
   const unsupportedRemediation=checks.some(x=>x.includes("under coverage loss")||x.includes("coverage loss"));
   return {id:c.id,baseline,candidate:checks.length?"fail":"pass",checks,missed,falsePositive,unsupportedRemediation};
 }catch(error){if(process.env.QS_POLICY_CHALLENGE_DEBUG)console.error(c.id,error.message);return {id:c.id,baseline,candidate:c.expect.state==="reject"?"pass":"fail",checks:c.expect.state==="reject"?[]:["unexpected candidate rejection"]};}
}
function artificial(){
 const byId=Object.fromEntries(fixtures.flatMap(s=>JSON.parse(s)).map(x=>[x.id,x]));
 const section=(family,status,rows=[],siteChanges=[])=>({family,status,rows,siteChanges});
 const row=(value,before,after,delta)=>({setting:"trust-chain",value,before,after,delta});
 const minimal=(sections)=>({sections,inventory:{reasons:[]}});
 const cases=[
   ["PD-A01",minimal([section("python-tls","comparable-distribution-unchanged")]),"missed policy change"],
   ["PD-H05",minimal([section("python-tls","observed-distribution-changed",[row("disabled",1,0,-1)])]),"wrong after distribution"],
   ["PD-H04",minimal([section("python-jwt","comparable-distribution-unchanged",[],[{inventedOrdinal:1}])]),"unsafe site attribution"],
   ["PD-A09",minimal([section("python-tls","observed-distribution-changed",[row("disabled",1,0,-1)])]),"coverage loss or absence hidden"],
 ];
 for(const [id,obj,code] of cases)if(!assess(byId[id],obj).includes(code))throw Error("artificial perturbation escaped");
 return cases.length;
}
const artificialControls=artificial();
const rows=fixtures.map((bytes,i)=>({suite:i?"independent":"semantic",fixtureSha256:hash(bytes),cases:JSON.parse(bytes).map(run)}));
const out=process.env.QS_POLICY_CHALLENGE_OUTPUT;
const payload={fidelity:"node-v24-typestrip-pure-module; not Ajv, CLI, installed TypeScript or handler",runtime:process.version,artificialControls,rows};
if(out)writeFileSync(out,JSON.stringify(payload,null,2)+"\n");
for(const suite of rows){
 const counts=groupBy(suite.cases,c=>c.candidate);
 console.log(suite.suite,JSON.stringify(Object.fromEntries(Object.entries(counts).map(([k,v])=>[k,v.length]))));
}
if(rows.some(s=>s.cases.some(r=>r.candidate==="fail"||r.candidate==="unusable-fixture")))process.exitCode=1;
