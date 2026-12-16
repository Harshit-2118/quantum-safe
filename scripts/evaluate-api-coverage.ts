import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import path from "node:path";
import manifest from "../tests/api-sources/manifest.json";
import {scanText} from "../src/lib/scanner";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
import {DETECTION_RULES,type Finding} from "../src/lib/crypto-rules";
import {gitProvenance} from "../src/lib/cli-evidence";

import {negativeSiteResults,reviewQueue} from "../src/lib/evaluation-review";

async function main(){
  type Expected=typeof manifest.cases[number]["operations"][number];
  const cases:{id:string;sourceUrl:string;parserStatus:string;flow?:{limitReached:boolean};sourceSha256:string;
    operations:(Expected&{resolved:boolean;assessmentMatched:boolean|null;keySizeMatched:boolean|null;evidence?:Finding["dataFlow"];otherReferencesAtSite:string[]})[];
    negativeSites:ReturnType<typeof negativeSiteResults>;reviewCandidates:ReturnType<typeof reviewQueue>;
    unreviewedFindingSites:{line:number;rule:string;assessment:Finding["assessment"];hasFlow:boolean}[]}[]=[];
  for(const entry of manifest.cases){
    const bytes=readFileSync(path.join("tests/api-sources",entry.file));
    const license=readFileSync(path.join("tests/api-sources",entry.licenseFile));
    const blob=(data:Buffer)=>createHash("sha1").update(`blob ${data.length}\0`).update(data).digest("hex");
    assert.equal(blob(bytes),entry.gitBlobSha,entry.id+": source bytes changed");
    assert.equal(blob(license),entry.licenseGitBlobSha,entry.id+": license bytes changed");
    const source=bytes.toString("utf8"),raw=scanText(source,entry.file);
    const result=entry.file.endsWith(".py")?await annotatePython(source,process.env.QS_TEST_PYTHON||"python",raw,entry.file):annotateSource(source,entry.file,raw);
    const operations=entry.operations.map(expected=>{
      const candidate=result.findings.find(f=>f.line===expected.line&&f.rule.name===expected.rule&&
        (f.dataFlow as {operation?:string}|undefined)?.operation===expected.operation);
      if("expectedKdf" in expected && process.argv.includes("--check")) {
        assert.equal(candidate?.dataFlow?.kdf?.passwordStorage,"unknown");
        for(const [key,value] of Object.entries(expected.expectedKdf!)) assert.equal((candidate?.dataFlow?.kdf?.parameters as Record<string,unknown>|undefined)?.[key],value,"Real-source KDF parameter mismatch");
        assert(candidate?.dataFlow?.kdf?.warnings.some(w=>w.code===expected.expectedKdfWarning),"Missing real-source purpose-aware warning");
      }
      if(entry.id==="jose-keygen" && process.argv.includes("--check")) {
        assert(candidate?.dataFlow?.conditional,"jose switch calls must remain conditional");
        assert(candidate.dataFlow.evidence.some(e=>e.kind==="node-util-promisify"));
      }
      if("expectedMethod" in expected && process.argv.includes("--check")) {
        assert.equal(candidate?.dataFlow?.method,expected.expectedMethod,"Declared body must retain inventory provenance");
        assert.equal(candidate?.dataFlow?.conditional,true);
        assert(!candidate?.dataFlow?.callChains?.length,"Declared body must not claim runtime callers");
      }
      return {...expected,resolved:Boolean(candidate),assessmentMatched:candidate?candidate.assessment===expected.assessment:null,
        keySizeMatched:candidate?candidate.dataFlow?.keySizeStatus===expected.keySize&&
          candidate.dataFlow?.keySizeBits===("keySizeBits" in expected?expected.keySizeBits:undefined):null,
        evidence:candidate?.dataFlow,otherReferencesAtSite:raw.filter(f=>f.line===expected.line).map(f=>f.rule.name)};
    });
    cases.push({id:entry.id,sourceUrl:entry.sourceUrl,parserStatus:result.status,flow:result.flowSummary,
      negativeSites:negativeSiteResults(source,entry.negativeSites,result.findings),
      reviewCandidates:reviewQueue(entry.sourceUrl,entry.gitBlobSha,result.findings),
      sourceSha256:createHash("sha256").update(bytes).digest("hex"),operations,
      unreviewedFindingSites:result.findings.filter(f=>!operations.some(o=>o.line===f.line&&o.rule===f.rule.name))
        .map(f=>({line:f.line,rule:f.rule.name,assessment:f.assessment,hasFlow:Boolean(f.dataFlow)}))});
  }
  const all=cases.flatMap(c=>c.operations),resolved=all.filter(o=>o.resolved);
  const report={schemaVersion:1,labelStatus:manifest.labelStatus,independentReview:manifest.independentReview,
    implementation:gitProvenance(process.cwd()),rulesSha256:createHash("sha256").update(JSON.stringify(DETECTION_RULES)).digest("hex"),scope:manifest.scope,
    manifestSha256:createHash("sha256").update(readFileSync("tests/api-sources/manifest.json")).digest("hex"),
    reviewStatus:"pending-independent-review",
    metrics:{negativeSites:cases.reduce((n,c)=>n+c.negativeSites.length,0),negativeSiteFailures:cases.flatMap(c=>c.negativeSites).filter(n=>!n.passed).length,reviewCandidates:cases.reduce((n,c)=>n+c.reviewCandidates.length,0),files:cases.length,labeledApiSites:all.length,resolvedExpectedApiSites:resolved.length,missedApiSites:all.length-resolved.length,
      assessmentMismatches:resolved.filter(o=>!o.assessmentMatched).length,precision:null,independentAccuracy:null,falseMigrationRecommendations:null},
    limitations:["Labels were proposed by the implementing agent and await independent review.",
      "Selected source API attempts/configurations are not verified runtime uses or vulnerabilities.",
      "Non-selected findings remain unreviewed, not automatically false positives.",
      "API/routing matches do not establish recommendation accuracy, nonce safety, key sizes or PQ protection."],cases};
  if(process.argv.includes("--check")){
    assert.equal(report.metrics.negativeSiteFailures,0,"References incorrectly gained operation evidence");
    const unexpectedMisses=all.filter(o=>!o.resolved&&!("unsupportedReason" in o)&&!("deferredReason" in o));
    assert.equal(unexpectedMisses.length,0,"Unexpected labeled API misses remain");
    for(const o of all) if("deferredReason" in o) {
      assert.equal(o.deferredReason,"unmodeled-promisify-and-switch");
      assert(!o.resolved,"Review newly resolved deferred labels before changing the regression gate");
    }
    for(const entry of manifest.cases) for(const expected of entry.operations) {
      if("unsupportedReason" in expected) {
        const c=cases.find(c=>c.id===entry.id)!;
        const classes=(c.flow as {classDefinitions?:{reason?:string}[]}|undefined)?.classDefinitions||[];
        assert(classes.some(item=>item.reason===expected.unsupportedReason),"Declared unsupported reason must be reported by analyzer");
        assert(!c.operations.find(o=>o.line===expected.line&&o.rule===expected.rule)?.resolved,"Review a formerly unsupported label before changing its expected state");
      }
    }
    assert.equal(report.metrics.assessmentMismatches,0,"Assessment routing differs from proposed labels");
    assert(resolved.every(o=>o.keySizeMatched),"Configured key-size evidence differs from proposed labels");
    assert(cases.every(c=>c.parserStatus==="parsed"&&!c.flow?.limitReached),"Source analysis was incomplete");
  }
  const out=process.argv.indexOf("--output");if(out>=0){assert(process.argv[out+1]);writeFileSync(process.argv[out+1],JSON.stringify(report,null,2)+"\n");}
  console.log(JSON.stringify({metrics:report.metrics,labelStatus:report.labelStatus,independentReview:report.independentReview},null,2));
}
main().catch(error=>{console.error(error);process.exitCode=1;});
