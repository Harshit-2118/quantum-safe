// Supplementary pure-comparator challenge; never counted in the frozen 54.
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
const {comparePolicyDiff}=await import(pathToFileURL(resolve("src/lib/policy-diff.ts")));
const row=(path,id,value)=>({id,path,line:2,column:1,evidenceScope:"source-bound",assessment:"needs-review",dataFlow:{
  algorithm:"PyJWT API",resolvedCallee:"jwt.decode",operation:"token-decoding",algorithmStatus:"unresolved-key-type",
  keySizeStatus:"unverified",method:"bounded-private-static-flow",conditional:false,evidence:[],
  jwt:{algorithmSelection:"omitted",algorithms:[],warnings:value==="disabled"?["signature-verification-disabled"]:[],
   verifySignature:value,strictAudience:"omitted",claimChecks:Object.fromEntries(["exp","nbf","iat","aud","iss","sub","jti"].map(k=>[k,"omitted"])),
   claimArguments:{audience:"omitted",issuer:"omitted",subject:"omitted"},requiredClaims:[],requiredClaimsStatus:"omitted"}
}});
const build=(paths,rows)=>({schemaVersion:"1.13",summary:{totalFilesScanned:paths.length,totalFindings:rows.length,incomplete:false},inventory:[{algorithm:"PyJWT API",occurrences:rows.length,locations:rows}],
 provenance:{ruleSetVersion:"rules",toolVersion:"tool",projectIdentity:"synthetic-same",findingIdVersion:"qs1",sourceFiles:paths.map(path=>({path})),options:{exclusions:[]}},
 syntaxAnalysis:{analyzerVersion:"n",pythonAnalyzerVersion:"p",files:paths.map(path=>({path,status:"parsed",flow:{limitReached:false}}))},
 coverage:{skipped:[],errors:[],longLines:[]}});
const first=build(["keep.py","replace.py"],[row("keep.py","first","enabled"),row("replace.py","second","disabled")]);
const second=build(["keep.py","replace.ts"],[row("keep.py","first","enabled")]);
const got=comparePolicyDiff(first,second);
const jwt=got.sections.find(s=>s.family==="python-jwt");
const r=jwt.rows.find(x=>x.setting==="verify-signature"&&x.value==="disabled");
console.log(JSON.stringify({case:"removed-python-file-replaced-by-node-file",status:jwt.status,delta:r.delta,inventoryReasons:got.inventory.reasons}));
if(r.delta!==null||jwt.status==="observed-distribution-changed")process.exitCode=1;
