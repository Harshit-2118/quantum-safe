/** Fixed-name result integrity check; never opens or executes viewer HTML. */
import { verifyArtifacts } from "./review-pair-contract";
async function main(){
  const args=process.argv.slice(2);
  if(args.length===1&&args[0]==="--help"){
    console.log("Usage: verify-review-pair FOLDER [--closed-only]");return;
  }
  if((args.length!==1&&!(args.length===2&&args[1]==="--closed-only"))||args[0].startsWith("-")){
    console.log(JSON.stringify({status:"invalid-arguments"}));process.exitCode=3;return;
  }
  try {
    const lane=args[1]==="--closed-only"?"closed-only":"installed";
    const manifest=await verifyArtifacts(args[0],lane);
    console.log(JSON.stringify({status:"verified",validation:lane,summary:manifest.summary}));
  } catch {
    console.log(JSON.stringify({status:"verification-failed"}));process.exitCode=5;
  }
}
void main();
