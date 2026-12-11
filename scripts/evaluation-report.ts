import assert from "node:assert/strict";
import {writeFileSync} from "node:fs";
import {evaluateFrozen} from "../src/lib/frozen-evaluation";
import {checkFreeze,readJson} from "./evaluation-freeze";
const args=process.argv.slice(2),input=args.indexOf("--input"),output=args.indexOf("--output");
assert(input>=0&&output>=0&&args[input+1]&&args[output+1],"Use --input run.json --output report.json");
const report=evaluateFrozen(readJson(args[input+1]),checkFreeze(),readJson("tests/holdout/manifest.json").repositories);
writeFileSync(args[output+1],JSON.stringify(report,null,2)+"\n");console.log(JSON.stringify({status:report.status,kind:report.kind,overall:report.overall},null,2));
