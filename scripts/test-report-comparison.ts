import assert from "node:assert/strict";
import { compareReports, comparisonText, type ComparisonInput } from "../src/lib/report-comparison";
import { readComparison } from "../src/lib/comparison-contract";
import { parseComparisonInput } from "../src/lib/comparison-input";
import { buildQuantumScore, detectPqcSignals } from "../src/lib/quantum-score";
import { scanText } from "../src/lib/scanner";

type Inv = Extract<ComparisonInput,{schemaVersion:"1.13"}>;
type Site = Inv["inventory"][number]["locations"][number];
const canary = "ComparisonPrivateCanary\u202e\n🧪";
const loc = (line: number, path="a.py", id=String(line)): Site =>
  ({ id, path, line, assessment:"needs-review", evidenceScope:"source-bound" });
function report(rows: Site[], paths = ["a.py"], incomplete=false): Inv {
  return {
    schemaVersion:"1.13", summary:{ totalFilesScanned: paths.length, totalFindings:rows.length, incomplete },
    inventory:rows.length ? [{algorithm:"MD5", occurrences:rows.length, locations:rows}] : [],
    provenance:{ruleSetVersion:"rules",toolVersion:"tool",projectIdentity:"root",findingIdVersion:"qs1",
      sourceFiles:paths.map(path=>({path})),options:{exclusions:[]}},
    syntaxAnalysis:{analyzerVersion:"node",pythonAnalyzerVersion:"py",files:paths.map(path=>({path,status:"parsed"}))},
    coverage:{skipped:[],errors:[],longLines:[]},
  };
}
function run(before: ComparisonInput, after: ComparisonInput) {
  const got = compareReports(before,after);
  assert.deepEqual(readComparison(JSON.parse(JSON.stringify(got))),got);
  assert(!JSON.stringify(got).includes(canary) && !comparisonText(got).includes(canary));
  return got;
}
const a=report([loc(1),loc(2)]);
const unchanged=run(a,a);
assert.equal(unchanged.counts.persisted,2);
assert.equal(unchanged.observationDelta,0);
assert.deepEqual(run(a,report([loc(2),loc(1)])).counts,unchanged.counts);
const add=run(a,report([loc(1),loc(2),loc(3)]));
const reverse=run(report([loc(1),loc(2),loc(3)]),a);
assert.equal(add.counts.appeared,1);
assert.equal(reverse.counts.noLongerObserved,1);
assert.equal(add.observationDelta,-reverse.observationDelta);
assert.equal(run(a,report([loc(1),{...loc(2),assessment:"inventory-only"}])).counts.changedEvidence,1);
const shift=run(a,report([loc(1),loc(3)]));
assert(shift.reasons.includes("possible-movement"));
assert.equal(shift.counts.unmatchedBefore,1);
assert.equal(shift.counts.unmatchedAfter,1);
const rename=run(a,report([loc(1,"new.py"),loc(2,"new.py")],["new.py"]));
assert(rename.reasons.includes("unmatched-source-scope"));
assert.equal(rename.counts.persisted,0);
assert.equal(rename.counts.noLongerObserved,0);
const copy=run(a,report([loc(1),loc(2),loc(1,"copy.py","copy")],["a.py","copy.py"]));
assert.equal(copy.counts.persisted,2);
assert.equal(copy.counts.unmatchedAfter,1);
const unrelated=run(a,report([loc(1),loc(2)],["a.py",canary]));
assert.equal(unrelated.counts.persisted,2);
const dup=run(report([loc(1),loc(1,"a.py","alt")]),report([loc(1)]));
assert(dup.reasons.includes("ambiguous-sites"));
assert.equal(dup.counts.persisted,0);
assert.equal(dup.counts.unmatchedBefore,2);
const opposite=run(report([{...loc(1),column:2},{...loc(1,"a.py","other"),column:12}]),
  report([{...loc(1),column:2,assessment:"inventory-only"},{...loc(1,"a.py","other"),column:12}]));
assert.equal(opposite.counts.persisted,1);
assert.equal(opposite.counts.changedEvidence,1);
const partial=report([],["a.py"],true);
const lost=run(a,partial);
assert.equal(lost.mode,"aggregate");
assert(lost.reasons.includes("coverage-lost"));
assert.equal(lost.counts.noLongerObserved,0);
assert.equal(run(partial,a).counts.appeared,0);
const omitted=report([loc(1)],[]);
assert.equal(run(a,omitted).counts.noLongerObserved,0);
const noParser=report([]);
noParser.syntaxAnalysis.files[0].status = "parser-unavailable";
assert.equal(run(a,noParser).counts.noLongerObserved,0);
const runtimeSnapshot={...a,python:{runtime:{privateSnapshot:canary}}};
assert.deepEqual(run(a,runtimeSnapshot).reasons,["runtime-evidence-uncompared"]);
for (const [expected, change] of [
  ["different-project", (v:Inv)=>{v.provenance.projectIdentity="other";}],
  ["different-rules-or-tool", (v:Inv)=>{v.provenance.ruleSetVersion="other";}],
  ["different-scan-configuration", (v:Inv)=>{v.provenance.options={exclusions:["other"]};}],
] as const) {
  const next=structuredClone(a);change(next);
  assert.deepEqual(run(a,next).reasons,[expected]);
}
const protectedReport=report([{...loc(1,"file-0001","public-id"),evidenceScope:"metadata-only"}],[]);
const renumbered=report([{...loc(1,"file-0002","public-id"),evidenceScope:"metadata-only"}],[]);
assert.equal(run(protectedReport,renumbered).counts.metadataMatch,0);
assert(run(protectedReport,renumbered).reasons.includes("opaque-metadata-identity"));
renumbered.provenance.projectIdentity = "other";
assert.equal(run(protectedReport,renumbered).counts.metadataMatch,0);
assert(run(a,protectedReport).reasons.includes("different-evidence-profile"));
const restricted: ComparisonInput={schemaVersion:"1.0",format:"quantumsafe-redacted",toolVersion:"tool",
  summary:{incomplete:false,totalFilesScanned:1,totalFindings:1}, inventory:[{algorithm:"MD5",occurrences:1,findings:[{ordinal:1}]}]};
assert.equal(run(restricted,restricted).counts.unmatchedBefore,1);
assert.throws(()=>compareReports(a,restricted));
assert.throws(()=>compareReports(restricted,{...restricted,summary:{...restricted.summary,totalFindings:2}}));
assert.equal(readComparison({...unchanged,privateData:canary}),undefined);
assert.equal(readComparison({...unchanged,observationDelta:1}),undefined);
assert.equal(readComparison({...unchanged,counts:{...unchanged.counts,persisted:1}}),undefined);
assert.equal(readComparison({...unchanged,mode:"aggregate"}),undefined);
assert.equal(readComparison({...lost,reasons:[]}),undefined);
assert.equal(readComparison({...lost,reasons:[...lost.reasons, "coverage-lost"]}),undefined);
const encode=(str:string)=>new TextEncoder().encode(str);
assert.deepEqual(parseComparisonInput(encode('{"inventory":[], "unicode":"🧪","lines":"a\\r\\nb"}')),
  {inventory:[],unicode:"🧪",lines:"a\r\nb"});
for (const invalid of ['{"inventory":[],"inventory":[]}', '{"inventory":[],"a":1,"\\u0061":2}',
  '{"inventory":[1,]}','{"inventory":[],"v":1e999}', '{"inventory":[],"v":'+"[".repeat(60)+"]".repeat(60)+"}"]) {
  assert.throws(()=>parseComparisonInput(encode(invalid)));
}
assert.throws(()=>parseComparisonInput(new Uint8Array([0xff])));
assert.throws(()=>parseComparisonInput(encode(JSON.stringify({inventory:[{locations:Array(3001).fill({})}]}))));
const staticHits = scanText("hashlib.md5(payload)", "inert.py");
const baselineScore = buildQuantumScore(staticHits,1);
const unconfirmed = detectPqcSignals("# TODO confirm ML-KEM-768 later");
assert(unconfirmed.length > 0);
const commented = buildQuantumScore(staticHits,1,{filesWithPqc:1,signals:unconfirmed});
assert.equal(commented.score,baselineScore.score);
assert.equal(commented.grade,baselineScore.grade);
assert(!("readiness" in unchanged) && !("score" in unchanged));
console.log("Comparison semantics, reversals, coverage, privacy, wire integrity and parser limits passed.");
