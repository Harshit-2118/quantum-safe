"""Standard-library cheap challenge receipt cross-check. Does not rerun native code."""
from pathlib import Path
import argparse,hashlib,json
p=argparse.ArgumentParser();p.add_argument("--plan",type=Path,required=True);p.add_argument("--evidence",type=Path,required=True);a=p.parse_args()
def sha(x):return hashlib.sha256(x).hexdigest()
def lines(name):return [json.loads(x) for x in (a.evidence/name).read_text(encoding="utf8").splitlines()]
plan=json.loads(a.plan.read_bytes())
seal="529bd21e6750be733e6370c5fcec11a9899c157b07f70d6e7f7a7692479bd78f"
tests={}
def check(id,ok):tests[id]="pass" if ok else "fail"
check("sealed-plan-hash",sha(a.plan.read_bytes())==seal and plan["version"]==1)
expected={r["id"]+suffix:r[k] for r in plan["pairs"] for suffix,k in (("P","positive"),("N","negative"))}
expected.update({r["id"]:r["input"] for r in plan["unknown"]})
bundle=lambda x:(x["path"],x["source"],tuple(sorted(x["depends"].items())))
check("distinct-pair-coverage",len(plan["pairs"])==101 and len({(bundle(r["positive"]),bundle(r["negative"])) for r in plan["pairs"]})==101 and len(expected)==234 and len(set(map(bundle,expected.values())))==225)
check("unknown-control-admission",len(plan["unknown"])==32 and all(x["input"]["expected"]["authenticated"] is False and x["input"]["expected"]["runtime"] is False for x in plan["unknown"]))
check("sealed-source-integrity",all(sha(r["source"].encode())==r["sha256"] and 0<=r["selector"]["start"]<r["selector"]["end"]<=len(r["source"]) for r in expected.values()))
FIRST="detail-jsbench-challenge-native-first.jsonl";POST="detail-jsbench-challenge-native-post.jsonl"
first=lines(FIRST);post=lines(POST);lookup=lambda x:{(r["id"],r["mode"]):r for r in x}
f,z=lookup(first),lookup(post)
ids={(id,mode) for id in expected for mode in ("isolated","project")}
check("all-mode-identities",len(first)==len(post)==468 and set(f)==set(z)==ids and all(x["sourceSha256"]==expected[x["id"]]["sha256"] for x in first+post))
check("first-native-failures-preserved",sum(not x["pass"] for x in first)==11 and sum(not x["pass"] for x in post)==9)
raw=lambda x:[{k:v for k,v in r.items() if k!="coordinateCheck"} for r in x["fields"]]
check("assay-only-correction",all(raw(f[k])==raw(z[k]) for k in ids) and {(k[0],k[1]) for k in ids if f[k]["checks"]!=z[k]["checks"]}=={("JB-090P","isolated"),("JB-090P","project")})
check("post-coordinates-exact",all(r["checks"]["coordinate"] for r in post))
check("unknowns-not-authenticated",len([r for r in post if r["kind"]=="unknown"])==64 and all(r["checks"]["authority"] for r in post if r["kind"]=="unknown"))
check("negative-targets-not-borrowed",len([r for r in post if r["kind"]=="negative" and not r["sourceExpected"]])==176 and all(r["targetCount"]==0 for r in post if r["kind"]=="negative" and not r["sourceExpected"]))
check("contrasting-semantics-preserved",len([r for r in post if r["kind"]=="negative" and r["sourceExpected"]])==26 and all(r["semanticCount"]==1 for r in post if r["kind"]=="negative" and r["sourceExpected"]))
controls=lines("detail-jsbench-challenge-native-controls-post.jsonl")
check("manifest-contrary-cases",len(controls)==22 and all(r["pass"] for r in controls) and len({r["id"] for r in controls})==22)
overlap=[r for r in controls if r["id"].startswith("historical-overlap-")]
check("historical-overlap-dispute",len(overlap)==2 and all(r["target"]==[62,80] and r["outer"][0]["span"]==[39,81] and r["outer"][0]["selector"]==[39,49] and r["targetAnchorNegative"] and not r["wholeIntervalNegative"] for r in overlap))
disputes=lines("detail-jsbench-challenge-disputes.jsonl")
check("all-unresolved-disputes-visible",set((r["id"],r["mode"]) for r in disputes)==set(k for k in ids if not z[k]["pass"]) and len(disputes)==9 and all(r["humanReview"]=="pending" for r in disputes))
contract=lines("detail-jsbench-challenge-contract-post-a2.jsonl")
check("independent-case-endpoints",len(contract)==468 and set((r["case"],r["mode"]) for r in contract)==ids and all(r["pass"] and all(r["checks"].values()) for r in contract))
for name,count in (("first",585),("post",585),("post-provider",587),("post-a2",591)):
 s=lines("detail-jsbench-challenge-contract-summary-"+name+".jsonl")[0]
 check("contract-"+name+"-recount",s["testCount"]==s["pass"]==count and s["fail"]==0 and len(s["tests"])==count and all(x=="pass" for x in s["tests"].values()))
replayed=lines("detail-jsbench-challenge-contract-controls-post-a2.jsonl")
check("post-provider-conjunction",len(replayed)==123 and all(x["pass"] for x in replayed) and sum(x["id"].startswith("authority-same-qualification-different-provider-") for x in replayed)==2)
transition=lines("detail-jsbench-challenge-transition.jsonl")
check("pre-exposure-provenance",transition[0]["planSha256"]==seal and transition[0]["firstNativeReceiptSha256"]==sha((a.evidence/FIRST).read_bytes()) and transition[0]["postNativeReceiptSha256"]==sha((a.evidence/POST).read_bytes()) and "before native/matcher outcomes" in transition[0]["exposure"] and transition[0]["firstNativeExit"]==transition[0]["postNativeExit"]==1)
check("post-amendment-replay",transition[-1]["postProviderExit"]==0 and transition[-1]["firstTests"]==585 and transition[-1]["postProviderTests"]==587)
check("post-a2-conflicting-origins",transition[-1]["postA2Exit"]==0 and transition[-1]["postA2Tests"]==591 and sum(x["id"].startswith("same-site-conflicting-") for x in replayed)==4)
result={"suite":"challenge-receipt-crosscheck","planSha256":seal,"tests":tests,"pass":sum(x=="pass" for x in tests.values()),"fail":sum(x=="fail" for x in tests.values())}
print(json.dumps(result,sort_keys=True));raise SystemExit(bool(result["fail"]))
