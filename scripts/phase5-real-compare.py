"""Compare Phase 5 fresh capture receipts without emitting source or raw payloads."""
from __future__ import annotations
import argparse
from collections import Counter
from pathlib import Path
import runpy
import sys

ROOT=Path(__file__).resolve().parents[1]
replay=runpy.run_path(str(ROOT/"scripts/phase5-real-replay.py"))
runner=replay["runner"]
cmp=runpy.run_path(str(ROOT/"scripts/phase5-differential.py"))
need=replay["need"]

def capture_rows(path):
    summary=replay["read_obj"](path/"summary.json")
    need(replay["sha_path"](path/"receipts.jsonl")==summary["receiptSha256"],"stale-receipt")
    rr=replay["rows"](path/"receipts.jsonl")
    need([r["phase5Key"] for r in rr]==summary["commands"] and len(rr)==len({r["phase5Key"] for r in rr}),"receipt-membership")
    need(len(rr)==summary["ordinary"]+summary["optIn"],"receipt-count")
    for r in rr:
        need(r["benchmarkTree"]==summary["tree"] and r["manifestSha256"]==summary["manifestSha256"] and
             r["runtime"]==summary["runtime"] and r["actualSourceHashes"]==summary["sourceHashes"],"receipt-tree-runtime")
        need(r["sourceDigestBefore"]==r["sourceDigestAfter"],"staged-bytes-change")
        need(r["failure"] is None and r["exit"] in (0,2) and not r["overflow"] and not r["timedOut"],"unavailable-child")
        need(all(ch.isascii() and (ch.isalnum() or ch=="-") for ch in r["phase5Key"]),"unsafe-key")
        raw=(path/"private"/(r["phase5Key"]+".json")).read_bytes()
        need(len(raw)==r["stdoutBytes"] and runner.sha(raw)==r["stdoutSha256"]==r["rawStdoutSha256"],"raw-output-digest")
        if summary.get("stageRootSha256") and r["command"]!="source-inventory":
            need(cmp["strict_json"](raw)["provenance"]["projectIdentity"]==r["projectIdentityWitness"],"project-identity-witness")
    return summary,rr

def compare(a,b,repeat=False,characterize_unfixed=False):
    A,ar=capture_rows(a);B,br=capture_rows(b)
    need(A["runtime"]==B["runtime"] and A["manifestSha256"]==B["manifestSha256"],"different-runtime-or-fixture")
    if repeat: need(A["tree"]==B["tree"] and A["sourceHashes"]==B["sourceHashes"],"not-unchanged-repeat")
    if not characterize_unfixed:
        need(A.get("stageRootSha256") and A["stageRootSha256"]==B.get("stageRootSha256"),"different-review-root")
    aa={r["phase5Key"]:r for r in ar};bb={r["phase5Key"]:r for r in br}
    need(set(bb)<=set(aa) if repeat and B["sample"] else set(aa)==set(bb),"mismatched-command-population")
    result=[]
    for k,r in bb.items():
        s=aa[k]
        lane="source-inventory" if r["command"]=="source-inventory" else "inventory"
        fields=("command","mode","group","argv","sourceDigestBefore","sourceDigestAfter","runtime","evidenceTier","staging","artifactVersion",
                "exit","failure","summary","files","stderrSha256","stderrBytes")
        fields_equal={n:runner.canonical(s[n])==runner.canonical(r[n]) for n in fields}
        if not characterize_unfixed:
            fields_equal["projectIdentityWitness"]=s["projectIdentityWitness"]==r["projectIdentityWitness"]
        matched=False
        try:
            left=cmp["strict_json"]((a/"private"/(k+".json")).read_bytes())
            right=cmp["strict_json"]((b/"private"/(k+".json")).read_bytes())
            diff=cmp["compare_payloads"](lane,left,right,schema_root=ROOT/"schemas")
            matched=diff["exit"]==0
            # Raw paths can appear as JSON keys; include only hashed path/type deltas.
            if not matched:
                diff["differences"]=[{"differenceSha256":runner.sha(runner.canonical(v))} for v in diff["differences"]]
        except (ValueError,RuntimeError) as e:
            diff={"state":"invalid","exit":2,"errorClass":type(e).__name__,"diagnosticSha256":runner.sha(str(e).encode())}
        raw_equal=s["stdoutSha256"]==r["stdoutSha256"]
        score=matched and all(fields_equal.values())
        result.append({"id":k,"tree":B["tree"],"baselineTree":A["tree"],"command":r["command"],
                       "mode":r["mode"],"group":r["group"],"scaleEnabled":bool(r.get("scaleEnabled")),
                       "state":"equal" if score else "delta",
                       "baselineRawSha256":s["stdoutSha256"],"candidateRawSha256":r["stdoutSha256"],"rawEqual":raw_equal,
                       "baselineExit":s["exit"],"candidateExit":r["exit"],"fieldEquality":fields_equal,
                       "comparison":diff,"baselineProjectionSha256":runner.sha(runner.canonical([s["summary"],s["files"]])),
                       "candidateProjectionSha256":runner.sha(runner.canonical([r["summary"],r["files"]])),
                       "scope":"public report schema + exact ordered raw semantics; no inferred hidden path attribution"})
    return A,B,result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--candidate",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--repeat",action="store_true")
    p.add_argument("--characterize-unfixed",action="store_true",help="Report unfixed-root comparison differences without masking identity")
    a=p.parse_args()
    try:
        A,B,res=compare(a.baseline.resolve(strict=True),a.candidate.resolve(strict=True),repeat=a.repeat,characterize_unfixed=a.characterize_unfixed)
    except (ValueError,RuntimeError,OSError) as e:
        print("invalid-receipt-"+type(e).__name__)
        return 2
    out=a.output.parent.resolve(strict=True)/a.output.name
    need(not out.exists() and not out.is_symlink() and not runner.within(out,ROOT),"fresh-output")
    replay["write_rows"](out,res)
    ok=sum(r["state"]=="equal" for r in res)
    print("equal",ok,"of",len(res),"raw exact",sum(r["rawEqual"] for r in res),"nonpassing ids",*[r["id"] for r in res if r["state"]!="equal"])
    return 0 if ok==len(res) else 1

if __name__=="__main__":raise SystemExit(main())
