"""Run the frozen virtual-source oracle through the actual scanner-owned Python worker."""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
ORACLE=json.loads(HERE.joinpath("fixtures","project-tls-blind.json").read_text(encoding="utf-8"))
CONSUMER="python.requests.request"
def execute(worker,files, project=True):
    p=subprocess.run([sys.executable,"-I","-S","-B",str(worker),"--batch"],
       input=json.dumps({"inputs":files,"localModules":[],"project":project}),
       capture_output=True,text=True,timeout=12)
    if p.returncode:
        return None,"worker-exit-"+str(p.returncode)
    try:
        data=json.loads(p.stdout)
    except ValueError:
        return None,"no-report"
    if isinstance(data,dict):
        data=data.get("files",data.get("results"))
    if not isinstance(data,list) or not all(isinstance(item,dict) and isinstance(item.get("result"),dict) for item in data):
        return None,"invalid-envelope"
    return data,""
def classify(data):
    rows=[]; partial=False; leaked=False
    if data is None: return rows,partial,leaked
    for file in data:
        info=file["result"]
        partial|=bool(file.get("limited") or info.get("limited") or file.get("projectReasons") or info.get("projectReasons"))
        for observation in info.get("observations",[]):
            serialized=json.dumps(observation)
            leaked|=any(marker in serialized for marker in ("PROJECT_TLS_REVIEW_CANARY","example.invalid","https://"))
            if observation.get("consumer")!=CONSUMER or observation.get("role")!="client":continue
            call=observation.get("invocation",{})
            settings={s["name"]:s["value"] for s in observation.get("settings",[])}
            rows.append((file["file"],observation.get("callerFile",call.get("file")),settings.get("trust-chain","absent"),
                         observation.get("line"),observation.get("column"),call.get("line"),call.get("column")))
    return rows,partial,leaked
def result(case,data,error):
    goal=case["expected"]["goal"]; rows,partial,leaked=classify(data)
    ex=case["expected"]
    known={(caller,value) for _,caller,value,*_ in rows if caller and value in ("disabled","enabled")}
    direct={(file,value) for file,caller,value,_,_,call_line,_ in rows if not caller and not call_line and value in ("disabled","enabled")}
    unrelated=("unrelated.py","enabled") in direct
    disabled=any(r[2]=="disabled" for r in rows)
    label=f"rows:{len(rows)},scope:{'partial' if partial else 'not-marked-partial'},known:{len(known)},direct:{len(direct)}"
    if error: return False,error
    if leaked: return False,"raw-canary-leak"
    if goal in ("known","known,partial"):
        ok=set(ex["values"].items())<=known and (goal=="known" or partial)
        ok=ok and not any(caller in ex["values"] and value!=ex["values"][caller] for caller,value in known)
    elif goal=="direct":ok=set(ex["values"].items())<=direct
    elif goal=="both":
        a=[x for x in rows if x[1]==ex["caller"] and x[2] in ("disabled","enabled")]
        ok=len(a)==2 and {x[2] for x in a}=={"disabled","enabled"} and len({(x[5],x[6]) for x in a})==2
    elif goal=="coordinate":
        ok=any(caller==ex["caller"] and value=="disabled" and [line,col]==ex["coordinate"]
               for _,caller,value,_,_,line,col in rows)
    elif goal=="partial-no-disabled":ok=partial and unrelated and not disabled
    elif goal=="limit":ok=partial and bool(data)
    elif goal=="no-disabled":ok=not disabled
    elif goal=="deferred":return True,label+",deferred-or-affirmative" if not disabled else label+",affirmative"
    else:raise AssertionError(goal)
    return ok,label
def score(case,data,error):
    """Attribution metrics, not accuracy. See the units emitted with the tally."""
    goal=case["expected"]["goal"]
    expected=case["expected"]
    name=case["id"]
    rows,_,_=classify(data)
    counts={k:0 for k in ("confirmedPositives","unexpectedDefinitePositives","misses",
       "expectedUnknowns","unexpectedUnknowns","wrongCaller","contradictoryDefinitePolicy",
       "safeNegativesWithoutExplicitUnknown","unusableWorkerResponses","excludedFromAttribution")}
    if error or not data:
        counts["unusableWorkerResponses"]=1
    # Graph malformed/budget-only cases still have a separate safety outcome and do
    # not inflate policy metrics. Unrelated direct controls are also not policy units.
    if goal in ("limit","deferred"):
        counts["excludedFromAttribution"]=1
        return counts
    truths=[]
    if goal in ("known","known,partial","direct"):
        truths=[(file,value,None,goal=="direct") for file,value in expected["values"].items()]
    elif goal=="both":
        truths=[(expected["caller"],value,None,False) for value in ("disabled","enabled")]
    elif goal=="coordinate":
        truths=[(expected["caller"],"disabled",tuple(expected["coordinate"]),False)]
    definite={"disabled","enabled"}
    def matching(raw,truth,point=True):
        provider,path,value,_,_,line,col=raw
        file,_,coords,direct=truth
        return (provider==file and path is None and line is None if direct else
                path==file and line is not None and (not point or coords is None or (line,col)==coords))
    def kind(raw):
        return (raw[0],raw[1],raw[2],raw[3],raw[4],raw[5],raw[6])
    rows=list({kind(raw):raw for raw in rows}.values())
    if truths:
        for truth in truths:
            target=[raw for raw in rows if matching(raw,truth) and raw[2]==truth[1]]
            if target:
                counts["confirmedPositives"]+=1
                continue
            if any(matching(raw,truth) and raw[2]=="unknown" for raw in rows):
                counts["unexpectedUnknowns"]+=1
            else:
                counts["misses"]+=1
        for raw in rows:
            if raw[2] not in definite:
                continue
            # Existing lexical declaration rows do not prove an invocation.
            if raw[1] is None and raw[5] is not None:
                continue
            if raw[1] is None and not any(t[3] for t in truths):
                continue
            if any(matching(raw,truth) and raw[2]==truth[1] for truth in truths):
                continue
            counts["unexpectedDefinitePositives"]+=1
            if any(matching(raw,t,point=False) and raw[2]!=t[1] for t in truths):
                counts["contradictoryDefinitePolicy"]+=1
            if raw[1] is not None and not any(matching(raw,t) for t in truths):
                counts["wrongCaller"]+=1
    elif goal in ("no-disabled","partial-no-disabled"):
        # The inert negative oracles allow unknown or silence, but cannot report
        # a definite disabled policy. One explicit-unknown unit per negative case.
        disabled=[raw for raw in rows if raw[2]=="disabled"]
        counts["unexpectedDefinitePositives"]+=len(disabled)
        if not disabled and data:
            key="expectedUnknowns" if any(raw[2]=="unknown" for raw in rows) else "safeNegativesWithoutExplicitUnknown"
            counts[key]+=1
    return counts

def invariance(worker):
    selected=next(c for c in ORACLE if c["id"]=="PJC08")["files"]
    forward,err1=execute(worker,selected)
    reverse,err2=execute(worker,selected[::-1])
    if err1 or err2:return False,err1 or err2
    def canonical(data):
        return sorted(data,key=lambda v:v["file"])
    return canonical(forward)==canonical(reverse),"reversed project inputs preserve per-file rows"

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("worker",type=Path)
    parser.add_argument("phase",choices=["baseline","candidate"])
    parser.add_argument("ids",nargs="*")
    parser.add_argument("--csv",type=Path)
    parser.add_argument("--tally",type=Path)
    a=parser.parse_args()
    gathered=[]; metrics=[]
    for case in ORACLE:
        case_id=case["id"]
        if case["language"]!="python" or a.ids and case_id not in a.ids:continue
        data,error=execute(a.worker,case["files"])
        metrics.append(dict(id=case_id,**score(case,data,error)))
        ok,actual=result(case,data,error)
        label="deferred" if case["expected"]["goal"]=="deferred" else "pass" if ok else "baseline-gap" if a.phase=="baseline" else "fail"
        print(case_id,label,actual)
        gathered.append((case_id,case["language"],case["category"],case["expected"]["description"],actual,label,
                         "scripts/fixtures/project-tls-blind.json#"+case_id))
    if not a.ids:
        ok,actual=invariance(a.worker)
        label="pass" if ok else "baseline-gap" if a.phase=="baseline" else "fail"
        gathered.append(("PJM01","python","metamorphic","reverse order must not change same-coordinate cross-file outcomes",actual,label,
                         "scripts/test-project-tls-blind-python.py#invariance"))
        print("PJM01",label,actual)
    if a.csv:
        with a.csv.open("w",newline="") as f:
            out=csv.writer(f);out.writerow(["ID","language","category","expected",a.phase,"status","test reference"]);out.writerows(gathered)
    if a.tally:
        units={
          "positiveExpectations":"Per explicit caller/path+policy unit in blinded known/direct/both/coordinate oracle. A positive unit is confirmed, an unexpected explicit unknown at the correct attribution, or a miss. Lexical declaration-only rows do not confirm invocations.",
          "negativeExpectations":"Per negative case; conservative unknown or explicit absence accepted, any unexpected disabled policy is counted.",
          "unexpectedDefinitePositives":"Distinct observed provider/caller/settings items proving enabled/disabled without matching a positive oracle attribution or claiming disabled on a negative oracle. Ordinary unrelated direct controls excluded.",
          "wrongCaller":"Subset of unexpected definite observed items whose caller file or required exact coordinate is wrong. Not counted when no caller was emitted.",
          "limits":"Raw worker responses with no result are separately marked unusable; deferred and budget-only cases are not attribution units. Not population accuracy."
        }
        totals={k:sum(item[k] for item in metrics) for k in metrics[0] if k!="id"} if metrics else {}
        tally={"phase":a.phase,"oracleSha256":hashlib.sha256(HERE.joinpath("fixtures","project-tls-blind.json").read_bytes()).hexdigest(),
               "workerSha256":hashlib.sha256(a.worker.read_bytes()).hexdigest(),"units":units,
               "python":{"cases":len(metrics),"totals":totals,"byCase":metrics},
               "node":{"totals":None,"reason":"The TypeScript compiler package is unavailable; no native Node analyzer outcomes."}}
        a.tally.write_text(json.dumps(tally,indent=2)+"\n")
    print(len(gathered),"cases",sum(row[5]=="pass" for row in gathered),"pass",sum(row[5] in ("fail","baseline-gap") for row in gathered),"unmet")
    sys.exit(any(row[5]=="fail" for row in gathered))
if __name__=="__main__":main()
