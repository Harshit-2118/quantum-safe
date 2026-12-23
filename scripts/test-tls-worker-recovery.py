"""Independent recovery tests; stdin payloads are never executed."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

CANARY="QS_RELIABILITY_PRIVATE_QUERY_CANARY"
DIRECT="import requests\nrequests.get(url,verify=True)\n"
LAYOUT=[
    {"path":"core/__init__.py","source":""},
    {"path":"core/client.py","source":"import requests\ndef fetch(url, check=True):\n return requests.get(url, verify=check)\n"},
    {"path":"services/__init__.py","source":""},
    {"path":"services/entry.py","source":"from core.client import fetch\nfetch(url,False)\nfetch(url,True)\n"},
    {"path":"independent.py","source":DIRECT},
]
COLS=["ID","language","category","expected","baseline","candidate","status","test reference"]


def call(worker, flag, wire):
    p=subprocess.run([sys.executable,"-I","-S","-B",str(worker.resolve()),flag],input=wire,capture_output=True,timeout=12)
    assert p.returncode==0, f"worker exit {p.returncode}"
    assert not p.stderr, "worker stderr not empty"
    assert CANARY.encode() not in p.stdout, "secret-shaped canary in response"
    return json.loads(p.stdout)


def payload(files,**rest):
    return json.dumps({"version":1,"inputs":files,"project":True,"localModules":[],**rest}).encode()


def rows(value):
    if type(value) is dict:
        return value.get("results",[])
    if type(value) is list:
        return value
    return []


def policies(value):
    observed=[]
    for group in rows(value):
        for item in group["result"]["observations"]:
            settings={x["name"]:x["value"] for x in item["settings"]}
            observed.append((group["file"],item.get("callerFile"),item["line"],item.get("invocation",{}).get("line"),settings.get("trust-chain")))
    return sorted(observed, key=repr)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("worker",type=Path)
    cli.add_argument("--baseline",type=Path)
    cli.add_argument("--report",type=Path)
    args=cli.parse_args()
    candidate=lambda wire:call(args.worker,"--batch-v1",wire)
    old=lambda wire:call(args.baseline or args.worker,"--batch",wire)
    controls=[]
    def check(identifier,expected,wire,assertion,baseline=None):
        controls.append((identifier,expected,wire,assertion,baseline))
    def rejection(value):
        return (type(value) is dict and value.get("status")=="rejected" and
                value.get("version")==1 and not rows(value) and value.get("counts",{}).get("returned")==0 and
                bool(value.get("reasons")))
    check("WRK-R01","Malformed JSON rejected with bounded envelope", b'{"bad":'+CANARY.encode(), rejection)
    check("WRK-R02","Ill-formed UTF-8 rejected without payload echo", b'{"input":"'+CANARY.encode()+b'\xff"}', rejection)
    check("WRK-R03","Legacy JSON array does not masquerade as versioned envelope", b'[]', rejection)
    check("WRK-R04","Future wire version rejected rather than guessed", b'{"version":2,"inputs":[],"project":true}', rejection)
    check("WRK-R05","Fresh valid process after malformed and unsupported envelopes preserves both callers",
          payload(LAYOUT),lambda v: (("core/client.py","services/entry.py",3,2,"disabled") in policies(v) and
            ("core/client.py","services/entry.py",3,3,"enabled") in policies(v)))
    flipped=[{**entry,"source":entry["source"].replace("fetch(url,False)", "fetch(url,True)").replace("fetch(url,True)\nfetch(url,True)", "fetch(url,True)\nfetch(url,False)")}
             if entry["path"]=="services/entry.py" else entry for entry in LAYOUT]
    check("WRK-R06","Rescan same names with changed text cannot inherit prior caller policy",payload(flipped),
          lambda v: ("core/client.py","services/entry.py",3,2,"enabled") in policies(v) and
          ("core/client.py","services/entry.py",3,2,"disabled") not in policies(v))
    check("WRK-R07","Reverse admission preserves call relationships rather than picking first traversal",
          payload(list(reversed(LAYOUT))),lambda v: isinstance(v,dict) and bool(policies(v)) and policies(v)==policies(candidate(payload(LAYOUT))))
    bad=LAYOUT+[{"path":"broken.py","source":"def invalid("}]
    check("WRK-R08","Bad source beside unrelated direct observation yields partial not crash",payload(bad),
          lambda v: type(v) is dict and v.get("status")=="partial" and
          ("independent.py",None,2,None,"enabled") in policies(v))
    check("WRK-R09","Separately initialized valid empty request is distinguishable from rejection",payload([]),
          lambda v: type(v) is dict and v.get("status")=="ok" and v.get("counts",{}).get("received")==0 and not rows(v))
    failures=0;results=[]
    for identifier,expected,wire,assertion,baseline in controls:
        try:
            before=old(wire)
            prior=f"legacy rows={len(rows(before))}; definite={sum(row[-1] in ('enabled','disabled') for row in policies(before))}"
        except (AssertionError,ValueError,subprocess.TimeoutExpired) as error:
            prior="unusable: "+type(error).__name__
        try:
            answer=candidate(wire)
            passed=bool(assertion(answer))
            actual=f"{answer.get('status','no status') if isinstance(answer,dict) else 'legacy array'}; rows={len(rows(answer))}"
        except (AssertionError,ValueError,subprocess.TimeoutExpired) as error:
            passed=False; actual=type(error).__name__
        failures+=not passed
        results.append([identifier,"python","worker recovery",expected,prior,actual,
                        "pass" if passed else "fail",f"scripts/test-tls-worker-recovery.py#{identifier}"])
    if args.report:
        with args.report.open("w",encoding="utf-8",newline="") as out:
            csv.writer(out,lineterminator="\n").writerows([COLS,*results])
    print(f"{len(controls)} independent cold-protocol controls; {failures} unmet")
    return bool(failures)


if __name__=="__main__":
    raise SystemExit(main())
