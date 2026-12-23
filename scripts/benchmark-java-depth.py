"""Bounded synthetic source-only batch cost; never execute Java target code."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,pathlib,shutil,statistics,time
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("java_depth_scan",ROOT/"java-depth-scan.py")
adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
SIZES=(1,16,64)
RUNS=3
TIMEOUT_SECONDS=15.0
def dataset(size):
    files=[]
    for i in range(size):
        text=f'import java.security.MessageDigest;\nclass Synthetic{i:04d} {{ void run(){{ MessageDigest.getInstance("SHA-256"); }} }}\n'
        raw=text.encode();files.append((hashlib.sha256(raw).hexdigest(),raw,text))
    return files
def digest(obj):
    # Normalize ordinals and input order; exact source hashes and observations stay.
    files=sorted([{k:v for k,v in r.items() if k!="ordinal"} for r in obj["files"]],key=lambda r:r["sha256"])
    return hashlib.sha256(json.dumps(files,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",required=True,type=pathlib.Path)
    a=p.parse_args();datasets={n:dataset(n) for n in SIZES};records=[]
    for phase in ("fresh-process","repeated-input"):
        for repeat in range(RUNS):
            # Rotate order to reduce monotone machine-load/order bias.
            order=SIZES[repeat:]+SIZES[:repeat]
            for size in order:
                f=datasets[size] if phase=="fresh-process" or repeat!=2 else list(reversed(datasets[size]))
                start=time.perf_counter();result=adapter.scan(f,[],{},a.java,timeout=TIMEOUT_SECONDS);elapsed=time.perf_counter()-start
                coverage=result["coverage"];records.append({"phase":phase,"repeat":repeat+1,"size":size,"elapsedMs":round(elapsed*1000,2),
                    "status":result["status"],"coverage":coverage,"normalizedSha256":digest(result),
                    "reverseOrder":phase=="repeated-input" and repeat==2,"filesPerSecond":round(size/max(elapsed,1e-6),2)})
    summary=[]
    for size in SIZES:
        valid=[x for x in records if x["size"]==size and x["status"]=="parsed" and x["coverage"]["observations"]==size]
        for phase in ("fresh-process","repeated-input"):
            rows=[x for x in valid if x["phase"]==phase];times=[x["elapsedMs"] for x in rows]
            summary.append({"size":size,"phase":phase,"completed":len(times),"planned":RUNS,"medianMs":round(statistics.median(times),2) if times else None,
                            "rangeMs":[min(times),max(times)] if times else None,"normalizedHashes":len({x["normalizedSha256"] for x in rows})})
    memory=None
    try:
        import resource
        memory={"kind":"all-child-high-water","unit":"KiB-on-Linux","value":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}
    except ImportError:pass
    body={"version":1,"scope":"synthetic Java sidecar full native worker launch+parse+validated response; not baseline Python scanner",
          "predeclared":{"sizes":list(SIZES),"runsPerPhase":RUNS,"timeoutSeconds":TIMEOUT_SECONDS,
                         "workerHeapMiB":256,"maxFiles":64,"noWorkerCache":True,"repeatMeaning":"same input repeated; each invocation starts fresh worker; OS cache uncontrolled"},
          "records":records,"summary":summary,"childMemory":memory,
          "complete":all(r["status"]=="parsed" and r["coverage"]["observations"]==r["size"] for r in records) and all(len({r["normalizedSha256"] for r in records if r["size"]==n})==1 for n in SIZES)}
    with a.output.open("x") as f:json.dump(body,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps({"complete":body["complete"],"summary":summary,"memory":memory},sort_keys=True))
    return 0 if body["complete"] else 2
if __name__=="__main__":raise SystemExit(main())
