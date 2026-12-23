"""Cold CPython-worker timings on original inert input; no inspected code is executed."""
import argparse
import json
from pathlib import Path
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time


def projects(size):
    filler = "# intentionally inert context marker\n" * 6
    files = {
        "shared/client.py": "import requests\ndef fetch(u,check=True):\n return requests.get(u,verify=check)\n",
        "fanout/a.py": "from shared.client import fetch\nfetch(url,False)\nfetch(url,True)\n",
        "fanout/b.py": "from shared.client import fetch as reader\nreader(url,check=True)\n",
        "diamond/left.py": "from shared.client import fetch as read\n",
        "diamond/right.py": "from shared.client import fetch as read\n",
        "diamond/app.py": "from .left import read\nfrom .right import read as from_right\nread(url,False)\nfrom_right(url,True)\n",
        "chain/start.py": "from .step import wrap\nwrap(url,True)\n",
        "chain/step.py": "from shared.client import fetch\ndef wrap(u, policy):\n return fetch(u,policy)\n",
        "absent/app.py": "from absent.remote import fetch\nfetch(url,False)\n",
        "isolated/client.py": "import ssl\nc=ssl.create_default_context()\nc.wrap_socket(sock,server_hostname=server)\n",
        "isolated/service.py": "import requests\nrequests.get(url,verify=True)\n",
        "lookalike/requests.py": "def get(u,verify=True):\n return u\n",
    }
    for package in ("shared","diamond","chain","absent"):
        files[package+"/__init__.py"]=""
    if size>=64:
        files["long_chain/app.py"]="from .step00 import fetch\nfetch(url,False)\n"
        files["long_chain/__init__.py"]=""
        for step in range(10):
            next_import=f".step{step+1:02}" if step<9 else "shared.client"
            files[f"long_chain/step{step:02}.py"]=f"from {next_import} import fetch\n"
    for index in range(size - len(files)):
        files[f"disconnected/d{index:03}/service.py"] = "import requests\nrequests.get(url, verify=True)\n"
    return [{"path":name,"source":source+filler} for name,source in files.items()]


def measure(executable, worker, flag, payload):
    with tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        inp.write(payload); inp.seek(0)
        begin=time.perf_counter()
        child=subprocess.Popen([executable,"-I","-S","-B",str(worker),flag],stdin=inp,stdout=out,stderr=err)
        interrupted=threading.Event()
        def stop():
            try:
                child.kill()
            except ProcessLookupError:
                return
            interrupted.set()
        guard=threading.Timer(30,stop)
        guard.start()
        try:
            if hasattr(os,"wait4"):
                _,status,usage=os.wait4(child.pid,0)
                child.returncode=os.waitstatus_to_exitcode(status)
                peak=usage.ru_maxrss
                if sys.platform=="darwin": peak//=1024
            else:
                child.wait(timeout=60); peak=None
        except BaseException:
            child.kill();child.wait();raise
        finally:
            guard.cancel()
        elapsed=(time.perf_counter()-begin)*1000
        out.seek(0)
        try:
            data=json.loads(out.read(16*1024*1024+1))
        except (ValueError, RecursionError):
            data={}
        err.seek(0)
        return {"timedOut":interrupted.is_set(),"elapsedMs":round(elapsed,3),"peakRssKiB":peak,"exit":child.returncode,
                "stderrEmpty":not err.read(1),"shape":"legacy-array" if isinstance(data,list) else "object",
                "reportedFiles":len(data) if isinstance(data,list) else len(data.get("files",data.get("results",[]))),
                "observations":sum(len(row.get("result",{}).get("observations",[])) for row in (data if isinstance(data,list) else data.get("results",[]))),
                "crossFile":sum("callerFile" in observation for row in (data if isinstance(data,list) else data.get("results",[])) for observation in row.get("result",{}).get("observations",[])),
                "limitedFiles":sum(bool(row.get("limited")) for row in (data if isinstance(data,list) else data.get("files",data.get("results",[])))),
                "envelopeStatus":data.get("status") if isinstance(data,dict) else None}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("worker",type=Path)
    p.add_argument("--python",default=sys.executable)
    p.add_argument("--flag",choices=("--batch","--batch-v1"),default="--batch")
    p.add_argument("--reps",type=int,default=3,choices=range(3,11))
    p.add_argument("--extended",action="store_true")
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    levels={"small":18,"near-cap":128,"over-cap":129}
    if a.extended: levels["oversized-count"]=512
    results={}
    for key,size in levels.items():
        files=projects(size)
        request={"inputs":files,"project":True,"localModules":[]}
        if a.flag=="--batch-v1": request["version"]=1
        payload=json.dumps(request,separators=(",",":")).encode()
        samples=[measure(a.python,a.worker.resolve(),a.flag,payload) for _ in range(a.reps)]
        success=[row for row in samples if row["exit"]==0 and not row["timedOut"]]
        rss=[row["peakRssKiB"] for row in success if row["peakRssKiB"] is not None]
        results[key]={"files":size,"wireBytes":len(payload),"samples":samples,
                      "medianElapsedMs":round(statistics.median(row["elapsedMs"] for row in success),3) if success else None,
                      "medianPeakRssKiB":round(statistics.median(rss)) if rss else None,
                      "maxPeakRssKiB":max(rss) if rss else None}
    value={"platform":platform.system()+" "+platform.machine(),"python":subprocess.check_output([a.python,"--version"],text=True).strip(),
           "measurement":"Cold subprocess wall clock; wait4 per-child peak RSS on platforms supporting it. No CLI/JS/web.",
           "flag":a.flag,"repetitions":a.reps,"corpora":results}
    text=json.dumps(value,indent=2)+"\n"
    if a.output: a.output.write_text(text,encoding="utf-8")
    else: print(text,end="")


if __name__=="__main__":
    main()
