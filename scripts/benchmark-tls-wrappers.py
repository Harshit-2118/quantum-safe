"""Linux paired offline benchmark for the Python TLS worker using inert text."""
import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--baseline-root",type=Path,required=True)
parser.add_argument("--candidate-root",type=Path,default=Path(__file__).resolve().parents[1])
parser.add_argument("--pairs",type=int,default=5,choices=range(1,11),metavar="1..10")
options=parser.parse_args()
if not sys.platform.startswith("linux"):
    parser.error("Linux wait4 is required")

providers="import requests as client\n"
direct=providers+"".join(
    f"client.get('https://example.invalid', verify={index % 2 == 0})\n" for index in range(20))
wrapped=providers+(
    "def request(flag=True):\n    return client.get('https://example.invalid', verify=flag)\n"
)+"".join(f"request({index % 2 == 0})\n" for index in range(20))
deep=providers+(
    "def first(flag):\n    return client.get('https://example.invalid', verify=flag)\n"
)+"".join(f"def node{index}(flag):\n    return {('first' if index==0 else f'node{index-1}')}(flag)\n" for index in range(32))+"node31(False)\n"

def measure(root, source, files):
    request={"inputs":[{"path":f"input{index}.py","source":source} for index in range(files)],"localModules":[]}
    worker=root/"src/lib/python-tls-flow.py"
    with tempfile.TemporaryFile() as input_stream, tempfile.TemporaryFile() as output_stream, tempfile.TemporaryFile() as error_stream:
        input_stream.write(json.dumps(request).encode("utf-8"))
        input_stream.seek(0)
        started=time.perf_counter()
        with subprocess.Popen([sys.executable,"-I","-S","-B",str(worker.resolve()),"--batch"],
                              stdin=input_stream,stdout=output_stream,stderr=error_stream,
                              cwd=tempfile.gettempdir()) as child:
            pid,status,usage=os.wait4(child.pid,os.WNOHANG)
            while pid==0:
                if time.perf_counter()-started>20:
                    child.kill()
                    _,status,_=os.wait4(child.pid,0)
                    child.returncode=os.waitstatus_to_exitcode(status)
                    raise RuntimeError("Worker benchmark exceeded its 20-second budget")
                time.sleep(0.002)
                pid,status,usage=os.wait4(child.pid,os.WNOHANG)
            child.returncode=os.waitstatus_to_exitcode(status)
        wall_ms=round((time.perf_counter()-started)*1000,3)
        assert child.returncode==0 and error_stream.tell()==0, "Worker did not emit a clean benchmark result"
        output_stream.seek(0)
        output=json.load(output_stream)
    assert len(output)==files
    return {"wallMs":wall_ms,"maxRssKiB":usage.ru_maxrss,
            "observations":sum(len(row["result"]["observations"]) for row in output),
            "invocations":sum("invocation" in site for row in output for site in row["result"]["observations"]),
            "limitedFiles":sum(row["limited"] for row in output)}

roots={"baseline":options.baseline_root,"candidate":options.candidate_root}
groups=[]
for label,source in [("direct",direct),("wrapped",wrapped),("deep",deep)]:
    for files in [1,8]:
        samples={"baseline":[],"candidate":[]}
        for pair in range(options.pairs):
            for branch in ("baseline","candidate") if pair%2==0 else ("candidate","baseline"):
                samples[branch].append(measure(roots[branch],source,files))
        medians={key:{measure:statistics.median(value[measure] for value in values)
                      for measure in ("wallMs","maxRssKiB","observations","invocations","limitedFiles")}
                 for key,values in samples.items()}
        groups.append({"workload":label,"filesPerWorker":files,"bytesPerFile":len(source.encode()),
                       "samples":samples,"medians":medians})
print(json.dumps({"pairs":options.pairs,"measurement":"fresh CPython batch workers; Linux wait4 peak RSS; single vs repeated in batch",
                  "groups":groups},indent=2))
