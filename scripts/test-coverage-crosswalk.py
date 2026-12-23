"""Check that reconciliation cannot import cross-revision results or rewrite history."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

files=("prior-cases.csv","prior-gate-reconciliation.csv","prior-gate-cases.csv","windows-scenarios.csv",
       "windows-results.json","evidence-base.patch","mixed-projection.json","windows-eval.json")
tool=Path(__file__).with_name("coverage-crosswalk.py")
original=Path(sys.argv[1])
with TemporaryDirectory(prefix="coverage-crosswalk-review-") as d:
    folder=Path(d)
    for name in files:shutil.copyfile(original/name,folder/name)
    out=folder/"crosswalk.csv"
    cmd=[sys.executable,"-I","-S","-B",str(tool),str(folder),str(out)]
    def run(*flags):
        return subprocess.run([*cmd,*map(str,flags)],stdout=subprocess.PIPE,stderr=subprocess.PIPE).returncode
    assert run()==0
    out_bytes=out.read_bytes()
    assert run()==0 and out.read_bytes()==out_bytes
    rows=list(csv.DictReader(out.read_text(encoding="utf-8").splitlines()))
    assert len(rows)==502 and all(x["currentStatus"]=="not-measured-current" for x in rows)
    status=folder/"prior-gate-reconciliation.csv"
    raw=status.read_bytes()
    status.write_bytes(raw.replace(b"confirmed=1",b"confirmed=9",1))
    assert run()!=0
    status.write_bytes(raw)
    hist=folder/"evidence-base.patch"
    raw=hist.read_bytes()
    hist.write_bytes(raw+b"\n")
    assert run()!=0
    hist.write_bytes(raw)
    delta=folder/"delta.patch"
    delta.write_bytes(b"test revision")
    evidence=folder/"current.json"
    evidence.write_text(json.dumps({"revision":"0"*64,"cases":[]}),encoding="utf-8")
    assert run("--current",evidence,"--delta",delta)!=0
    assert run("--current",evidence)!=0
    evidence.write_text(json.dumps({"revision":sha256(delta.read_bytes()).hexdigest(),"cases":[
        {"id":"COV-K01","status":"skipped"}],"superseded":[{"id":"EVD-N06","replacement":"COV-K01"}]}),encoding="utf-8")
    assert run("--current",evidence,"--delta",delta)==0
    rows=list(csv.DictReader(out.read_text(encoding="utf-8").splitlines()))
    item=next(x for x in rows if x["id"]=="EVD-N06")
    assert item["historicalStatus"]=="fail" and item["currentStatus"]=="skipped" and item["currentId"]=="COV-K01"
print("Crosswalk deterministic, historical corruption/replay rejected, and supersession isolated")
