"""Compare two frozen, synthetic PyJWT challenge matrices on baseline and candidate bytes."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

MATRICES=(
 ("first","coverage-independent-python.json","979b145b59c65bddb98fdfbcab9ec2ac1fd8f97e76f3344dedec4efcd20a1338",8),
 ("second","implementation-independent-python.json","e70101cc85305aad834691cdf0e06a343fe4d6a16ade4a8b6038aec33b8b4a2f",14),
)
FIRST_BASELINE_FAILS={"COV-CH01","COV-CH07","COV-CH08"}
SECOND_BASELINE_FAILS={f"IMP-CH{i:02}" for i in (1,2,3,4,6,10,11,13)}
WORKER="src/lib/python-flow.py"
HARNESS="scripts/test-coverage-independent-python.py"
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text(encoding="utf-8"))
def run(root, matrix, fixture, scratch):
    child=subprocess.run([sys.executable,"-I","-S","-B",str(root/HARNESS),str(root/WORKER),str(scratch),
                          "--fixture",str(fixture)],capture_output=True,timeout=60)
    result=read(scratch)
    if (result["workerSha256"]!=sha(root/WORKER) or result["fixtureSha256"]!=matrix[2]
        or result["fidelity"]!="native-cpython-ast" or result["runtime"]!=sys.version.split()[0]):
        raise ValueError("incorrect challenge scope or byte identity")
    case_ids={x["id"] for x in read(fixture)}
    rows=result["cases"]
    if len(rows)!=matrix[3] or {x["id"] for x in rows}!=case_ids:
        raise ValueError("incomplete challenge results")
    if any(x["status"] not in ("pass","fail","unusable") for x in rows):
        raise ValueError("unrecognized challenge status")
    if child.returncode!=int(any(x["status"]!="pass" for x in rows)):
        raise ValueError("challenge command and structured statuses disagree")
    result.update(processExit=child.returncode,harnessSha256=sha(root/HARNESS))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("candidate",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--second",type=Path,default=Path(__file__).with_name("fixtures")/MATRICES[1][1])
    a=p.parse_args()
    a.baseline=a.baseline.resolve()
    a.candidate=a.candidate.resolve()
    if any(a.output.resolve().is_relative_to(root) for root in (a.baseline,a.candidate)):
        p.error("challenge output must be outside these scanner trees")
    if sha(a.baseline/HARNESS)!=sha(a.candidate/HARNESS):
        raise ValueError("original challenge harness was changed")
    tests=[]
    with TemporaryDirectory(prefix="implementation-independent-") as t:
        for matrix in MATRICES:
            name,filename,digest,_=matrix
            fixture=a.baseline/"scripts/fixtures"/filename if name=="first" else a.second
            if sha(fixture)!=digest or name=="first" and sha(a.candidate/"scripts/fixtures"/filename)!=digest:
                raise ValueError("preregistered challenge fixture changed")
            before=run(a.baseline,matrix,fixture,Path(t)/"baseline.json")
            after=run(a.candidate,matrix,fixture,Path(t)/"candidate.json")
            fails={c["id"] for c in before["cases"] if c["status"]=="fail"}
            if fails!=(FIRST_BASELINE_FAILS if name=="first" else SECOND_BASELINE_FAILS):
                raise ValueError("baseline outcomes no longer reproduce the original run")
            tests.append(dict(name=name,fixtureSha256=digest,baseline=before,candidate=after,
                beforeCounts=dict(Counter(x["status"] for x in before["cases"])),
                afterCounts=dict(Counter(x["status"] for x in after["cases"]))))
    document=dict(version=1,scope="independent internal PyJWT static challenge; not registry credit or external review",
                  suites=tests)
    a.output.write_text(json.dumps(document,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({s["name"]:s["afterCounts"] for s in tests},sort_keys=True))
    return int(any(s["candidate"]["processExit"] for s in tests))

if __name__=="__main__":sys.exit(main())
