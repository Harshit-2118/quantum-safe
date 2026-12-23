"""Explicitly register a local unavailable development runtime without fabricated coverage."""
import argparse
import json
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("registry",type=Path)
    p.add_argument("revision")
    p.add_argument("output",type=Path)
    p.add_argument("--engine",required=True)
    p.add_argument("--version",required=True)
    p.add_argument("--platform",required=True)
    p.add_argument("--reason",required=True)
    a=p.parse_args()
    rows=json.loads(a.registry.read_text(encoding="utf-8"))["scenarios"]
    results=[dict(id=r["id"],status="skipped",reason=a.reason,fixtureSha256=r["fixture"]["sha256"],
                  harnessSha256=r["harness"]["sha256"],missed=None,unexpectedDefinite=None)
             for r in rows if "duplicateOf" not in r]
    result=dict(version=1,revision=a.revision,runtime=dict(engine=a.engine,version=a.version,platform=a.platform),
                lane="native",results=results)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(f"{len(results)} explicitly unavailable; no native measurement")

if __name__=="__main__":main()
