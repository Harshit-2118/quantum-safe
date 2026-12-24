"""Run the existing trusted Java parser once on inert synthetic Java TLS controls."""
import hashlib,json,runpy,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2]
ns=runpy.run_path(str(root/"scripts/java-depth-scan.py"))
inputs=json.load(sys.stdin)
if not isinstance(inputs,list) or len(inputs)>12:raise ValueError("bounded inputs")
sources=[]
for source in inputs:
    if not isinstance(source,str) or len(source)>16000:raise ValueError("source shape")
    raw=source.encode("utf8");sources.append((hashlib.sha256(raw).hexdigest(),raw,source))
report=ns["scan"](sources,[],{},sys.argv[1])
print(json.dumps(report,sort_keys=True,separators=(",",":")))
