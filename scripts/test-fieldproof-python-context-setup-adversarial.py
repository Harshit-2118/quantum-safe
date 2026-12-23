"""Adversarial post-first-edit setup witnesses; no source execution."""
import hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-CA01","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  key=other\n  key.run()\n","unknown"),
 ("FP03-CA02","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError) as key:\n  key.run()\n","unknown"),
 ("FP03-CA03","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  if flag:key=other\n  key.run()\n","unknown"),
 ("FP03-CA04","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  key.run()\n  key=other\n","test-body"),
 ("FP03-CA05","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  other=key\n  other.run()\n","unknown"),
 ("FP03-CA06","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  key.run()\n  return\n","test-body"),
 ("FP03-CA07","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  False and key.run()\n","unknown"),
 ("FP03-CA08","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  key=replacement()\n  key.run()\n","unknown"),
 ("FP03-CA09","import pytest\ndef test_x():\n key=False and target()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-CA10","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  buf=bytearray(16)\n  key.run(buf)\n","test-body"),
]
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"scripts/closure-context.py"
classify=runpy.run_path(str(p))["classify_source"];rows=[]
for id,source,expected in CASES:
 i=source.index("target()");line=source[:i].count("\n")+1;start=source.rfind("\n",0,i)+1;col=len(source[start:i].encode("utf-16-le"))//2+1
 actual=classify(source,line,col)
 rows.append(dict(id=id,status="pass" if actual["context"]==expected else "fail",expected=expected,actual=actual))
print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
raise SystemExit(int(any(r["status"]!="pass" for r in rows)))
