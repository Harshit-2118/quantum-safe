"""Pre-tuning context witness controls: direct setup of a recognized pytest.raises."""
import hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-C01","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n","test-body"),
 ("FP03-C02","def test_x():\n key=target()\n key.run()\n","unknown"),
 ("FP03-C03","from foreign import raises\ndef test_x():\n key=target()\n with raises(ValueError): key.run()\n","unknown"),
 ("FP03-C04","import pytest\npytest.raises=other\ndef test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C05","import pytest\ndef test_x(pytest):\n key=target()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C06","import pytest\ndef test_x():\n key=target()\n return\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C07","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError): unrelated.run()\n","unknown"),
 ("FP03-C08","import pytest\ndef test_x():\n key=target()\n box=wrap(key)\n with pytest.raises(ValueError): box.run()\n","test-body"),
 ("FP03-C09","import pytest\ndef test_x():\n key=target()\n key=other\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C10","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  def delayed(): key.run()\n","unknown"),
 ("FP03-C11","import pytest\ndef test_x():\n key=target()\n with custom_raises(ValueError): key.run()\n","unknown"),
 ("FP03-C12","import pytest\ndef helper():\n key=target()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C13","import pytest\n@unknown\ndef test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C14","import pytest\n@pytest.mark.supported(flag)\ndef test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n","test-body"),
 ("FP03-C15","from pytest import raises as r\ndef test_x():\n key=target()\n with r(ValueError): key.run()\n","test-body"),
 ("FP03-C16","from pytest import raises as r\ndef test_x():\n key=target()\n r=other\n with r(ValueError): key.run()\n","unknown"),
 ("FP03-C17","import pytest\ndef test_x():\n key=target()\n if flag: other()\n with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C18","import pytest\ndef test_x():\n key=target()\n if flag:\n  with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C19","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError), custom(): key.run()\n","unknown"),
 ("FP03-C20","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  if False: key.run()\n","unknown"),
 ("FP03-C21","import pytest\ndef test_x():\n key=target()\n other=prepare()\n with pytest.raises(ValueError): other.run()\n","unknown"),
 ("FP03-C22","import pytest\nasync def test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n","test-body"),
 ("FP03-C23","import pytest\ndef outer():\n def test_x():\n  key=target()\n  with pytest.raises(ValueError): key.run()\n","unknown"),
 ("FP03-C24","import pytest\nclass TestX:\n def test_x(self):\n  key=target()\n  with pytest.raises(ValueError): key.run()\n","test-body"),
 ("FP03-C25","import pytest\r\ndef test_x():\r\n label='😀'; key=target()\r\n with pytest.raises(ValueError): key.run()\r\n","test-body"),
 ("FP03-C26","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError):\n  return\n  key.run()\n","unknown"),
 ("FP03-C27","import pytest\ndef test_x():\n key=target()\n with pytest.raises(ValueError): key.run()\n pytest=other\n","unknown"),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"scripts/closure-context.py"
 classify=runpy.run_path(str(p))["classify_source"];rows=[]
 for id,source,expected in CASES:
  i=source.index("target()");line=source[:i].count("\n")+1;start=source.rfind("\n",0,i)+1;col=len(source[start:i].encode("utf-16-le"))//2+1
  actual=classify(source,line,col)
  rows.append(dict(id=id,status="pass" if actual["context"]==expected else "fail",expected=expected,actual=actual))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())
