"""Paired static purpose-context controls, no fixture execution."""
import hashlib,json,pathlib,runpy,sys
R=pathlib.Path(__file__).resolve().parents[1]
WORKER=R/'scripts/closure-context.py'
C=runpy.run_path(str(WORKER))
cases=[]
def add(id,s,want,token='target()',source_context=None):
 cases.append((id,s,want,token,source_context))
def pair(id,a,b,ac='test-body',bc='unknown',source_context=None):
 add(id+'-P',a,ac,source_context=source_context);add(id+'-N',b,bc)
pair('CTXD01','import pytest as pt\n@pt.mark.parametrize("x",[1])\ndef test_run(x):\n target()\n','import pytest as pt\npt=mock\n@pt.mark.parametrize("x",[1])\ndef test_run(x):\n target()\n')
pair('CTXD02','from pytest import mark as mark\n@mark.skipif(flag, reason="x")\ndef test_run():\n target()\n','from other import mark\n@mark.skipif(flag, reason="x")\ndef test_run():\n target()\n')
pair('CTXD03','import pytest\nmk=pytest.mark.parametrize\n@mk("x",[1])\ndef test_run(x):target()\n','import pytest\nmk=getattr(pytest,"parametrize")\n@mk("x",[1])\ndef test_run(x):target()\n')
pair('CTXD04','from pytest import raises as r\ndef f():\n with r(ValueError):\n  target()\n','from fake import raises as r\ndef f():\n with r(ValueError):\n  target()\n','expected-error-test')
pair('CTXD05','import pytest as p\ndef f():\n r=p.raises\n with r(ValueError):\n  target()\n','import pytest as p\ndef f():\n r=p.raises\n r=other\n with r(ValueError):\n  target()\n','expected-error-test')
pair('CTXD06','import pytest as p\ndef f():\n with p.raises(ValueError):\n  target()\n','import pytest as p\ndef f(p):\n with p.raises(ValueError):\n  target()\n','expected-error-test')
pair('CTXD07','import pytest as p\ndef f():\n with p.raises(ValueError):\n  target()\n','import pytest as p\ndef f():\n with p.raises(ValueError):\n  target()\n p=other\n','expected-error-test')
pair('CTXD08','import pytest\ndef f():\n with pytest.raises(ValueError):\n  target()\n','import pytest\ndef f():\n with pytest.raises(ValueError):\n  target()\npytest=other\n','expected-error-test')
pair('CTXD09','import pytest\ndef shadow(pytest):pass\ndef f():\n with pytest.raises(ValueError):\n  target()\n','import pytest\ndef f():\n pytest=other\n with pytest.raises(ValueError):\n  target()\n','expected-error-test')
pair('CTXD10','def test_run():\n assert target()\n','def test_run():\n def helper():\n  assert True\n target()\n')
pair('CTXD11','def test_run():\n assert True\n target()\n','def test_run():\n class Nested:\n  assert True\n target()\n')
pair('CTXD12','def test_run():\n if flag:assert True\n target()\n','def test_run():\n if False:assert True\n target()\n')
pair('CTXD13','def test_run():\n assert True\n target()\n','def test_run(value=target()):\n assert True\n')
pair('CTXD14','import pytest\n@pytest.mark.parametrize("i",[1])\ndef test_run(i):target()\n','import pytest\n@wrapper\n@pytest.mark.parametrize("i",[1])\ndef test_run(i):target()\n')
pair('CTXD15','import pytest\n@pytest.fixture\ndef setup():return target()\n','from other import fixture\n@fixture\ndef setup():return target()\n',source_context='test-fixture')
pair('CTXD16','import pytest\n@pytest.fixture()\ndef setup():return target()\n','def setup():return target()\n',source_context='test-fixture')
pair('CTXD17','import pytest\n@pytest.mark.parametrize("i",[1])\ndef test_run(i):target()\n','import pytest\n@pytest.mark.parametrize("i",[1])\ndef helper(i):target()\n')
pair('CTXD18','import pytest\n@pytest.mark.skipif(flag,reason="x")\ndef test_run():target()\n','def test_run():target()\n')
pair('CTXD19','import pytest\ndef test_run():\n with pytest.raises(ValueError):\n  target()\n','import pytest\ndef test_run():\n with pytest.raises(target()):\n  pass\n','expected-error-test')
pair('CTXD20','import pytest\ndef test_run():\n with pytest.raises(ValueError):\n  target()\n','import pytest\ndef test_run():\n with pytest.raises(ValueError):\n  def delayed():target()\n','expected-error-test')
pair('CTXD21','import pytest\ndef test_run():\n with pytest.raises(ValueError):\n  target()\n','import pytest\ndef test_run():\n with pytest.raises(ValueError):\n  thunk=lambda: target()\n','expected-error-test')
pair('CTXD22','import pytest as p\ndef f():\n if cond:r=p.raises\n else:r=p.raises\n with r(ValueError):target()\n','import pytest as p\ndef f():\n if cond:r=p.raises\n else:r=other\n with r(ValueError):target()\n','expected-error-test')
pair('CTXD23','import pytest\ndef f():\n with pytest.raises(ValueError):target()\n','import pytest\npytest.raises=other\ndef f():\n with pytest.raises(ValueError):target()\n','expected-error-test')
pair('CTXD24','import pytest as p\ndef f():\n with p.raises(ValueError):target()\n','import pytest as p\nsetattr(p,"raises",other)\ndef f():\n with p.raises(ValueError):target()\n','expected-error-test')
pair('CTXD25','import pytest as p\ndef f():\n with p.raises(ValueError):target()\n','import pytest as p\nexec("p=other")\ndef f():\n with p.raises(ValueError):target()\n','expected-error-test')
pair('CTXD26','import pytest\n@pytest.mark.skipif(flag,reason="x")\ndef test_run():target()\n','import pytest\n@pytest.mark.skipif(flag,reason="x")\ndef test_run():\n with unknown_helper():target()\n')
pair('CTXD27','import pytest\nclass Test:\n @pytest.mark.parametrize("x",[1])\n def test_run(self,x):target()\n','class Test:\n import pytest as p\n def test_run(self):\n  with p.raises(ValueError):target()\n')
pair('CTXD28','import pytest\nclass Test:\n import pytest as p\n @p.mark.skipif(flag,reason="x")\n def test_run(self):target()\n','import pytest\nclass Test:\n p=other\n @p.mark.skipif(flag,reason="x")\n def test_run(self):target()\n')
pair('CTXD29','import pytest\ndef f():\n with pytest.raises(ValueError):target()\n','import pytest\ndef f():\n with pytest.raises(ValueError):\n  if False:target()\n','expected-error-test')
pair('CTXD30','import pytest\n@pytest.mark.parametrize("x",[1])\nasync def test_run(x):target()\n','import pytest\n@pytest.mark.parametrize("x",[1])\nasync def helper(x):target()\n')
add('CTXD31-UTF16','import pytest\n@pytest.mark.skipif(True,reason="x")\ndef test_run():\n s="😀"; target()\n','test-body')
add('CTXD32-CRLF','import pytest\r\n@pytest.mark.skipif(True,reason="x")\r\ndef test_run():\r\n target()\r\n','test-body')
out=[]
for id,s,want,token,detail in cases:
 i=s.index(token);line=s[:i].count('\n')+1;start=s.rfind('\n',0,i)+1;col=len(s[start:i].encode('utf-16-le'))//2+1
 try: got=C['classify_source'](s,line,col); ok=got['context']==want and (detail is None or got.get('sourceContext')==detail)
 except Exception as e:got={'error':type(e).__name__};ok=False
 out.append({'id':id,'state':'pass' if ok else 'fail','expected':want,'actual':got})
j={'version':1,'fidelity':'native-python-source-only','caseCount':len(out),'pairedBehaviors':30,'pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out),'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'results':out}
print(json.dumps(j,sort_keys=True,separators=(',',':')))
raise SystemExit(bool(j['fail']))
