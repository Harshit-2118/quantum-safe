"""Second source-only controls, recorded first-results before corrections."""
import hashlib,json,pathlib,runpy
WORKER=pathlib.Path(__file__).resolve().parent/'closure-context.py'; C=runpy.run_path(str(WORKER))
cases=[
('CTXA01','import pytest as p\ndef f():\n with p.raises(ValueError):target()\nexec("p=other")\n','unknown'),
('CTXA02','import pytest as p\ndef f():\n with p.raises(ValueError):target()\nsetattr(p,"raises",other)\n','unknown'),
('CTXA03','import pytest\n@opaque\nclass Test:\n @pytest.mark.skipif(flag,reason="x")\n def test_run(self):target()\n','unknown'),
('CTXA04','import pytest as p\nif (p:=other):pass\n@p.mark.skipif(flag,reason="x")\ndef test_run():target()\n','unknown'),
('CTXA05','import pytest as p\ndef f():\n for i in data:\n  with p.raises(ValueError):target()\n  p.raises=other\n','unknown'),
('CTXA06','import pytest as p\ndef f():\n with p.raises(ValueError):target()\nopaque(p)\n','unknown'),
('CTXA07','def test_run():\n while False:assert True\n target()\n','unknown'),
('CTXA08','import pytest\n@pytest.mark.skipif(flag,reason="x")\ndef test_run():\n return\n target()\n','unknown'),
('CTXA09','import pytest\ndef f():\n with pytest.raises(ValueError):\n  if 0:target()\n','unknown'),
('CTXA10','import pytest\n@opaque\ndef test_run():\n assert True\n target()\n','unknown'),
('CTXA11','import pytest as p\ndef f():\n with p.raises(ValueError):target()\nother=1\n','expected-error-test'),
('CTXA12','import pytest\n@pytest.mark.skipif(flag,reason="x")\ndef test_run():\n if True:target()\n','test-body'),
]
out=[]
for id,s,want in cases:
 i=s.index('target()');line=s[:i].count('\n')+1;col=len(s[s.rfind('\n',0,i)+1:i].encode('utf-16-le'))//2+1
 got=C['classify_source'](s,line,col)
 out.append({'id':id,'expected':want,'actual':got,'state':'pass' if got['context']==want else 'fail'})
j={'version':1,'fidelity':'native-python-source-only','workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out),'results':out}
print(json.dumps(j,sort_keys=True,separators=(',',':')));raise SystemExit(bool(j['fail']))
