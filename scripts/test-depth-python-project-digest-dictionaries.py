"""Project dictionary authority: module-local vs exported/mutable object."""
import hashlib,json,runpy,sys
from pathlib import Path
TOP="import hashlib as h\nsettings={'digest':'sha256'}\nh.new(settings['digest'],payload)\n"
LOCAL="import hashlib as h\ndef run():\n settings={'digest':'sha256'}\n return h.new(settings['digest'],payload)\n"
CASES=[
 ("DEP-PDICT01",{"app.py":TOP},[("app.py",3,"SHA-256")]),
 ("DEP-PDICT02",{"app.py":TOP,"other.py":"value=1\n"},[]),
 ("DEP-PDICT03",{"app.py":LOCAL,"other.py":"value=1\n"},[("app.py",4,"SHA-256")]),
 ("DEP-PDICT04",{"app.py":"settings={'digest':'sha1'}\n","other.py":"import hashlib as h\nfrom app import settings\nh.new(settings['digest'],payload)\n"},[]),
 ("DEP-PDICT05",{"app.py":TOP,"other.py":"from app import settings\nsettings['digest']='md5'\n"},[]),
 ("DEP-PDICT06",{"app.py":"import hashlib as h\nh.new({**external,'digest':'sha512'}['digest'],payload)\n","other.py":"value=1\n"},[("app.py",2,"SHA-512")]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 ProjectFlow=runpy.run_path(str(p))["ProjectFlow"];rows=[]
 for case,sources,expected in CASES:
  result=ProjectFlow(sources).analyze()
  actual=sorted((r["path"],r["start"]["line"],r["algorithm"]) for r in result["calls"])
  rows.append(dict(id=case,status="pass" if sorted(expected)==actual and not result["limitReached"] else "fail",expected=expected,actual=actual,issues=[i["reason"] for i in result["issues"]]))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())
