"""Post-unblind remediation controls; independently authored inert AST fixtures."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
("DEP-DICT01","import hashlib as h\nsettings={'digest':'sha256'}\nh.new(settings['digest'],payload)\n",[(3,"SHA-256")]),
("DEP-DICT02","import hashlib as h\nsettings={**external,'digest':'sha512'}\nh.new(settings['digest'],payload)\n",[(3,"SHA-512")]),
("DEP-DICT03","import hashlib as h\nsettings={'digest':'sha256',**external}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT04","import hashlib as h\nsettings={'digest':'md5','digest':'sha256'}\nh.new(settings['digest'],payload)\n",[(3,"SHA-256")]),
("DEP-DICT05","import hashlib as h\nsettings={key:'md5','digest':'sha256'}\nh.new(settings['digest'],payload)\n",[(3,"SHA-256")]),
("DEP-DICT06","import hashlib as h\nsettings={'digest':'sha256',key:'md5'}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT07","import hashlib as h\nsettings={'digest':'sha256'}\nsettings['digest']='sha1'\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT08","import hashlib as h\nsettings={'digest':'sha256'}\nother=settings\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT09","import hashlib as h\nsettings={'digest':'sha256'}\nopaque(settings)\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT10","import hashlib as h\nsettings={'digest':'sha256'}\nsettings.update(other)\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT11","import hashlib as h\nsettings={'digest':'sha256'}\nh.new(settings['digest'],payload)\nsettings['digest']='sha1'\n",[]),
("DEP-DICT12","import hashlib as h\nif flag:\n settings={'digest':'sha256'}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT13","import hashlib as h\nif True:\n settings={'digest':'sha256'}\nh.new(settings['digest'],payload)\n",[(4,"SHA-256")]),
("DEP-DICT14","import hashlib as h\nsettings={'digest':'sha256'}\ndef run(settings):\n return h.new(settings['digest'],payload)\n",[]),
("DEP-DICT15","import hashlib as h\ndef run():\n settings={'digest':'sha256'}\n return h.new(settings['digest'],payload)\n",[(4,"SHA-256")]),
("DEP-DICT16","import hashlib as h\nsettings={'digest':'sha256'}\nimport other as settings\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT17","import hashlib as h\nsettings={'digest':'sha256'}\nh.new(settings[key],payload)\n",[]),
("DEP-DICT18","import hashlib as h\nsettings={'mode':'sha256'}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT19","import hashlib as h\nsettings={'digest':'sha256',**external,'digest':'sha1'}\nh.new(settings['digest'],payload)\n",[(3,"SHA-1")]),
("DEP-DICT20","import hashlib as h\nh.new({'digest':'sha256'}['digest'],payload)\n",[(2,"SHA-256")]),
("DEP-DICT21","import hashlib as h\nh.new({**external,'digest':'sha512'}['digest'],payload)\n",[(2,"SHA-512")]),
("DEP-DICT22","import hmac\nsettings={'digest':'md5'}\nhmac.new(key,payload,settings['digest'])\n",[(3,"HMAC-MD5")]),
("DEP-DICT23","import hashlib as h\nsettings={'digest':'sha1'}\nh.new(settings['digest'],payload)\nh.new(settings['digest'],payload)\n",[(3,"SHA-1"),(4,"SHA-1")]),
("DEP-DICT24","import hashlib as h\nsettings={'digest':'sha256'}\nprint(settings['digest'])\nh.new(settings['digest'],payload)\n",[(4,"SHA-256")]),
("DEP-DICT25","import hashlib as h\nsettings={**external,'digest':unknown}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT26","import hashlib as h\nalg='sha256'\nsettings={'digest':alg}\nh.new(settings['digest'],payload)\n",[(4,"SHA-256")]),
("DEP-DICT27","import hashlib as h\nalg='sha256'\nsettings={'digest':alg}\nalg='md5'\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT28","import hashlib as h\nsettings={'digest':'sha1','digest':unknown}\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT29","import hashlib as h\nsettings={'digest':'sha256'}\ndef run(): return h.new(settings['digest'],payload)\n",[]),
("DEP-DICT30","import hashlib as h\nsettings={'digest':'sha256'}\nglobals()['settings']=other\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT31","import hashlib as h\nsettings={'digest':'sha256'}\nfrom other import *\nh.new(settings['digest'],payload)\n",[]),
("DEP-DICT32","import hashlib as h\nsettings={'digest':'sha256'}\nh.new(settings['digest'], name='sha1')\n",[]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 scan=runpy.run_path(str(p))["analyze_flow"];rows=[]
 for case,source,expected in CASES:
  a=scan(ast.parse(source),source,"fixture.py")
  actual=sorted((r["start"]["line"],r["algorithm"]) for r in a["calls"])
  rows.append(dict(id=case,status="pass" if sorted(expected)==actual and not a["limitReached"] else "fail",expected=expected,actual=actual,skippedCalls=a["skippedCalls"]))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())
